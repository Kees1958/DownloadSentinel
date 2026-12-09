"use strict";

// v3.5.0 — util/DeliveryPatterns.js + protection/DeliveryContext.js:
// recognised delivery patterns ("explained"), the weak-signal cluster, the
// established-site credit, and the per-FP-level strategy. Pure modules.

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { DeliveryPatterns } from "../../util/DeliveryPatterns.js";
import { DeliveryContext } from "../../protection/DeliveryContext.js";
import { CombinationScoring } from "../../protection/CombinationScoring.js";
import { ScoringEngineV2, SCORING_CONFIG } from "../../protection/ScoringEngineV2.js";
import { WarnPolicy } from "../../protection/WarnPolicy.js";
import { RiskyHostingSites } from "../../util/RiskyHostingSites.js";
import { APP } from "../../util/AppConstants.js";

const CCLEANER = "https://bits.avcdn.net/productfamily_CCLEANER7/insttype_FREE/x";
const sig = (source, score, label = source) => ({ source, score, label });
const sources = (list) => list.map(e => e.source);

describe("DeliveryPatterns — anchors that cannot be faked by a name", () => {
    test("vendor-owned delivery hosts are recognised on whole labels", () => {
        assert.match(DeliveryPatterns.vendorOf(CCLEANER), /Gen Digital/);
        assert.equal(DeliveryPatterns.vendorOf("https://download.visualstudio.microsoft.com/x/vs.exe"), "Microsoft");
        assert.equal(DeliveryPatterns.vendorOf("https://evilavcdn.net/x"), null);          // not a label boundary
        assert.equal(DeliveryPatterns.vendorOf("https://avcdn.net.evil.top/x"), null);     // vendor name as a prefix
    });
    test("keywords never count: cdn / download / update in a name prove nothing", () => {
        for (const u of ["https://cdn-ccleaner-update.top/x", "https://download-microsoft.com/x", "https://cdn.example.com/x"]) {
            assert.equal(DeliveryPatterns.vendorOf(u), null, u);
        }
    });
    test("user-content hosts of the same companies are never vendor hosts", () => {
        for (const u of [
            "https://cdn.discordapp.com/attachments/1/2/x.exe", "https://media.discordapp.net/attachments/1/2/x.exe",
            "https://raw.githubusercontent.com/a/b/main/x.ps1", "https://objects.githubusercontent.com/x",
            "https://drive.usercontent.google.com/download?id=1", "https://storage.googleapis.com/b/x.exe",
            "https://acct.blob.core.windows.net/c/x.exe", "https://d111111abcdef8.cloudfront.net/x.exe",
        ]) assert.equal(DeliveryPatterns.vendorOf(u), null, u);
    });
    test("every vendor table entry is a bare host, never a keyword or pattern", () => {
        for (const v of DeliveryPatterns.TABLES.VENDOR_DELIVERY) {
            for (const h of v.hosts) assert.match(h, /^[a-z0-9-]+(\.[a-z0-9-]+)+$/, `${v.vendor}: ${h}`);
        }
    });
    test("message origins: chat paths only, not a vendor's own download page", () => {
        assert.equal(DeliveryPatterns.messageOriginOf("https://discord.com/channels/1/2"), "Discord chat");
        assert.equal(DeliveryPatterns.messageOriginOf("https://discord.com/download"), null);
        assert.equal(DeliveryPatterns.messageOriginOf("https://mail.google.com/mail/u/0/"), "Gmail");
        assert.equal(DeliveryPatterns.messageOriginOf("https://nam12.safelinks.protection.outlook.com/?url=x"), "Outlook Safe Links");
    });
    test("same company: matched on host labels (PSL platform suffixes too), relation only", () => {
        assert.equal(DeliveryPatterns.sameCompany("discord.com", "cdn.discordapp.com"), true);
        assert.equal(DeliveryPatterns.sameCompany("github.com", "objects.githubusercontent.com"), true);
        assert.equal(DeliveryPatterns.sameCompany("www.ccleaner.com", "bits.avcdn.net"), true);
        assert.equal(DeliveryPatterns.sameCompany("discord.com", "raw.githubusercontent.com"), false);
        assert.equal(DeliveryPatterns.sameCompany("notdiscord.com", "cdn.discordapp.com"), false);   // label boundary
        assert.equal(DeliveryPatterns.sameCompany("evil.github.io", "raw.githubusercontent.com"), false);
        assert.equal(DeliveryPatterns.sameCompany("unknown.example", "unknown.example"), false);    // unknown is never "same company"
    });
    test("mirror networks and platform download links", () => {
        assert.equal(DeliveryPatterns.mirrorNetworkOf("https://get.videolan.org/vlc/3.0.21/win64/vlc.exe"), "VideoLAN mirrors");
        assert.equal(DeliveryPatterns.platformDownloadLinkOf("https://sourceforge.net/projects/sevenzip/files/latest/download"), "SourceForge");
        assert.equal(DeliveryPatterns.platformDownloadLinkOf("https://sourceforge.net/projects/sevenzip/"), null);
    });
});

describe("DeliveryContext.apply — EXPLAIN", () => {
    test("CCleaner: referrer + hidden extension are explained at MEDIUM, shown at 0 with a reason", () => {
        const { scoring, display } = DeliveryContext.apply({
            results: [sig("ReferrerMismatch", -12), sig("HiddenExtension", -20)], url: CCLEANER, fpLevel: "MEDIUM" });
        assert.deepEqual(scoring, []);
        assert.ok(display.every(e => e.explained && e.score === 0 && /normal for Gen Digital/.test(e.label) && e.rawLabel === e.source));
        assert.deepEqual(display.map(e => e.rawScore), [-12, -20]);
    });
    // Next version (owner 2026-12-09): the FP level only selects VirusTotal engines — the explaining always runs.
    test("explaining does not depend on the FP level any more (no per-level strategy)", () => {
        assert.equal(DeliveryContext.strategyFor, undefined);
        assert.equal(DeliveryContext.CONFIG.FP_STRATEGIES, undefined);
        const { scoring } = DeliveryContext.apply({ results: [sig("ReferrerMismatch", -12), sig("HiddenExtension", -20)], url: CCLEANER, fpLevel: "NONE" });
        assert.deepEqual(scoring, []);
    });
    test("any WHO problem blocks every vendor explanation", () => {
        const { scoring } = DeliveryContext.apply({
            results: [sig("ReferrerMismatch", -12), sig("HiddenExtension", -20), sig("RDAP", -30)], url: CCLEANER, fpLevel: "HIGH" });
        assert.ok(sources(scoring).includes("HiddenExtension"));
        assert.ok(sources(scoring).includes("ReferrerMismatch"));
    });
    test("WHAT the file is is never explained (a mismatch on a vendor host still counts)", () => {
        const { scoring } = DeliveryContext.apply({ results: [sig("MimeCheck", -45)], url: CCLEANER, fpLevel: "HIGH" });
        assert.deepEqual(sources(scoring), ["MimeCheck"]);
    });
    test("SourceForge's own link explains the hidden extension, but its risky-host score stays", () => {
        const { scoring } = DeliveryContext.apply({
            results: [sig("RiskyHosting", -25), sig("HiddenExtension", -20)],
            url: "https://downloads.sourceforge.net/project/sevenzip/7-Zip/24.08/7z2408-x64.exe",
            originalUrl: "https://sourceforge.net/projects/sevenzip/files/latest/download", fpLevel: "MEDIUM" });
        assert.deepEqual(sources(scoring), ["RiskyHosting"]);
    });
    test("a platform link does NOT excuse other WHO problems (young domain)", () => {
        const { scoring } = DeliveryContext.apply({
            results: [sig("RiskyHosting", -25), sig("RDAP", -30), sig("HiddenExtension", -20)],
            url: "https://downloads.sourceforge.net/x.exe", originalUrl: "https://sourceforge.net/projects/x/files/latest/download", fpLevel: "MEDIUM" });
        assert.ok(sources(scoring).includes("HiddenExtension"));
    });
    test("HTTPS→HTTP downgrade is explained only when the chain starts at a mirror network; plain HTTP still counts", () => {
        const { scoring } = DeliveryContext.apply({
            results: [sig("ProtocolDowngrade", -35), sig("ProtocolCheck", -25)],
            url: "http://ftp.snt.utwente.nl/pub/vlc.exe", originalUrl: "https://get.videolan.org/vlc/vlc.exe", fpLevel: "MEDIUM" });
        assert.deepEqual(sources(scoring), ["ProtocolCheck"]);
        const other = DeliveryContext.apply({ results: [sig("ProtocolDowngrade", -35)],
            url: "http://evil.example/x.exe", originalUrl: "https://bit.ly/x", fpLevel: "MEDIUM" });
        assert.deepEqual(sources(other.scoring), ["ProtocolDowngrade"]);
    });
    test("input array and entries are never mutated", () => {
        const results = [sig("ReferrerMismatch", -12)];
        DeliveryContext.apply({ results, url: CCLEANER, fpLevel: "MEDIUM" });
        assert.equal(results.length, 1);
        assert.equal(results[0].score, -12);
        assert.equal(results[0].explained, undefined);
    });
});

// Next version (3P Matrix 6.2.0, owner 2026-12-09, option A): the weak-signal cluster is gone — small signs add up
// only by CombinationScoring's own rule (on a dubious source, without VirusTotal).
describe("DeliveryContext.apply — no weak-signal cluster (6.2.0)", () => {
    test("three weak oddities from different families are NOT summed into a cluster signal", () => {
        const trio = [sig("RDAP", -10), sig("ReferrerMismatch", -12), sig("MessageOrigin", -10)];
        for (const fpLevel of ["HIGH", "MEDIUM", "LOW", "NONE"]) {
            const { scoring, display } = DeliveryContext.apply({ results: trio, url: "https://download-center-app.com/files/get.php?id=1", fpLevel });
            assert.equal(scoring.length, trio.length, fpLevel);
            assert.equal(display.length, trio.length, fpLevel);
        }
    });
});

describe("DeliveryContext.creditFor", () => {
    const base = { url: "https://www.python.org/ftp/x.exe", isHttps: true, dnsResolved: true, isTopSite: true, fpLevel: "MEDIUM" };
    test("established top site with only route quirks gets the credit", () => {
        const c = DeliveryContext.creditFor({ ...base, scoring: [sig("ReferrerMismatch", -12)] });
        assert.equal(c?.score, DeliveryContext.CONFIG.ESTABLISHED_SITE_CREDIT);
    });
    test("no credit with any WHO or WHAT signal, or without HTTPS/DNS/top-site (any FP level)", () => {
        assert.equal(DeliveryContext.creditFor({ ...base, scoring: [sig("MimeCheck", -45)] }), null);
        assert.equal(DeliveryContext.creditFor({ ...base, scoring: [sig("RDAP", -10)] }), null);
        assert.equal(DeliveryContext.creditFor({ ...base, scoring: [], isHttps: false }), null);
        assert.equal(DeliveryContext.creditFor({ ...base, scoring: [], dnsResolved: false }), null);
        assert.equal(DeliveryContext.creditFor({ ...base, scoring: [], isTopSite: false }), null);
        assert.equal(DeliveryContext.creditFor({ ...base, scoring: [], fpLevel: "LOW" })?.score, DeliveryContext.CONFIG.ESTABLISHED_SITE_CREDIT);
    });
});

describe("integration — evaluateHostReputation with the context step", () => {
    const params = (extra) => ({
        dnsChecks: [{ status: "ALLOWED" }], rdap: { score: 0, label: "established" },
        domainHit: null, tldHit: null, hostListHit: null, sketchyUrl: null, mimeResult: null, sizeResult: null, riskyHosting: null,
        fileType: "executable", filename: "ccsetup.exe", ...extra,
    });
    test("the screenshot case: CCleaner at MEDIUM is Probably Safe — same company, hidden extension explained", () => {
        const r = ScoringEngineV2.evaluateHostReputation(params({
            url: CCLEANER, referrer: "https://www.ccleaner.com/ccleaner/download", fpLevel: "MEDIUM",
            obfuscation: { type: "UNKNOWN_REVEALED", confirmedExt: "exe", fromCategory: "none", toCategory: "executable" } }));
        assert.equal(r.score, 0);
        assert.equal(r.classification, ScoringEngineV2.Classification.PROBABLY_SAFE);
        assert.deepEqual(r.breakdown.filter(b => b.explained).map(b => b.source), ["HiddenExtension"]);
        assert.equal(r.breakdown.some(b => b.source === "ReferrerMismatch"), false); // ccleaner.com ↔ avcdn.net: one company
    });
    // Next version (owner 2026-12-09): no ClassicLure sign — the platform and the chat link are two signs of their
    // own (1 point each in WarnPolicy's points rule), so together they open the window.
    test("Discord attachment .exe from a chat (the 2026-10-24 screenshot): no false referrer signal, platform + chat warn", () => {
        const r = ScoringEngineV2.evaluateHostReputation(params({
            url: "https://cdn.discordapp.com/attachments/1/2/Nitro_Generator.exe", referrer: "https://discord.com/channels/1061/1077",
            riskyHosting: RiskyHostingSites.lookup("cdn.discordapp.com"), ext: "exe", os: "win" }));
        assert.equal(r.breakdown.some(b => b.source === "ReferrerMismatch"), false);
        assert.equal(r.breakdown.some(b => b.source === "ClassicLure"), false);
        assert.ok(r.breakdown.some(b => b.source === "RiskyHosting"));
        assert.ok(r.breakdown.some(b => b.source === "MessageOrigin"));
        assert.ok(r.breakdown.some(b => b.source === "FileType"));
        const d = WarnPolicy.downloadDecision({ entries: r.breakdown });
        assert.equal(d.points, 2);
        assert.ok(d.warn);
    });
    test("C7 and the ClassicLure sign are gone; a chat link is always MessageOrigin", () => {
        assert.ok(!CombinationScoring.COMBO_RULES.some(rule => rule.id === "C7"));
        const noPlatform = ScoringEngineV2.evaluateHostReputation(params({
            url: "https://example.com/x.exe", referrer: "https://discord.com/channels/1061/1077" }));
        assert.equal(noPlatform.breakdown.some(b => b.source === "ClassicLure"), false);
        assert.ok(noPlatform.breakdown.some(b => b.source === "MessageOrigin"));
    });
    test("same download at any FP level: the vendor explanation applies (no per-level strategy)", () => {
        const r = ScoringEngineV2.evaluateHostReputation(params({
            url: CCLEANER, referrer: "https://www.ccleaner.com/", fpLevel: "LOW",
            obfuscation: { type: "UNKNOWN_REVEALED", confirmedExt: "exe", fromCategory: "none", toCategory: "executable" } }));
        assert.equal(r.score, 0);
    });
    test("a webmail referrer adds the MessageOrigin signal (ORIGIN family, a ROUTE question)", () => {
        const r = ScoringEngineV2.evaluateHostReputation(params({ url: "https://x.example/a.exe", referrer: "https://mail.google.com/mail/u/0/" }));
        const m = r.breakdown.find(b => b.source === "MessageOrigin");
        assert.equal(m?.score, SCORING_CONFIG.MESSAGE_ORIGIN_SCORE);
        assert.equal(CombinationScoring.questionOf("MessageOrigin"), CombinationScoring.QUESTION.ROUTE);
    });
    // Next version (3P Matrix 6.2.0): rule C2 is gone; a young domain with a hidden extension is two separate signs
    // that add up (the extension hidden until landing is never explained on a very new domain).
    test("young domain + extension hidden until landing: both signs count (C2 is gone)", () => {
        const r = ScoringEngineV2.evaluateHostReputation(params({
            url: "https://get-secure-update.top/dl/1", rdap: { score: -30, label: "5 days" },
            obfuscation: { type: "UNKNOWN_REVEALED", confirmedExt: "exe", fromCategory: "none", toCategory: "executable" } }));
        assert.ok(r.breakdown.some(b => b.source === "RDAP" && !b.explained));
        assert.ok(r.breakdown.some(b => b.source === "HiddenExtension" && !b.explained));
        assert.ok(!CombinationScoring.combineHostResults(r.breakdown).firedRules.includes("C2"));
    });
    test("every source the engine can produce has a family (or is the post-combination credit)", () => {
        for (const s of ["HiddenExtension", "MessageOrigin", "ExtensionlessBinary"]) {
            assert.ok(CombinationScoring.FAMILY_MAP[s], s);
        }
    });
});
