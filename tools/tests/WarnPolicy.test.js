"use strict";

// v3.5.2 — protection/WarnPolicy.js (next version: the points rule for downloads + hard facts per check), DeliveryPatterns.brandOnPlatform (moved from
// 3P Matrix), Check 28 PlatformBrand for downloads, APP.RDAP_* constants.
// Expected values are derived from the constants, never typed.

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { WarnPolicy } from "../../protection/WarnPolicy.js";
import { ScoringEngineV2, SCORING_CONFIG } from "../../protection/ScoringEngineV2.js";
import { RdapProtection } from "../../protection/RdapProtection.js";
import { DeliveryPatterns } from "../../util/DeliveryPatterns.js";
import { SuspiciousDomains } from "../../util/SuspiciousDomains.js";
import { APP } from "../../util/AppConstants.js";

const { CHECK, EXCEPTION, CONFIG, OUTCOME, REASON } = WarnPolicy;
const e = (source, score, extra = {}) => ({ source, score, label: source, ...extra });
const base = (runClass, extra = {}) => e("FileType", SCORING_CONFIG.FILE_TYPE_BASE, { meta: { runClass, noFileType: false, ...extra } });
const decide = (entries = [], vtMalicious = 0, more = {}) => WarnPolicy.downloadDecision({ entries, vtMalicious, ...more });

// Next version (owner 2026-12-09, project doc claude/warning-redesign-2026-12-09.md §I) — the points rule.
describe("WarnPolicy — the points rule (downloads)", () => {
    test("the base value never counts: a program alone is quiet", () => {
        const d = decide([base("direct")]);
        assert.equal(d.points, 0);
        assert.equal(d.outcome, OUTCOME.QUIET);
        assert.equal(d.reason, REASON.FEW_SIGNS);
    });
    test("one small sign is quiet, two open the window", () => {
        assert.equal(decide([base("direct"), e("RiskyHosting", -25)]).warn, false);
        const two = decide([base("direct"), e("RiskyHosting", -25), e("MessageOrigin", SCORING_CONFIG.MESSAGE_ORIGIN_SCORE)]);
        assert.equal(two.points, CONFIG.WARN_FROM_POINTS);
        assert.equal(two.warn, true);
        assert.equal(two.reason, REASON.POINTS);
    });
    test("one serious sign (2 points) opens the window", () => {
        assert.equal(decide([base("direct"), e("DomainList", -60)]).warn, true);
        assert.equal(decide([base("direct"), e("HostList", -35)]).warn, true);
    });
    test("domain age: very new = 2 points, moderately new = 1, no date published = 0", () => {
        assert.equal(WarnPolicy.pointsOf([e("RDAP", APP.RDAP_YOUNG_SCORE)]), CONFIG.RDAP_YOUNG_POINTS);
        assert.equal(WarnPolicy.pointsOf([e("RDAP", APP.RDAP_RECENT_SCORE)]), CONFIG.RDAP_RECENT_POINTS);
        assert.equal(WarnPolicy.pointsOf([e("RDAP", APP.RDAP_NO_DATE_SCORE, { meta: { noDate: true } })]), CONFIG.RDAP_NO_DATE_POINTS);
        assert.equal(CONFIG.RDAP_NO_DATE_POINTS, 0);
    });
    test("HTTP and an HTTPS→HTTP downgrade are one fact (one point)", () => {
        assert.equal(WarnPolicy.pointsOf([e("ProtocolCheck", -15), e("ProtocolDowngrade", -35)]), 1);
    });
    test("explanation-only signs and explained entries give no points", () => {
        assert.equal(WarnPolicy.pointsOf([e("ReferrerMismatch", -12), e("SizeCheck", -20), e("StagingFormat", -30)]), 0);
        assert.equal(WarnPolicy.pointsOf([e("MessageOrigin", 0, { explained: true, rawScore: -16 })]), 0);
    });
    test("an unlisted negative sign counts one point (safe side)", () => {
        assert.equal(WarnPolicy.pointsOf([e("SomethingNew", -10)]), CONFIG.UNLISTED_POINTS);
    });
    test("a file that cannot run here → the notice (or quiet when switched off), whatever the points", () => {
        const none = e("FileType", 0, { meta: { runClass: "none", noFileType: false } });
        assert.equal(decide([none, e("DomainList", -60)]).outcome, OUTCOME.NOTICE);
        assert.equal(decide([none]).reason, REASON.NOT_RUNNABLE);
        assert.equal(decide([none], 0, { notRunnableNotice: false }).outcome, OUTCOME.QUIET);
    });
    test("no file type (Windows) → the notice; 2 points still warn (a renamed program)", () => {
        const noType = e("FileType", 0, { meta: { runClass: "none", noFileType: true } });
        assert.equal(decide([noType]).outcome, OUTCOME.NOTICE);
        assert.equal(decide([noType]).reason, REASON.NOT_RUNNABLE);
        assert.equal(decide([noType, e("RiskyHosting", -27), e("MessageOrigin", -16)]).warn, true);
        assert.equal(REASON.NO_FILE_TYPE, undefined);
    });
    test("the label follows the decision, never the score (owner 2026-12-09)", () => {
        const L = CONFIG.LABEL;
        assert.equal(decide([base("direct")]).label, L.NO_POINTS);
        assert.equal(decide([base("direct"), e("RiskyHosting", -35)]).label, L.ONE_POINT);
        assert.equal(decide([base("direct"), e("RiskyHosting", -35), e("MessageOrigin", -16)]).label, L.WARN);
        assert.equal(decide([e("DoubleExtension", SCORING_CONFIG.DOUBLE_EXTENSION_SCORE)]).label, L.HARD_FACT);
        assert.equal(decide([e("FileType", 0, { meta: { runClass: "none", noFileType: false } })]).label, L.NOT_RUNNABLE);
    });
    test("fixed for everyone: the FP level is not an input, and the old per-level lines are gone", () => {
        assert.equal(CONFIG.DOWNLOAD_WARN_FROM, undefined);
        assert.equal(WarnPolicy.youngDomainOnly, undefined);
        assert.equal(WarnPolicy.windowHint(), CONFIG.WINDOW_HINT);
    });
});

// Next version (3P Matrix 6.2.0, owner 2026-12-09, design §5c level 1): the hard facts — known bad, imitation, and an
// explicit trick to hide what the file is. They warn whatever the points and the file type.
describe("WarnPolicy — hard facts always warn", () => {
    const cases = [
        [EXCEPTION.KNOWN_BAD,     [e("DnsThreat", SCORING_CONFIG.DNS_BLOCKED_SCORE)], 0],
        [EXCEPTION.KNOWN_BAD,     [], CONFIG.VT_FLAGGED_MIN],
        [EXCEPTION.IMPERSONATION, [e("LookalikeDomain", SCORING_CONFIG.LOOKALIKE_SITE_SCORE)], 0],
        [EXCEPTION.IMPERSONATION, [e("PlatformBrand", SCORING_CONFIG.LOOKALIKE_SITE_SCORE)], 0],
        [EXCEPTION.IMPERSONATION, [e("BrandOnAbusedTld", SCORING_CONFIG.LOOKALIKE_SITE_SCORE)], 0],
        [EXCEPTION.DECEPTION,     [e("DoubleExtension", SCORING_CONFIG.DOUBLE_EXTENSION_SCORE)], 0],
        [EXCEPTION.DECEPTION,     [e("PaddedDoubleExtension", SCORING_CONFIG.PADDED_DOUBLE_EXTENSION_SCORE)], 0],
        [EXCEPTION.DECEPTION,     [e("RloObfuscation", SCORING_CONFIG.RLO_SCORE)], 0],
        [EXCEPTION.DECEPTION,     [e("MimeCheck", SCORING_CONFIG.MIME_MISMATCH_SCORE)], 0],
        [EXCEPTION.DECEPTION,     [e("WwwDomain", SCORING_CONFIG.LOOKALIKE_SITE_SCORE)], 0],
    ];
    for (const [exception, entries, vt] of cases) {
        test(`${exception} (${entries[0]?.source ?? "VirusTotal"})`, () => {
            const notRunnable = e("FileType", 0, { meta: { runClass: "none", noFileType: false } });
            for (const list of [entries, [notRunnable, ...entries]]) {
                const d = decide(list, vt);
                assert.equal(d.warn, true);
                assert.equal(d.reason, REASON.HARD_FACT);
                assert.ok(d.exceptions.includes(exception));
            }
        });
    }
});

describe("WarnPolicy — what is NOT an exception", () => {
    test("next version: the file type, a chat/webmail link and a very new domain are signs, not hard facts", () => {
        const signs = [e("FileType", SCORING_CONFIG.FILE_TYPE_BASE), e("ExtensionlessBinary", SCORING_CONFIG.LARGE_EXTENSIONLESS_BINARY_SCORE),
                       e("MessageOrigin", SCORING_CONFIG.MESSAGE_ORIGIN_SCORE), e("RDAP", APP.RDAP_YOUNG_SCORE)];
        for (const sign of signs) assert.deepEqual(WarnPolicy.exceptionsFound(CHECK.DOWNLOAD, [sign]), [], sign.source);
    });
    test("route quirks alone (CDN/referrer/HTTP/hidden extension) are left to the points rule", () => {
        const route = [e("ReferrerMismatch", SCORING_CONFIG.REFERRER_MISMATCH_SCORE), e("ProtocolCheck", SCORING_CONFIG.HTTP_PENALTY),
                       e("HiddenExtension", SCORING_CONFIG.OBFUSCATION_UNKNOWN_SCORE)];
        assert.deepEqual(WarnPolicy.exceptionsFound(CHECK.DOWNLOAD, route), []);
    });
    test("a moderately new domain is not 'very new'", () => {
        assert.deepEqual(WarnPolicy.exceptionsFound(CHECK.DOWNLOAD, [e("RDAP", APP.RDAP_RECENT_SCORE)]), []);
    });
    test("explained entries never count (DeliveryContext)", () => {
        const explained = [e("MessageOrigin", 0, { explained: true, rawScore: SCORING_CONFIG.MESSAGE_ORIGIN_SCORE })];
        assert.deepEqual(WarnPolicy.exceptionsFound(CHECK.DOWNLOAD, explained), []);
    });
    test("site check: the same hard facts; file type, route and age are signs there too", () => {
        const all = [e("FileType", SCORING_CONFIG.FILE_TYPE_BASE), e("MessageOrigin", SCORING_CONFIG.MESSAGE_ORIGIN_SCORE),
                     e("RDAP", APP.RDAP_YOUNG_SCORE)];
        assert.deepEqual(WarnPolicy.exceptionsFound(CHECK.SITE, all), []);
        assert.deepEqual(WarnPolicy.exceptionsFound(CHECK.SITE, [e("LookalikeDomain", SCORING_CONFIG.LOOKALIKE_SITE_SCORE)]),
                         [EXCEPTION.IMPERSONATION]);
    });
    test("siteDecision: threshold from the caller; no threshold given = always", () => {
        const [HIGH, MEDIUM, LOW] = [-45, -30, -15];   // any three ordered lines will do
        assert.equal(WarnPolicy.siteDecision({ score: MEDIUM, threshold: HIGH, entries: [] }).warn, false);
        assert.equal(WarnPolicy.siteDecision({ score: MEDIUM, threshold: LOW, entries: [] }).warn, true);
        assert.equal(WarnPolicy.siteDecision({ score: MEDIUM, entries: [] }).warn, true);   // no threshold = always
    });
    test("every exception has a plain-language text", () => {
        for (const ex of Object.values(EXCEPTION)) assert.ok(WarnPolicy.exceptionText(ex).length > 0, ex);
    });
});

describe("brand on an open platform — shared library (v3.5.2)", () => {
    test("brandOnPlatform: impersonation yes, org page and ordinary sites no", () => {
        assert.deepEqual(DeliveryPatterns.brandOnPlatform("paypal-login.vercel.app", "vercel.app"), { keyword: "paypal" });
        assert.equal(DeliveryPatterns.brandOnPlatform("microsoft.github.io", "github.io"), null);
        assert.deepEqual(DeliveryPatterns.brandOnPlatform("microsoft-support.github.io", "github.io"), { keyword: "microsoft" });
        assert.equal(DeliveryPatterns.brandOnPlatform("my-blog.github.io", "github.io"), null);
        assert.equal(DeliveryPatterns.brandOnPlatform("paypal.com", "vercel.app"), null);
    });
    test("open platforms are dev hosting only — dynamic DNS is not softened", () => {
        assert.equal(DeliveryPatterns.isOpenPlatform("vercel.app"), true);
        assert.equal(DeliveryPatterns.isOpenPlatform("duckdns.org"), false);
    });
    test("Check 28: a download from paypal-login.vercel.app gets PlatformBrand and an impersonation exception", () => {
        const host = "paypal-login.vercel.app";
        const r = ScoringEngineV2.evaluateHostReputation({
            dnsChecks: [{ status: "ALLOWED" }], rdap: { score: 0, label: "" }, domainHit: SuspiciousDomains.lookup(host),
            tldHit: null, hostListHit: null, sketchyUrl: null, mimeResult: null, sizeResult: null, riskyHosting: null,
            url: `https://${host}/invoice.exe`, fileType: "executable", filename: "invoice.exe" });
        const pb = r.breakdown.find(b => b.source === "PlatformBrand");
        assert.equal(pb?.score, SCORING_CONFIG.LOOKALIKE_SITE_SCORE);
        assert.ok(WarnPolicy.exceptionsFound(CHECK.DOWNLOAD, r.breakdown).includes(EXCEPTION.IMPERSONATION));
    });
});

describe("RDAP age constants (single source, v3.5.2)", () => {
    test("scoreAge uses APP's cut-points and scores", () => {
        assert.equal(RdapProtection.scoreAge(APP.RDAP_YOUNG_DAYS).score, APP.RDAP_YOUNG_SCORE);
        assert.equal(RdapProtection.scoreAge(APP.RDAP_YOUNG_DAYS + 1).score, APP.RDAP_RECENT_SCORE);
        assert.equal(RdapProtection.scoreAge(APP.RDAP_RECENT_DAYS + 1).score, 0);
        assert.equal(RdapProtection.scoreAge(null).score, APP.RDAP_NO_DATE_SCORE);
    });
});
