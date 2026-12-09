#!/usr/bin/env node
"use strict";

// tools/fp-sweep.mjs
//
// Heuristics plan Step 0 (v2.7.0) — false-positive sweep.
//
// Scores every entry in tests/fixtures/fp-corpus.json through the exact same
// synchronous host-reputation signals BrowserProtection.checkHostReputation()
// uses (domain/TLD/HostList lookups, SketchyUrlCheck, MimeCheck, RiskyHosting,
// double-extension/script/launcher flags) and compares the result against the
// saved baseline (tests/fixtures/fp-baseline.json).
//
// Quad9 and RDAP are MOCKED per entry — this sweep runs fully offline, no
// live network calls, no live malware. Default mock: Quad9 ALLOWED, RDAP
// "no signal" (score 0, i.e. an established domain) — a corpus entry can
// override either via its own "mockQuad9"/"mockRdap" field when a specific
// scenario needs it.
//
// Hard gate (per the heuristics plan's own release table): every run must
// show NO knownGood entry crossing from its baseline warning level into a
// worse one, unless that specific entry carries "acceptedRegression": true
// and an "acceptedReason" string explaining why. stagingSynthetic entries are
// informational only in v2.7.0 (no new detection was added this step; they
// become a real gate once Step 2's staging checks land in v2.8.0).
//
// v3.4.0 (weight review) — three more gates, and the sweep is now a hard
// step of complete-check.mjs (it was never run by it before):
//   1. ABSOLUTE: an as-is knownGood entry at "Probably Suspicious" or worse
//      FAILS, baseline or not — the regression check alone had frozen two
//      such entries in. An entry can carry "acceptedRisk": true +
//      "acceptedReason" to be listed instead of failing (explicit decision).
//   2. VARIANTS: every knownGood entry is also scored as if (a) its extension
//      was hidden at download start (the obfuscation signal — e.g. vendor
//      CDN links like go.microsoft.com/fwlink, which a static corpus entry
//      could never express) and (b) fetched over plain HTTP. A variant at
//      "Probably Malicious" FAILS; "Probably Suspicious" is listed only.
//      With the pre-v3.4.0 weights, 11 legit installers reached Malicious.
//   3. The R1/R4 inputs (visible extension, extensionless binary) are passed
//      exactly as BrowserProtection.checkHostReputation() gets them.
//
// v3.5.0 — FLOWS (corpus "flows"): complete download journeys (referrer,
// redirect, domain age, extension hidden at start), scored with VirusTotal unknown.
// Next version (owner 2026-12-09, project doc claude/warning-redesign-2026-12-09.md §I): the POINTS RULE decides the
// window (protection/WarnPolicy.js), the same for every FP level (that level only selects VirusTotal engines), so a
// flow is scored once. Gates:
//   expect "quiet" (legit)  — no warning window (a "No issue on this computer" notice is fine)
//   expect "flag"  (attack) — the warning window opens
// knownGood (as-is) must not open the warning window either, unless the entry carries "acceptedRisk".
//
// Usage:
//   node tools/fp-sweep.mjs              — run the sweep against the saved baseline
//   node tools/fp-sweep.mjs --update     — (re)write the baseline from the current run

import { readFileSync, writeFileSync, existsSync } from "node:fs";
import path from "node:path";
import { repoPaths } from "./repoPaths.mjs";

import { FilenameAnalysis } from "../util/FilenameAnalysis.js";
import { UrlUtils } from "../util/UrlUtils.js";
import { SuspiciousDomains } from "../util/SuspiciousDomains.js";
import { AbusedTlds } from "../util/AbusedTlds.js";   // next version — HaGeZi TLD with exceptions
import { RiskyHostingSites } from "../util/RiskyHostingSites.js";
import { HostList } from "../util/HostList.js";
import { SketchyUrlCheck } from "../protection/SketchyUrlCheck.js";
import { StagingCheck } from "../protection/StagingCheck.js";   // next version — lure words / staging format, as BrowserProtection
import { MimeCheck } from "../protection/MimeCheck.js";
import { ScoringEngineV2 } from "../protection/ScoringEngineV2.js";
import { DownloadShape } from "../util/DownloadShape.js";
import { WarnPolicy } from "../protection/WarnPolicy.js";   // v3.5.2 — window shown yes/no (next version: points)

const { TOOLS_ROOT: ROOT } = repoPaths(import.meta.url);   // v3.6.0 layout: tools/ holds tests/fixtures/
const CORPUS_FILE   = path.join(ROOT, "tests", "fixtures", "fp-corpus.json");
const BASELINE_FILE = path.join(ROOT, "tests", "fixtures", "fp-baseline.json");

const SHOULD_UPDATE = process.argv.includes("--update");

// ── Warning-level ranking — must match ScoringEngineV2's own tier order so
// "did this get worse" is a simple integer comparison. ──────────────────────
const LEVEL_RANK = Object.freeze({
    [WarnPolicy.CONFIG.LABEL.NOT_RUNNABLE]: 0,   // next version: "No issue on this computer" (the notice)
    "Probably Safe":          0,
    "Probably Inconclusive":  1,
    "Probably Suspicious":    2,
    "Probably Malicious":     3,
});

// ── Default mocks (per-entry overridable) — no live network calls. ─────────
// v3.4.0 — scenario variants each knownGood entry is also scored under.
const VARIANT = Object.freeze({
    AS_IS:       "as-is",
    HIDDEN_EXT:  "extension hidden at download start",
    PLAIN_HTTP:  "fetched over plain HTTP",
});
// Worst level allowed per variant before the sweep FAILS (exclusive).
const GATE_RANK = Object.freeze({
    [VARIANT.AS_IS]:      LEVEL_RANK["Probably Suspicious"],   // known-good must stay below Suspicious
    [VARIANT.HIDDEN_EXT]: LEVEL_RANK["Probably Malicious"],    // variants: never Malicious
    [VARIANT.PLAIN_HTTP]: LEVEL_RANK["Probably Malicious"],
});
const REVIEW_RANK = LEVEL_RANK["Probably Suspicious"];          // variants at/above this are listed

// Next version — the window each flow expectation needs (points rule, protection/WarnPolicy.js).
const FLOW_EXPECT = Object.freeze({ QUIET: "quiet", FLAG: "flag" });
// One letter per outcome in the reports: W = warning window, N = notice ("No issue on this computer"), · = quiet.
const OUTCOME_MARK = Object.freeze({ [WarnPolicy.OUTCOME.WARN]: "W", [WarnPolicy.OUTCOME.NOTICE]: "N", [WarnPolicy.OUTCOME.QUIET]: "·" });
const VT_UNKNOWN = true; // flows are scored as background.js does when VirusTotal has no verdict
// Next version (3P Matrix 6.2.0): the file type is judged against the user's OS — the sweep scores as on Windows,
// where most DownloadSentinel users are and where most programs run directly (the strictest case for known-good files).
const SWEEP_OS = "win";

const DEFAULT_MOCK_QUAD9 = Object.freeze({ status: "ALLOWED" });
const DEFAULT_MOCK_RDAP  = Object.freeze({ score: 0, label: "established domain (mocked)" });

/**
 * Score one corpus entry using exactly the synchronous signals
 * BrowserProtection.checkHostReputation() would use — Quad9/RDAP mocked.
 */
function toPlainHttp(u) {
    return u.replace(/^https:\/\//i, "http://");
}

function scoreEntry(entry, variant = VARIANT.AS_IS) {
    const http        = variant === VARIANT.PLAIN_HTTP;
    const url         = http ? toPlainHttp(entry.url) : entry.url;
    const originalUrl = http ? toPlainHttp(entry.originalUrl ?? entry.url) : (entry.originalUrl ?? url);
    const filename     = entry.filename ?? "";
    const mime         = entry.mime ?? "";
    const totalBytes   = entry.totalBytes ?? 0;

    const classified = FilenameAnalysis.classifyDownload(url, originalUrl, filename, mime);
    // Not a monitored file type at all — Download Sentinel would never have
    // scored this download in the first place. Report as a pass-through.
    if (!classified) {
        return { classification: "Not monitored", score: 0, breakdown: [], outcome: WarnPolicy.OUTCOME.QUIET };
    }
    const { ext, fileType, isScript, isLinuxLauncher } = classified;
    const shape = DownloadShape.contextOf(classified); // v3.4.0 — R1/R4 inputs, as in checkHostReputation()

    const finalHostname = UrlUtils.getHostname(url);

    const domainHit   = SuspiciousDomains.lookup(finalHostname);
    const tldHit       = AbusedTlds.lookup(finalHostname, UrlUtils.getRegisteredDomain(finalHostname));
    const hostListHit  = HostList.lookup(finalHostname);
    const sketchyUrl    = SketchyUrlCheck.check(url);
    const mimeResult    = MimeCheck.checkMime(ext || shape.visibleExt || "", mime || "");
    const sizeResult    = MimeCheck.checkSize(totalBytes || 0);
    const riskyHosting  = RiskyHostingSites.lookup(finalHostname);
    const doubleExt     = FilenameAnalysis.getDoubleExtension(filename);
    // Next version: the staging checks exactly as BrowserProtection.checkHostReputation() runs them (the sweep left
    // them out until now, so lure words such as "invoice" never counted here).
    const fileCategory = isScript ? "script"
        : (fileType === FilenameAnalysis.FILE_TYPE.UNKNOWN_BINARY ? FilenameAnalysis.FILE_TYPE.EXECUTABLE : fileType);
    const stagingKeywords = StagingCheck.checkKeywords({ finalUrl: url, originalUrl, filename,
        registeredDomain: UrlUtils.getRegisteredDomain(finalHostname), fileCategory });
    const stagingFormat = StagingCheck.checkFormat({ ext, totalBytes, sizeKnown: totalBytes > 0 });

    const quad9 = entry.mockQuad9 ?? DEFAULT_MOCK_QUAD9;
    const rdap  = entry.mockRdap  ?? DEFAULT_MOCK_RDAP;

    // v2.11.0 — Step 5 filename/URL heuristics (RLO, padded double extension,
    // brand homoglyph, URL shortener, referrer mismatch) run INSIDE
    // evaluateHostReputation() itself (see ScoringEngineV2.js), keyed off
    // `filename`/`referrer` below — no separate call needed here, just pass
    // the corpus entry's fields through same as BrowserProtection does.
    const referrer = entry.referrer ?? null;

    const evaluation = ScoringEngineV2.evaluateHostReputation({
        quad9, rdap,
        domainHit, tldHit, hostListHit, stagingKeywords, stagingFormat,
        sketchyUrl, mimeResult, sizeResult, riskyHosting,
        url, originalUrl, fileType, isScript, doubleExt, isLinuxLauncher,
        filename, referrer,
        isUnknownBinary: shape.isUnknownBinary,
        // Next version: as BrowserProtection passes them — the file type × OS base value, the MIME type.
        ext: shape.isUnknownBinary ? "" : (ext || shape.visibleExt || ""),
        os: SWEEP_OS, noClick: null, mime,
        // onCreated-vs-onChanged signal: null for the as-is entry; the
        // HIDDEN_EXT variant (v3.4.0) asks the real builder what it would
        // report had nothing been visible at the start.
        obfuscation: variant === VARIANT.HIDDEN_EXT ? FilenameAnalysis.getObfuscationSignal(null, ext) : null,
    });

    // v3.5.6 — scored as background.js does when VirusTotal does not know the file
    // (the worst case: small signals stack on a dubious source; ScoringEngineV2.hostVerdict).
    const verdict = ScoringEngineV2.hostVerdict(evaluation, VT_UNKNOWN);
    const decision = WarnPolicy.downloadDecision({ entries: verdict.breakdown });   // next version: points, default switches
    return {
        classification: decision.label,      // next version: the label users see follows the decision (WarnPolicy)
        score:          verdict.score,
        breakdown:       verdict.breakdown.map(b => `${b.source}: ${b.score}`),
        entries:         verdict.breakdown,                    // v3.5.2 — raw entries for WarnPolicy
        outcome:         decision.outcome,
        points:          decision.points,
    };
}

// Next version — every flow once (the points rule is the same at every FP level); returns the number of gate failures.
function reportFlows(flows) {
    let failures = 0;
    console.log(`\nflows (${flows.length}) — VirusTotal unknown; W = warning window, N = notice, · = quiet; ✗ = gate failed:`);
    for (const flow of flows) {
        const r = scoreEntry(flow, flow.hiddenExt ? VARIANT.HIDDEN_EXT : VARIANT.AS_IS);
        const warned = r.outcome === WarnPolicy.OUTCOME.WARN;
        const pass = flow.expect === FLOW_EXPECT.FLAG ? warned : !warned;
        if (!pass) failures++;
        const tag = r.classification === "Not monitored" ? "n/m" : r.classification.replace("Probably ", "").slice(0, 5);
        console.log(`  ${pass ? " " : "✗"} ${(flow.expect === FLOW_EXPECT.FLAG ? "⚠ " : "  ") + flow.id.padEnd(38)}` +
                    `${OUTCOME_MARK[r.outcome]} ${String(r.points ?? 0)}pt ${String(r.score).padStart(4)} ${tag.padEnd(5)}  [${r.breakdown.join(", ")}]`);
    }
    return failures;
}

function loadCorpus() {
    if (!existsSync(CORPUS_FILE)) {
        throw new Error(`corpus file not found: ${path.relative(ROOT, CORPUS_FILE)}`);
    }
    return JSON.parse(readFileSync(CORPUS_FILE, "utf8"));
}

function loadBaseline() {
    if (!existsSync(BASELINE_FILE)) return null;
    return JSON.parse(readFileSync(BASELINE_FILE, "utf8"));
}

function buildResults(corpus) {
    const results = { knownGood: {}, stagingSynthetic: {} };
    for (const entry of corpus.knownGood)       results.knownGood[entry.url]       = scoreEntry(entry);
    for (const entry of corpus.stagingSynthetic) results.stagingSynthetic[entry.url] = scoreEntry(entry);
    return results;
}

function main() {
    console.log("── tools/fp-sweep.mjs — false-positive sweep (heuristics plan Step 0) ──\n");

    const corpus  = loadCorpus();
    const results = buildResults(corpus);

    if (SHOULD_UPDATE || !existsSync(BASELINE_FILE)) {
        writeFileSync(BASELINE_FILE, JSON.stringify(results, null, 2) + "\n", "utf8");
        console.log(`Baseline written: ${path.relative(ROOT, BASELINE_FILE)}`);
        console.log(`  knownGood: ${corpus.knownGood.length} entries`);
        console.log(`  stagingSynthetic: ${corpus.stagingSynthetic.length} entries`);
        return;
    }

    const baseline = loadBaseline();
    let regressions = 0;
    let improvements = 0;

    console.log(`knownGood corpus (${corpus.knownGood.length} entries) — must not regress:`);
    for (const entry of corpus.knownGood) {
        const current  = results.knownGood[entry.url];
        const previous  = baseline.knownGood[entry.url];
        const currRank  = LEVEL_RANK[current.classification] ?? 99;
        const prevRank  = previous ? (LEVEL_RANK[previous.classification] ?? 99) : 0;

        if (!previous) {
            console.log(`  + NEW   ${entry.url}\n          → ${current.classification} (${current.score})`);
            continue;
        }
        if (currRank > prevRank) {
            if (entry.acceptedRegression) {
                console.log(`  ~ OK (accepted)  ${entry.url}`);
                console.log(`          ${previous.classification} → ${current.classification} — ${entry.acceptedReason || "(no reason given)"}`);
            } else {
                console.log(`  ✗ REGRESSION  ${entry.url}`);
                console.log(`          ${previous.classification} (${previous.score}) → ${current.classification} (${current.score})`);
                console.log(`          breakdown: ${current.breakdown.join(", ") || "(none)"}`);
                regressions++;
            }
        } else if (currRank < prevRank) {
            console.log(`  ✓ improved  ${entry.url}: ${previous.classification} → ${current.classification}`);
            improvements++;
        }
    }

    // ── v3.4.0 gate 1 (next version: the window) — an as-is knownGood entry must not open the warning window ──
    let absoluteFailures = 0;
    console.log(`\nknownGood window gate — as-is must not open the warning window (points rule):`);
    for (const entry of corpus.knownGood) {
        const current = results.knownGood[entry.url];
        if (current.outcome !== WarnPolicy.OUTCOME.WARN) continue;
        if (entry.acceptedRisk) {
            console.log(`  ~ accepted  ${current.classification} (${current.score})  ${entry.url}`);
            console.log(`          ${entry.acceptedReason || "(no reason given)"}`);
        } else {
            console.log(`  ✗ TOO HIGH  ${current.classification} (${current.score})  ${entry.url}`);
            console.log(`          breakdown: ${current.breakdown.join(", ") || "(none)"}`);
            absoluteFailures++;
        }
    }

    // ── v3.4.0 gate 2: scenario variants (never Malicious) ─────────────────
    let variantFailures = 0;
    for (const variant of [VARIANT.HIDDEN_EXT, VARIANT.PLAIN_HTTP]) {
        console.log(`\nknownGood variant "${variant}" — Malicious fails, Suspicious is listed for review:`);
        for (const entry of corpus.knownGood) {
            const r = scoreEntry(entry, variant);
            const rank = LEVEL_RANK[r.classification] ?? 0;
            if (rank < REVIEW_RANK) continue;
            const failing = rank >= GATE_RANK[variant];
            if (failing) variantFailures++;
            console.log(`  ${failing ? "✗ FAIL  " : "· review"}  ${r.classification} (${r.score})  ${entry.url}  [${r.breakdown.join(", ")}]`);
        }
    }

    const flowFailures = reportFlows(corpus.flows || []);

    console.log(`\nstagingSynthetic corpus (${corpus.stagingSynthetic.length} entries) — informational only, no gate yet (see heuristics plan Step 3 / v2.9.0):`);
    for (const entry of corpus.stagingSynthetic) {
        const current = results.stagingSynthetic[entry.url];
        console.log(`  ${OUTCOME_MARK[current.outcome]} ${current.classification.padEnd(22)} (${String(current.score).padStart(4)})  ${entry.url}`);
    }

    console.log();
    if (absoluteFailures > 0 || variantFailures > 0 || flowFailures > 0) {
        console.log(`✗ fp-sweep FAILED — ${absoluteFailures} knownGood entries at Suspicious or worse, ${variantFailures} variant scores at Malicious, ${flowFailures} flow gate(s) failed. Lower the responsible weight, or mark an as-is entry "acceptedRisk" with an "acceptedReason".`);
        process.exit(1);
    }
    if (regressions > 0) {
        console.log(`✗ fp-sweep FAILED — ${regressions} unexplained knownGood regression(s). Run with --update to accept, or add "acceptedRegression"/"acceptedReason" to the corpus entry if the new signal is correct.`);
        process.exit(1);
    }
    console.log(`✓ fp-sweep passed — no unexplained knownGood regressions (${improvements} improved).`);
}

main();
