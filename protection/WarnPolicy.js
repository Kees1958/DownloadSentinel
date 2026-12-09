"use strict";

// ── WarnPolicy.js ─────────────────────────────────────────────────────────────
// Decides whether a scored download or site gets a WARNING WINDOW (3P Matrix download warning and site dialog,
// DownloadSentinel download warning), a NOTICE, or stays quiet. Single source for both extensions and both checks.
//
// Hierarchy (6.2.0, design doc claude/platform-rating-system-design.md §5c); a higher level is never overruled:
//   1 HARD FACTS     — warn, whatever else, and always the red look:
//                        KNOWN_BAD      a DNS threat-intel block, or ≥ 1 VirusTotal engine flags it
//                        IMPERSONATION  look-alike of a brand/popular site, a brand name on an open platform, or
//                                       (sites) a brand name in a domain on a much-abused TLD
//                        DECEPTION      an explicit trick to hide something: a file that disguises itself (double /
//                                       padded extension, right-to-left trick, type ≠ what the server says) or a
//                                       registered domain starting with "www-"
//   2 SIGNS          — what was found (the checks)
//   3 COMBINING      — CombinationScoring (the score = the label only, for downloads)
//   4 DECISION       — this module
//   5 PRESENTATION   — the warning pages
//
// DOWNLOADS — the points rule (owner 2026-12-09, project doc claude/warning-redesign-2026-12-09.md §I):
//   - The file type on the user's OS is the BASE VALUE (ScoringEngineV2.fileTypeSign, source "FileType"), never a
//     point: a file that cannot run here → NOTICE "No issue on this computer" (the user can switch the notice off).
//     A file without any file type on Windows cannot run there either (owner 2026-12-09, L07 = B) → the notice, but
//     unlike a typed file its points still count (renamed-program trick): 2 points or more → WARN.
//   - Every other sign gives 2, 1 or 0 points (CONFIG.SIGN_POINTS); 2 points or more → WARN, fewer → quiet.
//     Fixed for everyone: the FP reduction level only selects the VirusTotal engines.
// SITES — scores and a line per 3P Matrix protection level (data/constants.js SITE_DIALOG_FROM) + hard facts.
//
// Public interface:
//   WarnPolicy.CHECK, WarnPolicy.EXCEPTION, WarnPolicy.OUTCOME, WarnPolicy.REASON, WarnPolicy.CONFIG
//   WarnPolicy.exceptionsFound(check, entries, { vtMalicious }) -> EXCEPTION[]   (the hard facts present)
//   WarnPolicy.isHardFact(entries, { vtMalicious }) -> boolean
//   WarnPolicy.pointsOf(entries) -> number   (the base value and explained entries never count)
//   WarnPolicy.downloadDecision({ entries, vtMalicious, notRunnableNotice })
//       -> { warn, outcome, reason, points, exceptions, hardFact, label }
//          label (next version, owner 2026-12-09): the verdict users see FOLLOWS THE DECISION, never the score — a label
//          never says more than the window does (CONFIG.LABEL)
//   WarnPolicy.siteDecision({ score, threshold, entries }) -> { warn, threshold, exceptions, hardFact }
//   WarnPolicy.exceptionText(exception) -> plain-language reason
//   WarnPolicy.windowHint() -> the Options sentence about when the download window opens (both extensions)
//
// Pure: no chrome.* access, no state. Dependencies: AppConstants (RDAP young score), DangerousExts (run classes),
// ScoringEngineV2 (the Classification names only).
// ─────────────────────────────────────────────────────────────────────────────
import { APP } from "../util/AppConstants.js";
import { DangerousExts } from "../util/DangerousExts.js";
import { ScoringEngineV2 } from "./ScoringEngineV2.js";   // next version — the label names (Classification)

export const WarnPolicy = (function () {

    const CHECK = Object.freeze({ DOWNLOAD: "download", SITE: "site" });

    const EXCEPTION = Object.freeze({
        KNOWN_BAD:     "known-bad",
        IMPERSONATION: "impersonation",
        DECEPTION:     "deception",
    });

    // Download outcomes: the glue opens the warning window (WARN), the light notice (NOTICE) or nothing (QUIET).
    const OUTCOME = Object.freeze({ WARN: "warn", NOTICE: "notice", QUIET: "quiet" });
    // Why — the warning pages pick their wording by this.
    const REASON = Object.freeze({
        HARD_FACT:    "hard-fact",
        POINTS:       "points",         // 2 points or more
        NOT_RUNNABLE: "not-runnable",   // cannot run on this computer → "No issue on this computer"
        FEW_SIGNS:    "few-signs",      // quiet: fewer points than CONFIG.WARN_FROM_POINTS
    });

    // ─────────────────────────────────────────────────────────────────────────
    // CONFIG — every knob, one place.
    // ─────────────────────────────────────────────────────────────────────────
    const CONFIG = Object.freeze({
        // The hard facts are the same for both checks (a site link can show a disguised file name too).
        EXCEPTIONS_FOR: Object.freeze({
            [CHECK.DOWNLOAD]: Object.freeze([EXCEPTION.KNOWN_BAD, EXCEPTION.IMPERSONATION, EXCEPTION.DECEPTION]),
            [CHECK.SITE]:     Object.freeze([EXCEPTION.KNOWN_BAD, EXCEPTION.IMPERSONATION, EXCEPTION.DECEPTION]),
        }),

        // Sources per hard fact (sources are the scoring entries' `source`).
        KNOWN_BAD_SOURCES:     Object.freeze(["DnsThreat"]),
        IMPERSONATION_SOURCES: Object.freeze(["LookalikeDomain", "PlatformBrand", "BrandOnAbusedTld"]),
        DECEPTION_SOURCES:     Object.freeze(["DoubleExtension", "PaddedDoubleExtension", "RloObfuscation", "MimeCheck", "WwwDomain"]),
        VT_FLAGGED_MIN:        1,     // VirusTotal "malicious" engine count that counts as KNOWN_BAD

        // ── Points rule (downloads) ──────────────────────────────────────────
        WARN_FROM_POINTS:      2,                 // the window opens at this many points (fixed for every user)
        BASE_SOURCE:           "FileType",        // the base value — never a point
        // Points per sign source. A negative sign whose source is not listed counts UNLISTED_POINTS (safe side).
        SIGN_POINTS: Object.freeze({
            // 2 — serious
            DomainList: 2,          // Curated DDNS
            HostList: 2,            // Combined hosts
            Obfuscation: 2,         // the file type changed category (e.g. .zip → .exe)
            ExtensionlessBinary: 2, // large / huge file without a type from a file-sharing site
            UrlCredentials: 2,      // user name / password inside the link (a disguise trick)
            // 1 — small
            TldList: 1,             // HaGeZi TLD with exceptions
            RiskyHosting: 1,        // a file-sharing / open platform
            MessageOrigin: 1,       // link opened from a chat or webmail page
            ProtocolCheck: 1,       // plain HTTP
            ProtocolDowngrade: 1,   // HTTPS → HTTP (same fact as HTTP: SIGN_GROUPS)
            RedirectChain: 1,
            DownloadNoClick: 1,
            HiddenExtension: 1,
            SketchyUrl: 1,          // incl. CMS folders (WordPress uploads …)
            StagingKeywords: 1,     // lure words ("invoice", "crack" …)
            IpAddressCheck: 1,
            NonStandardPort: 1,
            UrlShortener: 1,
            // 0 — explanation only
            FileType: 0,
            ReferrerMismatch: 0,    // the file comes from another site than the page (normal for mirrors / CDNs)
            SizeCheck: 0,           // too big for VirusTotal — says nothing bad about the file
            StagingFormat: 0,       // the file format is part of the base value
            EstablishedSite: 0,
        }),
        UNLISTED_POINTS:       1,
        // Domain age (RDAP): very new (≤ APP.RDAP_YOUNG_DAYS) = 2 points; 1–3 months = 1; no date published = 0
        // (owner 2026-12-09 — the entry's meta.noDate).
        RDAP_SOURCE:           "RDAP",
        RDAP_YOUNG_AT:         APP.RDAP_YOUNG_SCORE,
        RDAP_YOUNG_POINTS:     2,
        RDAP_RECENT_POINTS:    1,
        RDAP_NO_DATE_POINTS:   0,
        // Signs that are one fact: only the highest of a group counts.
        SIGN_GROUPS: Object.freeze({ ProtocolCheck: "http", ProtocolDowngrade: "http" }),

        // The label users see, from the decision (next version, owner 2026-12-09 — "a label never says more than the
        // window"): hard fact → Malicious; a warning by points → Suspicious; 1 point → Inconclusive; 0 → Safe.
        LABEL: Object.freeze({
            HARD_FACT:    ScoringEngineV2.Classification.PROBABLY_MALICIOUS,
            WARN:         ScoringEngineV2.Classification.PROBABLY_SUSPICIOUS,
            ONE_POINT:    ScoringEngineV2.Classification.PROBABLY_QUESTIONABLE,
            NO_POINTS:    ScoringEngineV2.Classification.PROBABLY_SAFE,
            NOT_RUNNABLE: "No issue on this computer",
        }),

        // Options-page sentence (both extensions).
        WINDOW_HINT: "A warning window opens when 2 or more warning signs are found; known threats and disguised files always get one.",

        EXCEPTION_TEXT: Object.freeze({
            [EXCEPTION.KNOWN_BAD]:     "flagged as malicious by a threat-intelligence service",
            [EXCEPTION.IMPERSONATION]: "imitates a brand or a popular site",
            [EXCEPTION.DECEPTION]:     "uses a trick to hide what it really is",
        }),
    });

    function isCountable(entry) {
        return !!entry && (entry.score ?? 0) < 0 && !entry.explained;
    }

    function hasSource(entries, sources) {
        return entries.some(e => isCountable(e) && sources.includes(e.source));
    }

    const DETECT = Object.freeze({
        [EXCEPTION.KNOWN_BAD]:     (entries, ctx) => hasSource(entries, CONFIG.KNOWN_BAD_SOURCES)
                                                     || (ctx.vtMalicious ?? 0) >= CONFIG.VT_FLAGGED_MIN,
        [EXCEPTION.IMPERSONATION]: (entries) => hasSource(entries, CONFIG.IMPERSONATION_SOURCES),
        [EXCEPTION.DECEPTION]:     (entries) => hasSource(entries, CONFIG.DECEPTION_SOURCES),
    });

    function exceptionsFound(check, entries, ctx = {}) {
        const list = Array.isArray(entries) ? entries : [];
        return (CONFIG.EXCEPTIONS_FOR[check] || []).filter(ex => DETECT[ex](list, ctx));
    }

    function isHardFact(entries, ctx = {}) {
        return exceptionsFound(CHECK.SITE, entries, ctx).length > 0;
    }

    // Points of one sign (0 for the base value, explained entries and positive scores).
    function pointsOfEntry(entry) {
        if (!isCountable(entry) || entry.source === CONFIG.BASE_SOURCE) return 0;
        if (entry.source === CONFIG.RDAP_SOURCE) {
            if (entry.meta?.noDate) return CONFIG.RDAP_NO_DATE_POINTS;
            return entry.score <= CONFIG.RDAP_YOUNG_AT ? CONFIG.RDAP_YOUNG_POINTS : CONFIG.RDAP_RECENT_POINTS;
        }
        return CONFIG.SIGN_POINTS[entry.source] ?? CONFIG.UNLISTED_POINTS;
    }

    function pointsOf(entries) {
        const byKey = new Map();   // group (or source) → highest points
        for (const e of Array.isArray(entries) ? entries : []) {
            const pts = pointsOfEntry(e);
            if (pts <= 0) continue;
            const key = CONFIG.SIGN_GROUPS[e.source] ?? e.source;
            byKey.set(key, Math.max(byKey.get(key) ?? 0, pts));
        }
        let total = 0;
        for (const pts of byKey.values()) total += pts;
        return total;
    }

    /**
     * The download decision (points rule).
     * @param {object} p
     * @param {Array}  p.entries            the scoring entries (breakdown)
     * @param {number} [p.vtMalicious]      VirusTotal "malicious" engine count
     * @param {boolean} [p.notRunnableNotice] false = the user switched the "cannot run here" notice off
     */
    function downloadDecision({ entries = [], vtMalicious = 0, notRunnableNotice = true } = {}) {
        const list = Array.isArray(entries) ? entries : [];
        const exceptions = exceptionsFound(CHECK.DOWNLOAD, list, { vtMalicious });
        const points = pointsOf(list);
        function result(outcome, reason) {
            return { warn: outcome === OUTCOME.WARN, outcome, reason, points, exceptions,
                     hardFact: exceptions.length > 0, label: labelFor(outcome, reason, points) };
        }
        if (exceptions.length > 0) return result(OUTCOME.WARN, REASON.HARD_FACT);
        const base = list.find(e => e && e.source === CONFIG.BASE_SOURCE);
        const noFileType = !!base?.meta?.noFileType;
        if (noFileType && points >= CONFIG.WARN_FROM_POINTS) return result(OUTCOME.WARN, REASON.POINTS);
        if (noFileType || base?.meta?.runClass === DangerousExts.RUN.NONE) {
            return result(notRunnableNotice ? OUTCOME.NOTICE : OUTCOME.QUIET, REASON.NOT_RUNNABLE);
        }
        return points >= CONFIG.WARN_FROM_POINTS ? result(OUTCOME.WARN, REASON.POINTS) : result(OUTCOME.QUIET, REASON.FEW_SIGNS);
    }

    // The label of a decision (CONFIG.LABEL) — the window and the label always agree.
    function labelFor(outcome, reason, points) {
        if (reason === REASON.HARD_FACT) return CONFIG.LABEL.HARD_FACT;
        if (reason === REASON.NOT_RUNNABLE) return CONFIG.LABEL.NOT_RUNNABLE;
        if (outcome === OUTCOME.WARN) return CONFIG.LABEL.WARN;
        return points > 0 ? CONFIG.LABEL.ONE_POINT : CONFIG.LABEL.NO_POINTS;
    }

    function siteDecision({ score, threshold, entries = [] }) {
        const exceptions = exceptionsFound(CHECK.SITE, entries);
        const line = threshold ?? null;                       // null = always warn (unchanged since 4.4.1)
        const byScore = line === null || (typeof score === "number" && score <= line);
        return { warn: byScore || exceptions.length > 0, threshold: line, exceptions, hardFact: exceptions.length > 0 };
    }

    function exceptionText(exception) {
        return CONFIG.EXCEPTION_TEXT[exception] ?? exception;
    }

    function windowHint() {
        return CONFIG.WINDOW_HINT;
    }

    return { CHECK, EXCEPTION, OUTCOME, REASON, CONFIG, exceptionsFound, isHardFact, pointsOf, downloadDecision,
             siteDecision, exceptionText, windowHint };
})();
