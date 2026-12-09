"use strict";

// ── DeliveryContext.js ────────────────────────────────────────────────────────
// v3.5.0 — context step between "every signal scored" and "signals combined"
// (ScoringEngineV2.evaluateHostReputation). Reasons about the download as a
// real-world delivery instead of a pile of independent numbers:
//
//   1. EXPLAIN — a route quirk (unrelated referrer, extension hidden until the
//      file landed, short link, link from a chat, HTTPS→HTTP via a mirror) is
//      "explained" when a hard anchor shows it is how this delivery normally
//      works (util/DeliveryPatterns.js: vendor-owned delivery host, mirror
//      network, the platform's own download link). Explained signals are
//      still shown, at score 0 with the reason, but do not count.
//      Never when anything is wrong with WHO sends the file (identity lists,
//      domain age, TLD) — except that a platform's own download link may be
//      explained on that platform's risky-host entry (the risky score stays).
//      Never for WHAT the file is (disguise, format, content).
//   2. (3P Matrix 6.2.0, owner 2026-12-09, option A: the weak-signal CLUSTER — several small oddities summed into
//      one signal — is removed; small signs add up only by CombinationScoring's own rule: on a dubious source,
//      without VirusTotal.)
//   3. CREDIT — "established, well-known site": a small positive score when
//      the host is on the top-sites list, HTTPS, DNS-resolved, and nothing is
//      wrong with WHO or WHAT. Applied after combination; never cancels a
//      deception signal (it does not apply when one exists).
//
// Next version (owner 2026-12-09): both steps always run — the FP reduction level only selects the VirusTotal
// engines (the per-level strategy is gone).
//
// Public interface:
//   DeliveryContext.CONFIG
//   DeliveryContext.apply({ results, url, originalUrl })
//       -> { scoring, display }
//          scoring: entries to combine (explained ones removed)
//          display: every entry for the breakdown (explained ones at 0 + reason)
//   DeliveryContext.creditFor({ scoring, url, isHttps, dnsResolved, isTopSite })
//       -> credit entry { score, label, source } | null
//
// Pure: no chrome.* access, no shared mutable state; input arrays are never
// mutated (entries are copied before being changed).
// Dependencies: CombinationScoring.js (families/questions), DeliveryPatterns.js.
// ─────────────────────────────────────────────────────────────────────────────
import { CombinationScoring } from "./CombinationScoring.js";
import { DeliveryPatterns } from "../util/DeliveryPatterns.js";

export const DeliveryContext = (function () {

    const QUESTION   = CombinationScoring.QUESTION;
    const questionOf = CombinationScoring.questionOf;

    // ─────────────────────────────────────────────────────────────────────────
    // CONFIG — every knob of this step, in one place.
    // ─────────────────────────────────────────────────────────────────────────
    const CONFIG = Object.freeze({
        ESTABLISHED_SITE_CREDIT:     10,       // positive score of the credit

        // Route signals and what can explain each. Keys are breakdown sources.
        //   vendor   final download host is vendor-owned (DeliveryPatterns.vendorOf)
        //   mirror   the ORIGINAL url is a mirror-network redirector
        //   platform the original or final url is a platform's own download link
        EXPLAINABLE: Object.freeze({
            ReferrerMismatch:  Object.freeze(["vendor"]),
            UrlShortener:      Object.freeze(["vendor"]),
            MessageOrigin:     Object.freeze(["vendor"]),
            HiddenExtension:   Object.freeze(["vendor", "platform"]),
            ProtocolDowngrade: Object.freeze(["mirror"]),
        }),
        // Warning-page wording (plain language, one place). An explained row
        // shows EXPLAINED_TEXT + " — normal for <reason>"; the original label
        // is kept on the entry as `rawLabel`.
        EXPLAINED_TEXT: Object.freeze({
            ReferrerMismatch:  "Downloaded from a different site than the page you came from",
            UrlShortener:      "Opened through a short link",
            MessageOrigin:     "Link opened from a chat or webmail page",
            HiddenExtension:   "No file extension visible in the link",
            ProtocolDowngrade: "Switched from HTTPS to HTTP during the download",
        }),
        // WHO sources a "platform" explanation may coexist with (the risky-host
        // entry of that very platform); every other WHO signal still blocks.
        PLATFORM_TOLERATED_WHO: Object.freeze(new Set(["RiskyHosting"])),
    });

    function isNegative(entry) { return (entry.score ?? 0) < 0; }

    // The anchors present for this download, computed once.
    function anchorsFor(url, originalUrl) {
        const vendor   = DeliveryPatterns.vendorOf(url);
        const mirror   = originalUrl && originalUrl !== url ? DeliveryPatterns.mirrorNetworkOf(originalUrl) : null;
        const platform = DeliveryPatterns.platformDownloadLinkOf(originalUrl) || DeliveryPatterns.platformDownloadLinkOf(url);
        return { vendor, mirror, platform };
    }

    function reasonFor(kind, anchors) {
        if (kind === "vendor"   && anchors.vendor)   return `${anchors.vendor} downloads`;
        if (kind === "mirror"   && anchors.mirror)   return `the ${anchors.mirror}`;
        if (kind === "platform" && anchors.platform) return `${anchors.platform}'s own download link`;
        return null;
    }

    // ── 1. EXPLAIN ───────────────────────────────────────────────────────────
    function explain(results, anchors) {
        const whoSources = results.filter(r => isNegative(r) && questionOf(r.source) === QUESTION.WHO).map(r => r.source);
        const anyWho     = whoSources.length > 0;
        const onlyTolerated = anyWho && whoSources.every(s => CONFIG.PLATFORM_TOLERATED_WHO.has(s));

        return results.map(entry => {
            const kinds = CONFIG.EXPLAINABLE[entry.source];
            if (!kinds || !isNegative(entry)) return entry;
            for (const kind of kinds) {
                const allowed = !anyWho || (kind === "platform" && onlyTolerated);
                const reason  = allowed ? reasonFor(kind, anchors) : null;
                if (reason) {
                    const text = CONFIG.EXPLAINED_TEXT[entry.source] ?? entry.label;
                    return { ...entry, score: 0, explained: true, rawScore: entry.score, rawLabel: entry.label,
                             label: `${text} — normal for ${reason}` };
                }
            }
            return entry;
        });
    }

    function apply({ results, url, originalUrl = null }) {
        const anchors   = anchorsFor(url, originalUrl);
        const display   = explain(results, anchors);
        const scoring   = display.filter(e => !e.explained);
        return { scoring, display };
    }

    // ── 3. CREDIT ────────────────────────────────────────────────────────────
    function creditFor({ scoring, url, isHttps, dnsResolved, isTopSite }) {
        if (!isHttps || !dnsResolved || !isTopSite) return null;
        const blocked = scoring.some(r => isNegative(r)
            && (questionOf(r.source) === QUESTION.WHO || questionOf(r.source) === QUESTION.WHAT));
        if (blocked) return null;
        let host = "";
        try { host = new URL(url).hostname; } catch { /* label falls back to no host */ }
        return {
            score:  CONFIG.ESTABLISHED_SITE_CREDIT,
            label:  `Established, well-known site${host ? ` (${host})` : ""} with nothing wrong about the sender or the file`,
            source: "EstablishedSite",
        };
    }

    return { CONFIG, apply, creditFor };
})();
