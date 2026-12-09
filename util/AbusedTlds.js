"use strict";

/**
 * AbusedTlds.js — next version (owner 2026-12-09, project doc claude/warning-redesign-2026-12-09.md §I.4 / §II.3).
 *
 * "HaGeZi TLD with exceptions": HaGeZi's "The World's Most Abused TLDs" list WITH its exceptions (legitimate sites on
 * those endings). ONE list for the site check and the download check, so both judge a domain ending alike. The data
 * is a copy of the shared list (Shared_Extension_Utilities data/spam-tlds.js → AbusedTlds.default.js, made by
 * tools/sync-shared-lists.mjs — never edit the copy).
 *
 * Every listed ending weighs the same (no own weights): RISK is the 0–100 risk the engines scale.
 *
 * Public interface:
 *   AbusedTlds.RISK                               the one risk value of a listed ending (0–100)
 *   AbusedTlds.lookup(host, registeredDomain)     → { tld, score: RISK } | null — null for an exception or no match
 *
 * Pure: no chrome.* access, no state besides the frozen sets built once at load.
 */
import { SPAM_TLDS, SPAM_TLD_EXCEPTIONS } from "./AbusedTlds.default.js";

export const AbusedTlds = (function () {

    // ── Settings (one place) ────────────────────────────────────────────────────
    const RISK = 60;                  // 0–100: × the engines' TLD base (site check −30; download check: one point)
    const LABEL_SEPARATOR = ".";
    const MAX_TLD_LABELS = 2;         // the list holds one- and two-label endings ("top", "co.com", "cc.cd")

    const TLD_SET = new Set(SPAM_TLDS);
    const EXCEPTION_SET = new Set(SPAM_TLD_EXCEPTIONS);

    function norm(host) { return String(host || "").toLowerCase().replace(/\.$/, ""); }

    // The site or any parent domain is a listed exception.
    function isException(host, registeredDomain) {
        if (registeredDomain && EXCEPTION_SET.has(norm(registeredDomain))) return true;
        const labels = norm(host).split(LABEL_SEPARATOR);
        for (let i = 0; i < labels.length - 1; i++) {
            if (EXCEPTION_SET.has(labels.slice(i).join(LABEL_SEPARATOR))) return true;
        }
        return false;
    }

    // The longest listed ending of the host (two labels before one), or null.
    function endingOf(host) {
        const labels = norm(host).split(LABEL_SEPARATOR);
        for (let n = Math.min(MAX_TLD_LABELS, labels.length - 1); n >= 1; n--) {
            const tld = labels.slice(-n).join(LABEL_SEPARATOR);
            if (TLD_SET.has(tld)) return tld;
        }
        return null;
    }

    function lookup(host, registeredDomain = null) {
        const tld = endingOf(host);
        if (!tld || isException(host, registeredDomain)) return null;
        return { tld, score: RISK };
    }

    return { RISK, lookup };
})();
