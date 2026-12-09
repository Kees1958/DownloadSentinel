"use strict";

/**
 * 3P Matrix (4.5.4): this list ships as a precompiled JSON string in RiskyHostingSites.default.js, rebuilt by
 * tools/build-curated-lists.mjs (registered in its data-sources.json; source: curated (tools/lists-src/RiskyHostingSites.json)).
 * data/… paths below are DownloadSentinel's own (its repo's data/ folder), not 3P Matrix's data/.
 *
 * RiskyHostingSites.js
 *
 * Identifies download URLs hosted on platforms where the main domain is
 * reputable but content is user-uploaded and unvetted, OR platforms with
 * a high historical malware distribution rate.
 *
 * Match modes:
 *   exact: true  — only the specified hostname matches
 *   exact: false — hostname OR any subdomain matches (suffix match)
 *
 * Score guidance:
 *   -15  Reputable platform, accountable users (Dropbox, OneDrive direct)
 *   -10  Accountable platform, auditable content (GitHub CDN subdomains)
 *   -15  Accountable platform, less mainstream (GitLab, Bitbucket, Codeberg)
 *   -20  Requires account, content unvetted (Discord CDN)
 *   -35  Mixed reputation, some moderation (SourceForge, NexusMods, paste sites)
 *   -45  High abuse rate, some anonymous uploads (MEGA, MediaFire, ROM sites)
 *   -55  Primarily used for piracy/cracks (getintopc, softonic-type)
 *   -65  Designed for anonymous uploads (AnonFiles variants)
 *   -70  Cheat/hack forums, game exploit sites
 *   -75  Crack/warez/nulled software sites
 *   -80  Roblox/child-targeted exploit sites (extremely high risk)
 *
 * DOCS/ARCHITECTURE.md, "Filter-data remote-update mechanism" — the raw
 * SITES list now lives in data/RiskyHostingSites.json (single
 * source of truth); this module only holds the lookup LOGIC. See
 * SuspiciousDomains.js's header for the full rationale.
 */
import { RiskyHostingSitesDefaultJson } from "./RiskyHostingSites.default.js";
import { lazyJson } from "./LazyJson.js";

export const RiskyHostingSites = (function () {

    // 3P Matrix 4.5.4 (perf P4): parsed on first lookup, not at service-worker start (util/LazyJson.js).
    const defaultData = lazyJson(RiskyHostingSitesDefaultJson);
    let SITES = null;       // null = use the default (parsed on first use); setData() replaces it
    function data() { return SITES === null ? (SITES = defaultData()) : SITES; }

    // ── 6.2.0 platform rating (owner 2026-12-09, design doc claude/platform-rating-system-design.md §1) ──────────
    // Every entry may carry its two written criteria: barrier (how easy it is to upload) and check (are uploads
    // scanned). The score of a fully rated entry is −(barrier + check) — validated where the list is built
    // (Shared_Extension_Utilities tools/build-curated-lists.mjs). The one-line explanations below are what the
    // warning shows under the platform reason; a criterion that was not checked shows no line.
    // kind: "uploads" (serves nothing but user uploads — every address there is a file), "pages" (a site with its own
    // pages: only its filePaths are files), "download-site" (a known download site: counts only when the user
    // arrived from a strange source), "purpose-built" (cracks/cheats/ROMs: fixed score). No kind = "uploads".
    const KIND = Object.freeze({ UPLOADS: "uploads", PAGES: "pages", DOWNLOAD_SITE: "download-site", PURPOSE_BUILT: "purpose-built" });
    const BARRIER_LINE = Object.freeze({
        "none":          "Anyone can upload here, no account needed.",
        "email":         "Anyone can upload here with just an e-mail address.",
        "email-flagged": "Uploading needs an e-mail, sometimes a phone or bank card.",
        "verified":      "Uploaders here must prove who they are.",
        "publisher":     "Only software publishers can upload here.",
        "closed":        "Nobody can upload here; the site picks the software itself.",
    });
    const CHECK_LINE = Object.freeze({
        "none":    "Files here are not checked for malware.",
        "scanned": "Files here are checked for malware before download.",
    });
    const PATH_SEPARATOR = "/";

    function linesOf(site) {
        return [BARRIER_LINE[site.barrier], CHECK_LINE[site.check]].filter(Boolean);
    }

    function hitOf(site, shownHost) {
        return {
            host: site.host, score: site.score, kind: site.kind || KIND.UPLOADS,
            filePaths: Array.isArray(site.filePaths) ? site.filePaths : [],
            lines: linesOf(site),
            label: `Download hosted on risky file sharing platform (${shownHost})`,
        };
    }

    /**
     * Look up a hostname against the risky hosting sites list.
     *
     * @param {string} hostname  - lowercased hostname from the download URL
     * @returns {{ host, score, kind, filePaths: string[], lines: string[], label } | null}
     */
    function lookup(hostname) {
        if (!hostname) return null;
        const host = hostname.toLowerCase();

        for (const site of data()) {
            if (site.exact) {
                if (host === site.host) return hitOf(site, site.host);
            } else if (host === site.host || host.endsWith("." + site.host)) {
                // Suffix match — catches the domain itself and all subdomains; show the full host
                return hitOf(site, host);
            }
        }
        return null;
    }

    /**
     * 6.2.0 — is this address a FILE on the platform (not one of its own pages)? Every address on an "uploads" host
     * is a file; on a "pages" host only a path that contains one of its filePaths segments
     * (github.com/<owner>/<repo>/releases/download/…, …/raw/…, …/archive/…).
     */
    function isFileAddress(hit, pathname) {
        if (!hit) return false;
        if (hit.kind !== KIND.PAGES) return true;
        const path = String(pathname || "").toLowerCase();
        return hit.filePaths.some((seg) => path.includes(PATH_SEPARATOR + seg + PATH_SEPARATOR));
    }

    function setData(newSites) {
        SITES = newSites;
    }

    function resetToDefault() {
        SITES = null;           // released: the next lookup goes back to the default
    }

    return { KIND, lookup, isFileAddress, setData, resetToDefault };

})();
