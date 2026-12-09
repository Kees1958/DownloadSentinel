"use strict";

/**
 * SketchyUrlCheck.js
 *
 * Heuristic analysis of a download URL's structural properties.
 * Returns a score 0–100 (0 = nothing suspicious, 100 = maximally sketchy).
 *
 * Checks performed (in order):
 *   1. IP address as host                          → handled by IpAddressCheck in ScoringEngineV2
 *   2. Punycode (xn--) — homograph/lookalike trick → SCORES.PUNYCODE
 *   3. Excessive subdomains (> 3 labels)           → SCORES.EXCESSIVE_SUBDOMAINS
 *   4. Brand impersonation in hostname             → SCORES.BRAND_IMPERSONATION per matched brand
 *   4a. Fuzzy (typo) brand impersonation           → SCORES.FUZZY_BRAND_IMPERSONATION per matched brand
 *   5. Lookalike character substitution            → SCORES.LOOKALIKE_CHAR (generic + brand normalisation)
 *   6. Opaque/parameterised download path          → SCORES.OPAQUE_PATH
 *   7. (6.2.0: moved out — wwwDashDomain() is a level-1 hard fact of its own, not a score here)
 *   8. Odd domain-name shape (long, many hyphens,   → SCORES.DOMAIN_SHAPE, once (3P Matrix next version)
 *      "--" outside punycode, underscore)
 *   9. A file served from a WordPress system folder → SCORES.WORDPRESS_SYSTEM_FILE (3P Matrix next version)
 *      (downloads; pages use hackedWordPressPage() — 3P Matrix core/site-scorer.js scores that itself)
 *      Next version (owner 2026-12-09): also a file from a Joomla / Drupal / Magento CODE folder (CMS_FOLDERS);
 *      pages there: hackedCmsPage().
 *
 * Dropped vs. original sketch:
 *   - Brand name in path  (too much noise)
 *   - Urgency words in path (too much noise)
 *   - Special characters in hostname (too much noise)
 *   - Suspicious TLD (scored as a separate host-reputation check in ScoringEngineV2)
 *
 * V2.4.1: the generic lookalike-character check (item 5) was temporarily
 * disabled because it flagged legitimate trailing-digit hostnames like
 * "download3.operacdn.com" (numbered mirrors/CDN pool servers). Fixed and
 * re-enabled — see hasLookalikeChar() below for the corrected boundary rules.
 *
 * V2.6.1: added item 4a, fuzzy (edit-distance) brand-name matching, and
 * expanded the BRANDS table from 29 to ~110 entries (Interbrand Best Global
 * Brands 2025 + Comparably Top 1000 Brands 2022). Exact substring matching
 * (item 4) only catches a correctly-spelled brand name in a suspicious
 * position; it does not catch a genuine misspelling like "gooogle.com" or
 * "microsft.com" used as the whole domain — that is what item 4a adds.
 * Scope limit: item 4a compares each hostname LABEL as a whole against each
 * brand keyword, so it catches a bare typo'd domain but not a typo combined
 * with a suffix (e.g. "micrsoft-support.com") — that would need a more
 * expensive sliding-window comparison, deliberately not implemented here to
 * keep this addition proportionate; item 4 (exact match) already covers the
 * suffix case when the brand name itself is spelled correctly.
 *
 * V3.2.0 (3P Matrix alignment §2): items 4/4a now delegate to the shared
 * util/Brands.js — the ~540-keyword merged list (was this file's own
 * ~113-entry BRANDS table plus BrandDomains.json's separately-grown
 * 22-entry list) — instead of a local table and substring match. Brands.js
 * also switches matching from bare substring (`host.includes(keyword)`) to
 * separate dot/hyphen-split WORDS, so "google" no longer matches
 * "googleusercontent" and "apple" no longer matches "pineapple" (measured
 * false-alarm rate on a 215,348-site CrUX sample: 1.05% substring -> 0.82%
 * separate-words + wholeNameOnly + fuzzy>=7 — see that module's header).
 */
import { UrlUtils } from "../util/UrlUtils.js"; // getHostname()/getRegisteredDomain() — see that file
import { Brands } from "../util/Brands.js";
import { DangerousExts } from "../util/DangerousExts.js";   // 6.2.0: the one extension list

export const SketchyUrlCheck = (function () {

    // ── Score weights ──────────────────────────────────────────────────────────
    // All point contributions for this file's checks, gathered here per project
    // convention (single source of truth for magic numbers, with rationale).
    const SCORES = Object.freeze({
        PUNYCODE:               30, // xn-- prefix — homograph/lookalike domain trick
        EXCESSIVE_SUBDOMAINS:   10, // hostname has > 3 dot-separated labels
        BRAND_IMPERSONATION:    15, // per matched brand keyword, on a non-canonical host
        FUZZY_BRAND_IMPERSONATION: 12, // per typo'd brand keyword — slightly lower than an
                                        // exact match since edit-distance matching is inherently
                                        // less certain (a coincidental near-miss is more plausible
                                        // than a coincidental exact substring)
        // LOOKALIKE_CHAR removed v3.2.0 — see check 5's comment in check() below.
        OPAQUE_PATH:            20, // script endpoint / query-param delivery, no visible extension
        // 3P Matrix next version (owner 2026-12-07): a host name shaped the way throw-away
        // phishing hosts are — very long, many hyphens, "--" outside punycode, or an underscore. Counted ONCE however
        // many shapes match. A small signal: 45 → Math.round(0.45 × HOST_SKETCHY_URL_BASE −35) = −16, just past
        // CombinationScoring's STACK_MIN_SIGNAL (−15) — it adds up with other signs (small-signal rule), never warns alone.
        DOMAIN_SHAPE:           45,
        // 3P Matrix next version: a file served from a WordPress SYSTEM folder (wp-includes, wp-admin, a plugin or
        // theme folder) or /.well-known/ — where kits on hacked sites drop their payload. Not wp-content/uploads:
        // real WordPress sites serve their own downloads there. Small signal, same weight as DOMAIN_SHAPE.
        WORDPRESS_SYSTEM_FILE:  45
    });
    // Next version (owner 2026-12-09, design doc claude/platform-rating-system-design.md §5.10, option A; source
    // claude/cms-system-folders-research.md) — Joomla, Drupal and Magento folders, ONLY names typical of one CMS (the
    // check judges the link before the page loads, so it cannot know the CMS). page: a web page there (.php .phtml
    // .htm .html — never an extensionless route) warns like the WordPress rule. file: a file there is the small
    // download signal of item 9; upload folders (Drupal /sites/…/files/, Magento /pub/media/, /media/catalog/) are
    // page-only — real sites serve their own downloads from them. Generic names (/images/, /media/, /modules/ …) stay
    // out on purpose. Lower-case path; `shown` is the folder named in the explanation line.
    const CMS_FOLDERS = Object.freeze([
        { cms: "Joomla",  re: /\/administrator\/(?:components|modules|templates|manifests)\//, page: true,  file: true,  shown: "/administrator/…/" },
        { cms: "Joomla",  re: /\/components\/com_[a-z0-9_-]+\//,                     page: true,  file: true,  shown: "/components/com_…/" },
        { cms: "Joomla",  re: /\/media\/com_[a-z0-9_-]+\//,                          page: true,  file: true,  shown: "/media/com_…/" },
        { cms: "Joomla",  re: /\/modules\/mod_[a-z0-9_-]+\//,                        page: true,  file: true,  shown: "/modules/mod_…/" },
        { cms: "Joomla",  re: /\/images\/stories\//,                                 page: true,  file: false, shown: "/images/stories/" },
        { cms: "Drupal",  re: /\/sites\/all\/(?:modules|themes)\//,                 page: true,  file: true,  shown: "/sites/all/…/" },
        { cms: "Drupal",  re: /\/core\/(?:modules|themes|misc)\//,                   page: true,  file: true,  shown: "/core/…/" },
        { cms: "Drupal",  re: /\/sites\/[^/]+\/files\//,                            page: true,  file: false, shown: "/sites/…/files/" },
        { cms: "Magento", re: /\/pub\/static\//,                                     page: true,  file: true,  shown: "/pub/static/" },
        { cms: "Magento", re: /\/js\/mage\//,                                        page: true,  file: true,  shown: "/js/mage/" },
        { cms: "Magento", re: /\/skin\/frontend\//,                                  page: true,  file: false, shown: "/skin/frontend/" },
        { cms: "Magento", re: /\/skin\//,                                             page: false, file: true,  shown: "/skin/" },
        { cms: "Magento", re: /\/pub\/media\//,                                      page: true,  file: false, shown: "/pub/media/" },
        { cms: "Magento", re: /\/media\/catalog\/product\//,                        page: true,  file: false, shown: "/media/catalog/product/" },
    ]);
    const CMS_PAGE_RE = /\.(?:php|phtml|html?)$/;                                     // a web page, never an extensionless route
    // Item 8 — domain shape thresholds (host name as typed, lower case).
    const DOMAIN_SHAPE = Object.freeze({
        LONG_HOST_CHARS:   60,      // longer host names are rare outside cloud-storage endpoints
        MANY_HYPHENS:       5,      // hyphens in the whole host name
        DOUBLE_HYPHEN:     "--",    // allowed only in punycode labels ("xn--")
        PUNYCODE_PREFIX:   "xn--",
        UNDERSCORE:        "_"      // not valid in a host name; browsers accept it in subdomains
    });
    // Items 9 and hackedWordPressPage() — WordPress folders (lower-case path prefixes).
    const WP_SYSTEM_FOLDERS = Object.freeze(["/wp-includes/", "/wp-admin/", "/wp-content/plugins/", "/wp-content/themes/"]);
    const WP_PAGE_FOLDERS   = Object.freeze(["/wp-includes/", "/wp-content/"]);      // any page-like file below these
    const WP_ADMIN_FOLDER   = "/wp-admin/";                                          // the real admin is .php: only .htm(l) pages count
    const WELL_KNOWN_FOLDER = "/.well-known/";
    // /.well-known/ names a browser or a service legitimately opens (Chrome's "change password" button opens the first).
    const WELL_KNOWN_EXEMPT = Object.freeze(["change-password", "openid-configuration", "oauth-authorization-server",
                                            "webfinger", "nodeinfo", "host-meta", "acme-challenge/"]);
    const PAGE_LIKE_RE = /(?:\/|\/[^/.]+|\.(?:php|html?|shtml))$/;               // a folder, no extension, or a web page
    const HTML_PAGE_RE = /\.html?$/;
    const WWW_DASH_PREFIX = "www-";
    const WWW_DASH_EXEMPT_SUFFIXES = Object.freeze([".translate.goog"]);   // proxies that name hosts this way

    // v3.2.0 (3P Matrix alignment §0.1): how many labels IN FRONT OF THE
    // REGISTERED DOMAIN count as "excessive subdomains". Counting raw
    // dot-separated labels (the old rule, "> 3 labels total") wrongly
    // flagged every multi-label-suffix host as suspicious purely for having
    // a public suffix with more than one label — "news.bbc.co.uk" (1 real
    // subdomain label: "news") and in fact every ".co.uk"/".com.br"/etc.
    // site landed over the old threshold for no reason connected to actual
    // subdomain depth. Counting only labels before the registered domain
    // (UrlUtils.getRegisteredDomain) fixes this; 3 is unchanged as "that's
    // unusually deep for a normal download link".
    const EXCESSIVE_SUBDOMAIN_LABELS = 3;

    // ── Main function ──────────────────────────────────────────────────────────

    /**
     * Analyse a URL string for suspicious structural patterns.
     *
     * @param {string} inputUrl
     * @returns {{ score: number, signals: string[] }}
     *   score   — 0 (nothing suspicious) to 100 (maximally sketchy)
     *   signals — human-readable descriptions of triggered checks
     */
    function check(inputUrl) {
        let score     = 0;
        const signals = [];

        let url;
        try {
            url = new URL(inputUrl);
        } catch {
            // Unparseable URL — no score
            return { score: 0, signals: [] };
        }

        const host = UrlUtils.getHostname(inputUrl) || "";

        // ── 1. IP address — handled by IpAddressCheck in ScoringEngineV2 ──────

        // ── 2. Punycode ──────────────────────────────────────────────────────
        if (host.includes("xn--")) {
            score += SCORES.PUNYCODE;
            signals.push(`Punycode detected — possible lookalike domain (+${SCORES.PUNYCODE})`);
        }

        // ── 3. Excessive subdomains ──────────────────────────────────────────
        // Count only labels in front of the registered domain (v3.2.0 — see
        // EXCESSIVE_SUBDOMAIN_LABELS above for why a raw label count was wrong).
        {
            const registeredDomain = UrlUtils.getRegisteredDomain(host) || host;
            const hostLabelCount       = host ? host.split(".").length : 0;
            const registeredLabelCount = registeredDomain.split(".").length;
            const subdomainLabelCount = Math.max(0, hostLabelCount - registeredLabelCount);
            if (subdomainLabelCount >= EXCESSIVE_SUBDOMAIN_LABELS) {
                score += SCORES.EXCESSIVE_SUBDOMAINS;
                signals.push(`Excessive subdomains: ${subdomainLabelCount} levels before the registered domain (+${SCORES.EXCESSIVE_SUBDOMAINS})`);
            }
        }

        // ── 4. Brand impersonation (exact) ────────────────────────────────────
        // ── 4a. Brand impersonation (fuzzy — typo of a brand name) ────────────
        // v3.2.0 (3P Matrix alignment §2): delegates to the shared
        // util/Brands.js — see that module's header. matchBrand() already
        // skips a host that is itself a known brand domain (or subdomain),
        // so there's no separate "is this a legitimate brand host" gate
        // needed here any more (that used to be isKnownLegitimateBrandHost()
        // — now Brands.isExemptHost(), called internally by both match
        // functions below).
        const brandMatch = Brands.matchBrand(host);
        if (brandMatch) {
            score += SCORES.BRAND_IMPERSONATION;
            signals.push(`Brand impersonation: "${brandMatch.keyword}" in hostname (+${SCORES.BRAND_IMPERSONATION})`);
        } else {
            const fuzzyMatch = Brands.matchBrandFuzzy(host);
            if (fuzzyMatch) {
                score += SCORES.FUZZY_BRAND_IMPERSONATION;
                signals.push(`Possible typo of brand "${fuzzyMatch.keyword}" in hostname (+${SCORES.FUZZY_BRAND_IMPERSONATION})`);
            }
        }

        // ── 5. Generic lookalike-character substitution ──────────────────────
        // v3.2.0 (3P Matrix alignment §1): REMOVED, along with
        // SCORES.LOOKALIKE_CHAR above. Folded into the new
        // protection/LookalikeDomainCheck.js, which replaces this check plus
        // FilenameUrlHeuristics.checkBrandHomoglyph/checkLookalikeTopSite
        // with one unified, multi-step look-alike test (see that module).

        // ── 6. Opaque / parameterised download path ──────────────────────────
        // Legitimate software distribution almost always serves files with a
        // meaningful filename in the URL path (e.g. /files/setup.exe).
        // A path that ends in a script endpoint (?id=, .php, .aspx, /download)
        // with no filename extension is a common pattern for redirect-chain
        // malware delivery and drive-by downloads.
        // Skip check if the path already has a visible dangerous extension —
        // those are caught by the extension classifier, not this heuristic.
        const pathname = url.pathname.toLowerCase();
        // 6.2.0: the one extension list (DangerousExts.js) — was a typed copy of 17 extensions here.
        const hasVisibleExt = hasListedExtension(pathname);
        if (!hasVisibleExt) {
            const opaquePatterns = [
                /[?&](id|file|dl|download|token|key|hash)=/i,  // query param delivery
                /\/(download|dl|get|serve|fetch)(\/|$)/i,      // generic download endpoint
                /\.(php|aspx|asp|cfm|cgi|jsp)(\/|$|\?)/i,     // server-side script endpoint
            ];
            for (const pattern of opaquePatterns) {
                if (pattern.test(url.href)) {
                    score += SCORES.OPAQUE_PATH;
                    signals.push(`Opaque download path — file served via script or parameter (+${SCORES.OPAQUE_PATH})`);
                    break; // one signal per URL, no stacking
                }
            }
        }

        // ── 7. Registered domain starting with "www-" — 6.2.0: no longer scored here. It is a level-1 hard fact
        //       ("an explicit trick to hide something", owner 2026-12-09): see wwwDashDomain(), its own signal. ──

        // ── 8. Odd domain-name shape (3P Matrix next version) ─────────────────
        {
            const reasons = domainShapeReasons(host);
            if (reasons.length) {
                score += SCORES.DOMAIN_SHAPE;
                signals.push(`Unusual domain name: ${reasons.join(", ")} (+${SCORES.DOMAIN_SHAPE})`);
            }
        }

        // ── 9. File from a WordPress system folder (3P Matrix next version) ───
        {
            const folder = wordPressSystemFolderOf(pathname);
            if (folder) {
                score += SCORES.WORDPRESS_SYSTEM_FILE;
                signals.push(`File served from a WordPress system folder (${folder}) — where kits on hacked sites drop files (+${SCORES.WORDPRESS_SYSTEM_FILE})`);
            } else {
                const cms = cmsFolderOf(pathname, "file");           // next version: Joomla / Drupal / Magento code folder
                if (cms) {
                    score += SCORES.WORDPRESS_SYSTEM_FILE;
                    signals.push(`File served from a ${cms.cms} system folder (${cms.shown}) — where kits on hacked sites drop files (+${SCORES.WORDPRESS_SYSTEM_FILE})`);
                }
            }
        }

        return { score: Math.max(0, Math.min(100, score)), signals };
    }

    // Path ends in an extension from the one list (harmful or archive)? Lower-case path.
    function hasListedExtension(pathname) {
        const last = pathname.slice(pathname.lastIndexOf("/") + 1);
        const dot = last.lastIndexOf(".");
        if (dot < 0) return false;
        const ext = last.slice(dot + 1);
        return DangerousExts.DANGEROUS.set.has(ext) || DangerousExts.ARCHIVE.set.has(ext);
    }

    /**
     * 6.2.0 (level-1 hard fact) — the REGISTERED domain itself starts with "www-": it imitates "www." of the real
     * site (URLhaus: www-featherwallet.com). A subdomain like "www-01.ibm.com" is not this pattern (the registered
     * domain is ibm.com); Google Translate's page proxy (www-<site>-com.translate.goog) is exempt.
     * @param {string} host
     * @returns {boolean}
     */
    function wwwDashDomain(host) {
        const h = String(host || "").toLowerCase();
        const registeredDomain = UrlUtils.getRegisteredDomain(h) || h;
        return registeredDomain.startsWith(WWW_DASH_PREFIX) && !WWW_DASH_EXEMPT_SUFFIXES.some((s) => h.endsWith(s));
    }

    // Item 8: the shapes a host name has, as short phrases ([] = none).
    function domainShapeReasons(host) {
        const h = String(host || "").toLowerCase();
        const reasons = [];
        if (h.length > DOMAIN_SHAPE.LONG_HOST_CHARS) reasons.push(`very long (${h.length} characters)`);
        const hyphens = h.split("-").length - 1;
        if (hyphens >= DOMAIN_SHAPE.MANY_HYPHENS) reasons.push(`${hyphens} hyphens`);
        if (h.split(".").some((label) => label.includes(DOMAIN_SHAPE.DOUBLE_HYPHEN) && !label.startsWith(DOMAIN_SHAPE.PUNYCODE_PREFIX))) {
            reasons.push(`"${DOMAIN_SHAPE.DOUBLE_HYPHEN}" in a name`);
        }
        if (h.includes(DOMAIN_SHAPE.UNDERSCORE)) reasons.push("an underscore");
        return reasons;
    }

    // Item 9: the WordPress system folder (or /.well-known/) a FILE is served from, else null. Lower-case path.
    function wordPressSystemFolderOf(pathname) {
        const p = String(pathname || "").toLowerCase();
        for (const folder of WP_SYSTEM_FOLDERS) if (p.includes(folder)) return folder;
        if (p.includes(WELL_KNOWN_FOLDER) && !isExemptWellKnown(p)) return WELL_KNOWN_FOLDER;
        return null;
    }

    function isExemptWellKnown(p) {
        const rest = p.slice(p.indexOf(WELL_KNOWN_FOLDER) + WELL_KNOWN_FOLDER.length);
        return WELL_KNOWN_EXEMPT.some((name) => rest.startsWith(name));
    }

    /**
     * 3P Matrix next version (owner 2026-12-07) — a PAGE opened from a WordPress system folder: a folder, an
     * extensionless or a web-page address (.php/.html) under /wp-includes/ or /wp-content/, an .html page under
     * /wp-admin/ (the real admin is .php), or a page under /.well-known/ (exempt: the names browsers and services
     * open legitimately). Real visitors practically never open pages there; phishing kits on hacked WordPress sites
     * live there. Images, scripts and other files are not pages: no hit (a photo in wp-content/uploads is fine).
     * @param {string} pathname
     * @returns {string|null} the folder that matched
     */
    function hackedWordPressPage(pathname) {
        const p = String(pathname || "").toLowerCase();
        for (const folder of WP_PAGE_FOLDERS) {
            const at = p.indexOf(folder);
            if (at >= 0 && p.length > at + folder.length && PAGE_LIKE_RE.test(p)) return folder;
        }
        if (p.includes(WP_ADMIN_FOLDER) && HTML_PAGE_RE.test(p)) return WP_ADMIN_FOLDER;
        const wk = p.indexOf(WELL_KNOWN_FOLDER);
        if (wk >= 0 && p.length > wk + WELL_KNOWN_FOLDER.length && PAGE_LIKE_RE.test(p) && !isExemptWellKnown(p)) return WELL_KNOWN_FOLDER;
        return null;
    }

    // Next version: the CMS_FOLDERS row a path falls in for `use` ("page" | "file"), else null. Lower-cased here.
    function cmsFolderOf(pathname, use) {
        const p = String(pathname || "").toLowerCase();
        return CMS_FOLDERS.find((row) => row[use] && row.re.test(p)) || null;
    }

    /**
     * Next version (owner 2026-12-09) — a web PAGE (.php .phtml .htm .html) opened from a Joomla, Drupal or Magento
     * system or upload folder (CMS_FOLDERS): the CMS twin of hackedWordPressPage(). Extensionless addresses (CMS
     * routes) and the real Joomla login (/administrator/, /administrator/index.php) never match.
     * @param {string} pathname
     * @returns {{cms: string, folder: string}|null}
     */
    function hackedCmsPage(pathname) {
        const p = String(pathname || "").toLowerCase();
        if (!CMS_PAGE_RE.test(p)) return null;
        const row = cmsFolderOf(p, "page");
        return row ? { cms: row.cms, folder: row.shown } : null;
    }

    return { check, hackedWordPressPage, hackedCmsPage, wwwDashDomain };

})();
