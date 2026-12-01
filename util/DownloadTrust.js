"use strict";

/**
 * DownloadTrust.js — pure, chrome.*-free helpers for "is this download from
 * a trusted source" / "is this a page-generated (blob:/data:) download",
 * extracted out of background.js (C1 convention — same reasoning as
 * util/FilenameAnalysis.js's own header: pure logic lives here so it can be
 * unit-tested without a chrome.* mock). v3.3.0 (3P Matrix alignment item 26
 * — test coverage for items 22/27's blob:/data: page-made-download fixes).
 *
 * No shared state — the caller passes the effective trusted list in as
 * `doNotCheckDomains` each call, built from its current settings
 * (DownloadSentinel: background.js getAllDoNotCheckDomains(settings), v3.6.1;
 * 3P Matrix: core/download-settings.js trustedDownloadDomains(state)).
 */
import { UrlUtils } from "./UrlUtils.js";

// v3.3.0 (3P Matrix alignment item 22) — a file the page generated itself
// (blob:/data: address — claude.ai artifacts, other web-app downloads) never
// carries a file extension in its own URL, so the "extension hidden" signal
// would otherwise fire on every single one of them. PAGE_MADE_URL_RE is the
// single source of truth for that test.
const PAGE_MADE_URL_RE = /^(?:blob|data):/i;

function isPageMadeDownload(url) {
    return PAGE_MADE_URL_RE.test(String(url || ""));
}

// v3.3.0 (3P Matrix alignment item 27) — match the file's own host first;
// when the file's own address has no host at all (a data: URL, or a
// sandboxed blob:null/… download from an iframe with no origin), fall back
// to the host of the page the download came from (referrerUrl). Without
// this fallback, a user-added trusted domain like claude.ai silently never
// matches a sandboxed artifact download — the exact bug report that
// motivated this fix.
//
// @param {string} url                  - the download's own URL
// @param {string[]} doNotCheckDomains  - the full effective trusted-domain
//        list (built-in + AI-downloads opt-in + user custom), as
//        background.js's getAllDoNotCheckDomains() returns it
// @param {string|null} [referrerUrl]   - chrome.downloads.DownloadItem.referrer
function isTrustedDomain(url, doNotCheckDomains, referrerUrl = null) {
    const hostname = UrlUtils.getHostname(url) || (referrerUrl && UrlUtils.getHostname(referrerUrl));
    if (!hostname) return false;
    return (doNotCheckDomains || []).some(d =>
        hostname === d || hostname.endsWith("." + d)
    );
}

// v3.6.1 (from 3P Matrix 4.5.5, shared since DS 3.6.1 / 3P Matrix 5.1.11) — the PAGE the download came from
// counts too: a file on a trusted page is trusted even when it is served from another address (SharePoint/
// OneDrive zips from a regional *.svc.ms host; an AI chat's files from its own file host). File host first
// (with item 27's fallback), then the page. One function for both extensions (C21): DownloadSentinel always
// applies it; 3P Matrix only at its levels 1–3 (it never widens trust at 4–5) and calls isTrustedDomain()
// alone there.
function isTrustedByFileOrPage(url, doNotCheckDomains, referrerUrl = null) {
    if (isTrustedDomain(url, doNotCheckDomains, referrerUrl)) return true;
    return !!referrerUrl && isTrustedDomain(referrerUrl, doNotCheckDomains);
}

export const DownloadTrust = { isPageMadeDownload, isTrustedDomain, isTrustedByFileOrPage, PAGE_MADE_URL_RE };
