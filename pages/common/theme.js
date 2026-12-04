"use strict";

// ── pages/common/theme.js ─────────────────────────────────────────────────────
// 3.6.2 — light / dark theme for every Download Sentinel page (popup, options, warning, VT key prompt).
//
// Loaded as a CLASSIC script in each page's <head>, before <body> is drawn, so the page never flashes in the
// wrong theme. It sets <html data-theme="light|dark">; pages/common/theme.css holds both colour sets.
// The user's choice (Options → Appearance) is MODE.SYSTEM (default: follow the browser / OS), LIGHT or DARK.
//
// Storage: the extension pages' own localStorage — the one store a page can read synchronously before its first
// paint (chrome.storage is asynchronous). Only pages read it; the service worker never needs the theme.
// Live: a change of the OS/browser scheme (MODE.SYSTEM) or of the choice in another open page re-applies at once.
//
// Public interface (window.SentinelTheme): MODE, get() → current choice, set(mode) → store + apply.
// Lifecycle: the two listeners live as long as the page (nothing to release).
// ─────────────────────────────────────────────────────────────────────────────

(function () {
    // ── Settings (one place) ──
    const STORAGE_KEY = "ds-theme";                           // localStorage key of the choice
    const MODE = Object.freeze({ SYSTEM: "system", LIGHT: "light", DARK: "dark" });
    const DEFAULT_MODE = MODE.SYSTEM;                         // owner 2026-12-03: follow the browser by default
    const LIGHT_QUERY = "(prefers-color-scheme: light)";
    const THEME_ATTRIBUTE = "theme";                          // → <html data-theme="…">

    const lightScheme = window.matchMedia(LIGHT_QUERY);

    function isMode(v) { return v === MODE.SYSTEM || v === MODE.LIGHT || v === MODE.DARK; }

    // Guard: an unreadable store or an unknown stored value falls back to the default.
    function get() {
        try {
            const v = window.localStorage.getItem(STORAGE_KEY);
            return isMode(v) ? v : DEFAULT_MODE;
        } catch { return DEFAULT_MODE; }
    }

    function effective(mode) {
        if (mode !== MODE.SYSTEM) return mode;
        return lightScheme.matches ? MODE.LIGHT : MODE.DARK;
    }

    function apply() { document.documentElement.dataset[THEME_ATTRIBUTE] = effective(get()); }

    function set(mode) {
        if (!isMode(mode)) return;
        try { window.localStorage.setItem(STORAGE_KEY, mode); } catch { /* not stored: still applied to this page */ }
        document.documentElement.dataset[THEME_ATTRIBUTE] = effective(mode);
    }

    apply();
    lightScheme.addEventListener("change", apply);
    window.addEventListener("storage", (e) => { if (e.key === STORAGE_KEY) apply(); });

    window.SentinelTheme = Object.freeze({ MODE, get, set });
})();
