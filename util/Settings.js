"use strict";

// ── Settings.js ───────────────────────────────────────────────────────────────
// Manages user preferences: merge-with-defaults, read, and write.
//
// Public interface:
//   Settings.get(callback)              — read merged settings (defaults + stored)
//   Settings.set(newSettings, callback) — write partial update (merged with stored)
//
// State owned:
//   defaultSettings  {Object}  — stateless template; never mutated at runtime.
//
// NOTE: Do not add settings keys without also adding them to the options UI
// and verifying backward-compatible defaults (audit item B9).
// ─────────────────────────────────────────────────────────────────────────────

import { Storage } from "./Storage.js";
import { APP } from "./AppConstants.js";
import { DnsDefaults } from "./DnsDefaults.js";

export const Settings = (function () {

    // ── Storage key ───────────────────────────────────────────────────────────
    // Must not be renamed — it is a stored-data contract with existing users.
    const SETTINGS_KEY = "Settings";
    // Current schema version of the stored settings object (see "Schema migration" below for what it means). Declared
    // here, before the defaults that use it. 3.6.2: 2 (warning-colour default moved from red to grey).
    const SETTINGS_SCHEMA_VERSION = 3;   // next version: 3 — "Silent when inconclusive" removed (owner 2026-12-09)

    // ── Default settings ──────────────────────────────────────────────────────
    // Every key must have a sensible default that works correctly on first
    // install and after extension updates (backward-compatible defaults).
    const defaultSettings = {
        // Master on/off switch for the extension
        extensionEnabled: true,

        // Whether VT URL check is active (requires API key)
        virusTotalEnabled: true,

        // VirusTotal API key entered by the user
        vtApiKey: "",

        // Whether the user has provided a VT API key
        isVtApiKeySet: false,

        // Next version (owner 2026-12-09): "Silent when inconclusive" is gone (migration 3 removes the stored key) —
        // the points rule (protection/WarnPolicy.js) always decides: fewer than 2 points = quiet. These three are the
        // "don't warn me about this again" choices (APP.DOWNLOAD_SILENCE), on by default, offered on the warning page.
        // (A file without any type on Windows gets the notice — owner 2026-12-09 — so there is no switch of its own.)
        notRunnableNotice:  true,    // notice "No issue on this computer" (the file cannot run here)
        shellScriptWarning: true,    // macOS / Linux: .sh and other shell scripts get the base value

        // Auto-allow when combined score exceeds threshold
        autoAllow: false,
        autoAllowThreshold: APP.AUTO_ALLOW_THRESHOLD_DEFAULT,

        // Custom warning background color — single source of truth via APP
        // constants (default since 3.6.2: dark grey; was Google Red)
        warningColorR: APP.WARNING_COLOR_DEFAULT_R,
        warningColorG: APP.WARNING_COLOR_DEFAULT_G,
        warningColorB: APP.WARNING_COLOR_DEFAULT_B,

        // Custom warning window title — single source of truth via APP constant
        warningTitle: APP.WARNING_TITLE_DEFAULT,

        // Custom whitelist domains (up to APP.DOMAIN_WHITELIST_MAX).
        // sharepoint.com is provided as a first example — org-controlled
        // content hosting that was previously in the built-in whitelist.
        // Users can remove it if they do not use SharePoint.
        customDomains: ["sharepoint.com"],

        // v3.3.0 (3P Matrix alignment item 25) — opt-in "Trust AI downloads"
        // category (OptionsPage.js checkbox): skips checks for
        // APP.AI_DOWNLOAD_DOMAINS (claude.ai, chatgpt.com, …). Off by
        // default — unlike APP.BUILTIN_DO_NOT_CHECK_DOMAINS, these sites
        // are not curated/reviewed app stores, so trusting them is the
        // user's own choice, not a built-in default.
        trustAiDownloads: false,

        // False positive reduction level: "NONE" | "LOW" | "MEDIUM" | "HIGH"
        fpReductionLevel: "MEDIUM",

        // DNS threat-intel checks (v3.0.6) — which 2 of the providers in
        // APP.DNS_PROVIDERS to query (or APP.DNS_NONE to disable a slot).
        // Raw values are still re-validated defensively wherever they're
        // read (background.js's validDnsProviderId()) — never trust stored
        // data blindly, even though this merge-with-defaults already covers
        // the common case of nothing stored yet.
        // v3.3.1 — defaults are region-aware (DnsDefaults: Control D +
        // Cloudflare in France, Quad9 + Control D elsewhere). Applies only
        // while nothing is stored for these keys.
        dnsFirst:  DnsDefaults.get().first,
        dnsSecond: DnsDefaults.get().second,

        // v3.0.7 — the startup "Get a free VirusTotal API Key" nudge popup
        // (pages/vtkeyprompt/). Set true only when the user explicitly ticks
        // "I understand, don't show this warning again" — pressing Ignore
        // alone leaves this false, so the nudge returns on the next browser
        // start. Already-having a VT key is a SEPARATE, independent reason
        // the nudge won't show (see background.js's shouldShowVtKeyPrompt())
        // — this flag only covers the explicit opt-out.
        vtKeyPromptDismissed: false,

        // v3.3.0 (item 13) — schema version of this settings object, so a
        // future stored-shape change can tell "old data, needs migrating"
        // from "nothing stored yet". Always equals SETTINGS_SCHEMA_VERSION
        // in the defaults template; the only place a DIFFERENT (older, or
        // missing/undefined) value can appear is stored data from a past
        // install, which runMigrations() below brings up to date first.
        schemaVersion: SETTINGS_SCHEMA_VERSION,   // 3.6.2: was a typed copy (1) of the constant
    };

    // ── Schema migration ──────────────────────────────────────────────────────
    // Single source of truth for both the current version number and the
    // ordered list of migrations needed to reach it. Bump
    // SETTINGS_SCHEMA_VERSION and append one MIGRATIONS entry whenever a
    // future release changes the *shape* of stored settings (renaming,
    // restructuring, or repurposing a key) in a way `updateIfChanged`'s
    // flat merge-with-defaults can't handle safely on its own — a brand
    // new key with a sensible default does NOT need a migration entry.
    //
    // Each entry's `toVersion` is the version it migrates INTO; migrations
    // run in array order, each applied only when the settings object is
    // still below that version, so upgrading from any older version always
    // replays the full remaining chain.
    const MIGRATIONS = [
        // Entries: { toVersion, migrate(settings) { ...mutate in place... } }
        // 3.6.2 — the warning page's default background changed from Google Red to
        // dark grey (APP.WARNING_COLOR_DEFAULT_*). Every install stored the old
        // default explicitly, so a stored colour that still equals it was never
        // chosen by the user: move it to the new default. A user-chosen colour stays.
        { toVersion: 2, migrate(settings) {
            const old = APP.WARNING_COLOR_PREVIOUS_DEFAULT;
            if (settings.warningColorR === old.r && settings.warningColorG === old.g && settings.warningColorB === old.b) {
                settings.warningColorR = APP.WARNING_COLOR_DEFAULT_R;
                settings.warningColorG = APP.WARNING_COLOR_DEFAULT_G;
                settings.warningColorB = APP.WARNING_COLOR_DEFAULT_B;
            }
        } },
        // Next version (owner 2026-12-09) — "Silent when inconclusive" is gone: release its stored key, so no stale
        // setting stays in storage (the flat merge would otherwise carry it forever).
        { toVersion: 3, migrate(settings) {
            delete settings.silentWhenInconclusive;
        } }
    ];

    // ── Private helpers ───────────────────────────────────────────────────────

    // Apply fields from source into target; returns true if anything changed.
    function updateIfChanged(target, source) {
        let hasChanges = false;
        if (source) {
            for (const key in source) {
                if (source[key] !== target[key]) {
                    target[key] = source[key];
                    hasChanges = true;
                }
            }
        }
        return hasChanges;
    }

    // Bring a stored settings object up to SETTINGS_SCHEMA_VERSION in place,
    // replaying only the migrations it hasn't already passed through.
    // No-op (and safe to call) on settings that are already current, or on
    // null/undefined (nothing stored yet — defaultSettings already starts
    // at the current version).
    function runMigrations(storedSettings) {
        if (!storedSettings) return storedSettings;
        let version = storedSettings.schemaVersion || 0; // missing = pre-schema-versioning data
        for (const migration of MIGRATIONS) {
            if (version < migration.toVersion) {
                migration.migrate(storedSettings);
                version = migration.toVersion;
            }
        }
        storedSettings.schemaVersion = SETTINGS_SCHEMA_VERSION;
        return storedSettings;
    }

    // ── Public API ────────────────────────────────────────────────────────────

    return {

        // 3.6.2 — the current schema version, read by the unit tests instead of a typed copy.
        SCHEMA_VERSION: SETTINGS_SCHEMA_VERSION,

        get: function get(callback) {
            Storage.getFromLocalStore(SETTINGS_KEY, function (storedSettings) {
                const merged = JSON.parse(JSON.stringify(defaultSettings));
                updateIfChanged(merged, runMigrations(storedSettings));
                if (callback) callback(merged);
            });
        },

        set: function set(newSettings, callback) {
            Storage.getFromLocalStore(SETTINGS_KEY, function (storedSettings) {
                const merged = JSON.parse(JSON.stringify(defaultSettings));
                if (storedSettings) updateIfChanged(merged, runMigrations(storedSettings));
                updateIfChanged(merged, newSettings);
                Storage.setToLocalStore(SETTINGS_KEY, merged, callback);
            });
        }
    };
})();
