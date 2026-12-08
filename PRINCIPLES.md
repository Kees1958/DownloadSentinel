# Programming principles — DownloadSentinel

Since 2026-12-04 the programming principles of all Kees1958 extensions live in one place:
**[Shared_Extension_Utilities/principles](https://github.com/Kees1958/Shared_Extension_Utilities/tree/main/principles)**

- `FAMILY_RULES.md`: the owner's standing rules for every extension. Read first; it wins where a manual differs.
- `PROGRAMMING_PRINCIPLES.md`: the one full manual for every extension (merged 2026-12-04 from the 3PM-family and
  uBD manuals; Appendix A lists the few numbers that changed).

## DownloadSentinel's own rules
- **`util/` and `protection/` are shared code.** 3P Matrix and Safe Surfing Sentinel carry them as
  `lib/downloadsentinel/`. A change there is ported to both (or the reason it is not is written down). Modules that
  are DownloadSentinel-only say so in their header (`Settings.js`, `QuietLog.js`, `ActiveThreatHosts.js`).
- **Every magic number lives in the module's one `CONFIG` block** (checked by `tools/check-magic-numbers.mjs`).
- **Data lists are copied, never built or edited here.** `tools/sync-shared-lists.mjs` copies the `util/*.default.js`
  lists and `util/ActiveThreatHostList.js` from Shared_Extension_Utilities (map: `tools/shared-lists.json`).
  `npm run check` (step 12) fails on a hand-edited or unused copy, or a due owner review.
- **One release zip:** `node tools/package-release.mjs --zip <folder>` writes `downloadsentinel-<version>-extension.zip`
  with one `DownloadSentinel/` folder inside. Docs and tools stay on GitHub.
