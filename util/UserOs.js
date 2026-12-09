// ── util/UserOs.js ───────────────────────────────────────────────────────────
// The user's operating system, as Chrome reports it (chrome.runtime.getPlatformInfo().os: win · mac · linux · cros ·
// android …) — never the user-agent text, which a website can fake (6.2.0, owner 2026-12-09).
// Used by: background.js — the 3P Matrix 6.2.0 file-type × OS sign in the download check (ported from 3P Matrix
// core/user-os.js, owner 2026-12-09).
//
// Public interface:
//   userOs()      — Promise<string|null>: asked once per service-worker life; null when Chrome cannot say
//
// State owned: _os (one string, set once). Guard: a failed call is remembered as null (unknown) — the callers then
// treat the OS as unknown (the safe side: "OS unknown counts as a direct threat"), never guess one.
// ─────────────────────────────────────────────────────────────────────────────

let _os;                                                    // undefined = not asked yet
let _asking = null;                                         // the one call in flight (released when it settles)

export function userOs() {
  if (_os !== undefined) return Promise.resolve(_os);
  if (!_asking) {
    // Guard: a Chrome (or a test) without getPlatformInfo throws at the call itself — unknown OS, never a crash.
    _asking = Promise.resolve().then(() => chrome.runtime.getPlatformInfo())
      .then((info) => { _os = (info && info.os) || null; })
      .catch(() => { _os = null; })
      .then(() => { _asking = null; return _os; });
  }
  return _asking;
}

