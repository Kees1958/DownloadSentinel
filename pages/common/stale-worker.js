// ── pages/common/stale-worker.js ─────────────────────────────────────────────
// Guard against an old service worker (owner 2026-12-04, the same file as 3D Matrix Evolution's ui/stale-worker.js — C21). With an unpacked extension, Chrome reads a page's files fresh
// from disk each time it opens, but the service worker keeps the code it started with until the extension is reloaded.
// After the folder is overwritten with a new version, the popup (new) and the worker (old) disagree. The popup reads
// the manifest on disk and compares its version with the one the worker reports (workerVersion in every answer); when
// they differ — or the worker does not report one (a version from before this guard) — it reloads the whole extension
// once. A Chrome Web Store update never needs this (Chrome restarts the extension), and the check then always passes.
//
// Public interface:
//   reloadIfWorkerStale(workerVersion) → Promise<boolean> — true when it started a reload (the popup closes)
// Guards: at most one reload per page (a reload that does not help never loops); a failed manifest read reloads nothing.
// ─────────────────────────────────────────────────────────────────────────────

const MANIFEST_FILE = "manifest.json";
let _reloadStarted = false;                    // one reload per page

async function diskVersion() {
  const res = await fetch(chrome.runtime.getURL(MANIFEST_FILE), { cache: "no-store" });   // the file on disk, not the cached one
  if (!res.ok) throw new Error(`manifest read failed (${res.status})`);
  return (await res.json()).version;
}

export async function reloadIfWorkerStale(workerVersion) {
  if (_reloadStarted) return false;
  let onDisk;
  try { onDisk = await diskVersion(); } catch { return false; }   // cannot tell: never reload on a guess
  if (workerVersion === onDisk) return false;
  _reloadStarted = true;
  chrome.runtime.reload();
  return true;
}
