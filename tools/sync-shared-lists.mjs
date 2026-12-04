#!/usr/bin/env node
// ── tools/sync-shared-lists.mjs ──────────────────────────────────────────────
// Owner 2026-12-04: the data lists of 3P Matrix, Safe Surfing Sentinel, DownloadSentinel and 3D Matrix Evolution are
// built in ONE place, the Shared_Extension_Utilities repository. An extension never builds or edits a list: it COPIES
// the finished files, unchanged, and records which lists version (tag) and file hashes it copied.
//
// THE SAME FILE in every extension's tools/ — the master copy is Shared_Extension_Utilities/tools/sync-shared-lists.mjs
// (edit it there, then copy it to the extensions). What an extension copies, and where to, is its own map in
// shared-lists.json next to this tool.
//
// Source (one of):
//   --github [ref]   the shared repository on GitHub at a tag or branch (default: main) — the normal way at build time
//   --from <folder>  a local checkout of the shared repository
// Usage:  node sync-shared-lists.mjs --github [ref] [--extension <folder>]       copy + record
//         node sync-shared-lists.mjs --check [--github [ref] | --from <folder>] [--extension <folder>]
//
// --check writes nothing and fails when:
//   • a copied file no longer matches its recorded hash (edited by hand — lists are never edited in an extension)
//   • a copied file is not used by the extension (no other file names it — owner 2026-12-04: copy only what is used)
//   • a copied list must be reviewed by the owner at every major release of ANY extension (reviewOn "major"), and
//     this extension's major version is higher than the major it was last reviewed for (reviewedForMajor)
//   • with a source: the shared repository has a newer version of a copied file (time to sync)
// Guard: a fetched file must look like a data module (non-empty, declares an export) before anything is written, and
// all files are read before the first is written — a GitHub error page or a half sync can never become a list.
// Files:  shared-lists.json: { "extensionName": "<name in reviewedForMajor>", "files": { "<path here>": "<path in
//         lists/>" }, "record": { version, ref, commit, from, date, files: { "<path here>": sha256 }, review: {…} } }
// Exit:   0 = copied / in sync · 1 = out of sync · 2 = did not run (C38)
// ─────────────────────────────────────────────────────────────────────────────

import { readFileSync, writeFileSync, existsSync, mkdirSync, readdirSync, statSync } from "node:fs";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { dirname, join, resolve, basename, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

// ── Settings (one place) ─────────────────────────────────────────────────────
const HERE = dirname(fileURLToPath(import.meta.url));
const TOOL = "sync-shared-lists";
const EXIT = Object.freeze({ OK: 0, FAILED: 1, DID_NOT_RUN: 2 });
const CONFIG_FILE = join(HERE, "shared-lists.json");
const MANIFEST = "manifest.json";
const SHARED_LISTS_DIR = "lists";                                   // finished files in the shared repository
const SHARED_RECORD = "lists.json";                                 // its release record (version, hashes, review)
const HASH = "sha256";
const JSON_INDENT = 2;
const GITHUB_RAW_BASE = "https://raw.githubusercontent.com/Kees1958/Shared_Extension_Utilities";
const GITHUB_API_COMMIT = "https://api.github.com/repos/Kees1958/Shared_Extension_Utilities/commits/";
const GITHUB_DEFAULT_REF = "main";
const MODULE_MARK = "export const ";                                // every shared data module declares an export
const FETCH_TIMEOUT_MS = 30000;
const REVIEW_ON = Object.freeze({ MAJOR: "major" });
const MAJOR_RE = /^(\d+)\./;
// Folders never searched for users of a copied file (not extension code).
const NOT_EXTENSION_DIRS = Object.freeze(new Set(["tools", "node_modules", ".git"]));
const CODE_FILE_RE = /\.(js|mjs|html)$/;

function argOf(name) { const i = process.argv.indexOf(`--${name}`); return i === -1 ? null : process.argv[i + 1]; }
function didNotRun(msg) { console.error(`${TOOL}: DID NOT RUN — ${msg}`); process.exit(EXIT.DID_NOT_RUN); }
function hashBuf(buf) { return createHash(HASH).update(buf).digest("hex"); }
function hashOf(path) { return hashBuf(readFileSync(path)); }
function looksLikeModule(buf) { return !!buf && buf.length > 0 && buf.toString("utf8").includes(MODULE_MARK); }

// ── Sources: read(path in lists/) → Buffer | null · record() → the shared lists.json · describe() → where/commit ───────
function folderSource(folder) {
  const read = async (p) => (existsSync(join(folder, p)) ? readFileSync(join(folder, p)) : null);
  return {
    read: (p) => read(`${SHARED_LISTS_DIR}/${p}`),
    record: async () => JSON.parse((await read(SHARED_RECORD) || "{}").toString()),
    describe: async () => {
      let commit = null;
      try { commit = execFileSync("git", ["-C", folder, "rev-parse", "HEAD"], { encoding: "utf8" }).trim(); }
      catch { /* not a git checkout: the lists version says enough */ }
      return { ref: null, commit, where: folder };
    }
  };
}
async function fetchBuffer(url) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(url, { signal: controller.signal });
    return res.ok ? Buffer.from(await res.arrayBuffer()) : null;
  } finally { clearTimeout(timer); }                                 // release the timer on every path
}
function githubSource(ref) {
  const read = (p) => fetchBuffer(`${GITHUB_RAW_BASE}/${ref}/${p}`);
  return {
    read: (p) => read(`${SHARED_LISTS_DIR}/${p}`),
    record: async () => {
      const buf = await read(SHARED_RECORD);
      if (!buf) throw new Error(`no ${SHARED_RECORD} at ${ref}`);
      return JSON.parse(buf.toString());
    },
    describe: async () => {
      let commit = null;
      try { commit = JSON.parse((await fetchBuffer(GITHUB_API_COMMIT + ref) || "{}").toString()).sha || null; }
      catch { /* the API may be rate-limited: the ref and lists version still say where the lists came from */ }
      return { ref, commit, where: `${GITHUB_RAW_BASE}/${ref}` };
    }
  };
}

// ── Use check: is a copied file named by any extension file (other than itself)? ──────────────────────────────────
function extensionCodeFiles(root) {
  const out = [];
  (function walk(dir) {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name);
      if (statSync(p).isDirectory()) { if (!NOT_EXTENSION_DIRS.has(name)) walk(p); }
      else if (CODE_FILE_RE.test(name)) out.push(p);
    }
  })(root);
  return out;
}
function unusedCopies(root, paths) {
  const texts = extensionCodeFiles(root).map((p) => ({ rel: relative(root, p).split(sep).join("/"), text: readFileSync(p, "utf8") }));
  return paths.filter((here) => !texts.some((t) => t.rel !== here && t.text.includes(basename(here))));
}

// ── Review check (owner 2026-12-04): lists reviewed at every major release of any extension ───────────────────────
function reviewProblems(review, files, extensionName, version) {
  const major = Number((MAJOR_RE.exec(version || "") || [])[1]);
  if (!Number.isInteger(major)) return [`manifest version "${version}" has no major number`];
  const problems = [];
  for (const [here, there] of files) {
    const r = review && review[there];
    if (!r || r.reviewOn !== REVIEW_ON.MAJOR) continue;
    const done = r.reviewedForMajor && r.reviewedForMajor[extensionName];
    if (!(done >= major)) problems.push(`${here}: owner review due — ${extensionName} is at major ${major}, list last reviewed for ${done ?? "never"} (Shared_Extension_Utilities README: "Reviews")`);
  }
  return problems;
}

// ── Main ─────────────────────────────────────────────────────────────────────
const CHECK = process.argv.includes("--check");
const ext = resolve(argOf("extension") || join(HERE, ".."));
const from = argOf("from") ? resolve(argOf("from")) : null;
const githubAt = process.argv.indexOf("--github");
const nextArg = githubAt === -1 ? null : process.argv[githubAt + 1];
const ref = githubAt === -1 ? null : (nextArg && !nextArg.startsWith("--") ? nextArg : GITHUB_DEFAULT_REF);
if (!existsSync(join(ext, MANIFEST))) didNotRun(`not an extension folder: ${ext}`);
if (!existsSync(CONFIG_FILE)) didNotRun(`no ${CONFIG_FILE}`);
if (from && !existsSync(join(from, SHARED_RECORD))) didNotRun(`not a Shared_Extension_Utilities folder (no ${SHARED_RECORD}): ${from}`);
if (from && ref) didNotRun("give one source: --github [ref] or --from <folder>");
if (!CHECK && !from && !ref) didNotRun("a source is needed to copy: --github [ref] or --from <folder>");
const source = from ? folderSource(from) : ref ? githubSource(ref) : null;
const config = JSON.parse(readFileSync(CONFIG_FILE, "utf8"));
const pairs = Object.entries(config.files || {});
if (!pairs.length) didNotRun("shared-lists.json lists no files");
if (!config.extensionName) didNotRun("shared-lists.json has no extensionName");
const manifest = JSON.parse(readFileSync(join(ext, MANIFEST), "utf8"));

if (CHECK) {
  const problems = [];
  const recorded = (config.record && config.record.files) || {};
  for (const [here] of pairs) {
    const local = join(ext, here);
    if (!existsSync(local)) problems.push(`${here}: missing — run the sync`);
    else if (recorded[here] !== hashOf(local)) problems.push(`${here}: changed since the sync (lists are copied, never edited here)`);
  }
  for (const here of unusedCopies(ext, pairs.map(([h]) => h).filter((h) => existsSync(join(ext, h))))) {
    problems.push(`${here}: copied but not used by this extension — remove it from shared-lists.json`);
  }
  let review = config.record && config.record.review;
  if (source) {
    try { review = (await source.record()).review; } catch (e) { didNotRun(`cannot read the shared ${SHARED_RECORD}: ${e.message}`); }
    for (const [here, there] of pairs) {
      const theirs = await source.read(there);
      if (theirs && looksLikeModule(theirs) && existsSync(join(ext, here)) && hashBuf(theirs) !== hashOf(join(ext, here))) {
        problems.push(`${here}: the shared repository has a newer ${there} — run the sync`);
      }
    }
  }
  problems.push(...reviewProblems(review, pairs, config.extensionName, manifest.version));
  for (const p of problems) console.log(`FAIL ${p}`);
  console.log(problems.length ? `${TOOL}: ${problems.length} FAILED` :
    `${TOOL}: PASS — ${pairs.length} lists as copied from Shared_Extension_Utilities ${config.record.version}`);
  process.exit(problems.length ? EXIT.FAILED : EXIT.OK);
}

let about, sharedRecord;
try { about = await source.describe(); sharedRecord = await source.record(); }
catch (e) { didNotRun(`cannot read the shared repository: ${e.message}`); }
const fetched = {};
for (const [here, there] of pairs) {                                 // read everything first: never write half a sync
  const buf = await source.read(there);
  if (!looksLikeModule(buf)) didNotRun(`the shared ${there} is missing or not a data module (${about.where})`);
  const expected = sharedRecord.files && sharedRecord.files[there];
  if (expected && expected !== hashBuf(buf)) didNotRun(`the shared ${there} does not match its hash in ${SHARED_RECORD} (${about.where})`);
  fetched[here] = buf;
}
const files = {};
for (const [here, buf] of Object.entries(fetched)) {
  mkdirSync(dirname(join(ext, here)), { recursive: true });
  writeFileSync(join(ext, here), buf);
  files[here] = hashBuf(buf);
}
const review = Object.fromEntries(pairs.map(([, there]) => [there, sharedRecord.review && sharedRecord.review[there]]).filter(([, r]) => r));
config.record = { source: "Shared_Extension_Utilities", version: sharedRecord.version, ref: about.ref, commit: about.commit,
                  from: about.where, date: new Date().toISOString(), files, review };
writeFileSync(CONFIG_FILE, JSON.stringify(config, null, JSON_INDENT) + "\n");
console.log(`${TOOL}: copied ${pairs.length} lists, version ${config.record.version} — ${about.where}` +
  (config.record.commit ? ` (${config.record.commit.slice(0, 7)})` : ""));
