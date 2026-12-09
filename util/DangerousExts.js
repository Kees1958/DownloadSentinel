"use strict";

/**
 * DangerousExts.js — THE single source of truth for file-extension classification.
 *
 * 6.2.0 (3P Matrix, owner 2026-12-09 — design doc claude/platform-rating-system-design.md §3–4): one list for
 * every check. Each harmful extension carries
 *   - its KIND (program · script · staging · launcher) — ScriptExts.js is now a view of the "script" kind, the
 *     typed copies in SketchyUrlCheck.js and 3P Matrix data/active-threat-hosts.js are gone;
 *   - per operating system whether it is a DIRECT threat (one click runs it), needs an EXPLICIT action first (make
 *     it executable, install Java/Python, enable macros, allow unknown apps), or does NOT run there.
 * The OS comes from chrome.runtime.getPlatformInfo().os (win · mac · linux · cros · android), never from the
 * user-agent text a website can fake. An unknown OS counts as "direct" (the safe side).
 *
 * Archives / disk images have no OS (their contents are unknown) — RUN.ARCHIVE.
 * Extensionless programs: RUN for `null` ext — Windows cannot start them, macOS/Linux need them made executable.
 *
 * All collections are exposed as both `.set` (Set<string>, lowercase, no leading dot) and `.list` (string[]).
 * To add a new extension: add it to ONE row of ROWS below (harmful) or to archiveList / the decoy lists.
 */
export const DangerousExts = (function () {

    // ── Settings (one place) ────────────────────────────────────────────────────
    const OS = Object.freeze({ WIN: "win", MAC: "mac", LINUX: "linux", CROS: "cros", ANDROID: "android" });
    // D = direct threat (one click runs it; a normal OS confirmation such as UAC/Gatekeeper's first-open question is
    // not an explicit action) · X = an explicit action is needed first · N = does not run on that OS.
    const RUN = Object.freeze({ DIRECT: "direct", ACTION: "action", NONE: "none", ARCHIVE: "archive" });
    const KIND = Object.freeze({ PROGRAM: "program", SCRIPT: "script", STAGING: "staging", LAUNCHER: "launcher" });
    const D = RUN.DIRECT, X = RUN.ACTION, N = RUN.NONE;

    // One row = extensions that behave the same; columns win · mac · linux · cros · android (design table §4a).
    const ROWS = Object.freeze([
        { kind: KIND.PROGRAM,  run: [D, N, N, N, N], exts: ["exe","com","pif","scr","bat","cmd","cpl","msi","msp",
                                                            "msix","msixbundle","appx","appxbundle"] },
        { kind: KIND.PROGRAM,  run: [X, N, N, N, N], exts: ["dll","sys"] },
        { kind: KIND.SCRIPT,   run: [D, N, N, N, N], exts: ["vbs","vbe","vb","js","jse","wsf","wsh","hta"] },
        { kind: KIND.SCRIPT,   run: [X, X, X, N, N], exts: ["ps1","ps1xml","ps2","ps2xml","psc1","psc2"] },
        { kind: KIND.STAGING,  run: [D, N, N, N, N], exts: ["lnk","url","chm","msc","library-ms","search-ms",
                                                            "settingcontent-ms","appref-ms","application","diagcab","mst"] },
        { kind: KIND.STAGING,  run: [X, X, N, N, N], exts: ["iqy","slk"] },
        { kind: KIND.STAGING,  run: [X, N, N, N, N], exts: ["xll","one","onepkg"] },
        { kind: KIND.PROGRAM,  run: [X, X, X, N, N], exts: ["jar","jnlp"] },
        { kind: KIND.PROGRAM,  run: [N, D, N, N, N], exts: ["app","pkg","mpkg"] },
        { kind: KIND.SCRIPT,   run: [N, X, N, N, N], exts: ["command","tool","scpt","applescript","workflow","action"] },
        // Next version (owner 2026-12-09): Unix shells and script languages do NOT run on a standard Windows — they
        // need Git Bash / WSL or the language installed first; `ifInstalled` names that for the explanation line.
        { kind: KIND.SCRIPT,   run: [N, X, X, X, N], shell: true, ifInstalled: "Git Bash or WSL",
                                                     exts: ["sh","bash","zsh","ksh","csh","tcsh"] },
        { kind: KIND.SCRIPT,   run: [N, X, X, X, N], ifInstalled: "Python, Perl, Ruby or PHP",
                                                     exts: ["awk","sed","py","pyc","pyo","pl","pm","rb","tcl","php"] },
        { kind: KIND.PROGRAM,  run: [N, N, X, X, N], exts: ["appimage","bin","run","elf","out"] },
        { kind: KIND.LAUNCHER, run: [N, N, X, N, N], exts: ["desktop"] },
        { kind: KIND.PROGRAM,  run: [N, N, D, X, N], exts: ["deb","rpm"] },
        { kind: KIND.PROGRAM,  run: [N, N, N, X, X], exts: ["apk"] },
    ]);
    const OS_COLUMNS = Object.freeze([OS.WIN, OS.MAC, OS.LINUX, OS.CROS, OS.ANDROID]);
    // A program without any extension (design table §4a, last row).
    const EXTENSIONLESS_RUN = Object.freeze({ [OS.WIN]: N, [OS.MAC]: X, [OS.LINUX]: X, [OS.CROS]: N, [OS.ANDROID]: N });

    // ── Archive / disk-image extensions (no OS: contents unknown) ───────────────
    // Compound entries ("tar.gz") are matched as a two-label suffix by FilenameAnalysis.getExtFromFilename().
    // 6.2.0: msix/appx/jar/apk moved to the program rows above (they are installers/programs, not plain archives).
    const archiveList = [
        "zip","rar","7z","tar","iso","cab",
        "tar.gz","tar.bz2","tar.xz","tar.zst","tar.lz",
        "tar.lzma","tar.lzo","tar.z","tar.sz",
        "gz","tgz",
        "bz2","tbz","tbz2",
        "xz","txz",
        "zst","tzst",
        "lz","lzma","lzo","lz4","lz5",
        "z",
        "wim","swm",
        "img","dmg","vhd","vhdx","vmdk",
        "war","ear","ipa","xpi","crx",
        "ace","arc","arj","lha","lzh","sit","sitx","sea",
        "paq","pak","pk3","pk4","wad",
    ];

    // ── DS-H003 — Believable decoy extensions ───────────────────────────────────
    // Curated categories of extensions that a real, legitimate file might end in — used to recognise
    // "invoice.pdf.exe"-style deceptive chains (not "anything that isn't dangerous": "library.min.js" is no decoy).
    const decoyDocuments = ["pdf","doc","docx","xls","xlsx","ppt","pptx","txt","rtf","odt","ods","odp","csv"];
    const decoyImages     = ["jpg","jpeg","png","gif","bmp","webp","svg","tif","tiff","heic","ico"];
    const decoyMedia      = ["mp3","wav","flac","aac","ogg","wma","mp4","avi","mov","mkv","wmv","flv","webm","m4a","m4v"];
    const decoyArchives   = ["zip","rar","7z","tar","iso","cab","dmg","gz","bz2","xz","tgz"];
    const decoyPackages   = ["deb","rpm","msi","apk","ipa","appx","msix","pkg"];
    const decoyList = [...decoyDocuments, ...decoyImages, ...decoyMedia, ...decoyArchives, ...decoyPackages];

    // ── Derived tables (built once, frozen) ─────────────────────────────────────
    const byExt = new Map();
    for (const row of ROWS) {
        const run = Object.freeze(Object.fromEntries(OS_COLUMNS.map((os, i) => [os, row.run[i]])));
        for (const ext of row.exts) {
            byExt.set(ext, Object.freeze({ kind: row.kind, run, shell: !!row.shell, ifInstalled: row.ifInstalled ?? null }));
        }
    }
    const dangerousList = [...byExt.keys()];
    const shellList = dangerousList.filter((ext) => byExt.get(ext).shell);   // next version: the ".sh" silence option
    const scriptList = dangerousList.filter((ext) => byExt.get(ext).kind === KIND.SCRIPT);
    const archiveSet = new Set(archiveList);

    function toSet(list) { return new Set(list); }
    function norm(ext) { return String(ext || "").toLowerCase().replace(/^\./, ""); }

    /** KIND of a harmful extension, or null (not harmful / archive / unknown). */
    function kindOf(ext) { return byExt.get(norm(ext))?.kind ?? null; }

    /**
     * Does this file run on the user's OS? → RUN.DIRECT | RUN.ACTION | RUN.NONE, RUN.ARCHIVE for an archive,
     * null for a file type that is not harmful. ext null/"" = extensionless program. Unknown OS → the worst
     * class of the row (the safe side: "OS unknown counts as direct").
     */
    function runClass(ext, os) {
        const e = norm(ext);
        if (!e) return EXTENSIONLESS_RUN[os] ?? RUN.DIRECT;
        if (archiveSet.has(e)) return RUN.ARCHIVE;
        const entry = byExt.get(e);
        if (!entry) return null;
        if (Object.hasOwn(entry.run, os)) return entry.run[os];
        return Object.values(entry.run).includes(RUN.DIRECT) ? RUN.DIRECT : Object.values(entry.run).includes(RUN.ACTION) ? RUN.ACTION : RUN.NONE;
    }

    /** The OSes on which this extension is a direct threat (for the "does not run here, but does on …" line). */
    function directOn(ext) {
        const entry = byExt.get(norm(ext));
        return entry ? OS_COLUMNS.filter((os) => entry.run[os] === RUN.DIRECT) : [];
    }

    /** Next version: what must be installed before this file type runs on an OS where it does not run (or null). */
    function installNote(ext) { return byExt.get(norm(ext))?.ifInstalled ?? null; }

    return {
        OS, RUN, KIND,
        SHELL:     { list: shellList,     set: toSet(shellList) },
        DANGEROUS: { list: dangerousList, set: toSet(dangerousList) },
        SCRIPT:    { list: scriptList,    set: toSet(scriptList) },
        ARCHIVE:   { list: archiveList,   set: archiveSet },
        DECOY: {
            list: decoyList,
            set:  toSet(decoyList),
            documents: toSet(decoyDocuments),
            images:    toSet(decoyImages),
            media:     toSet(decoyMedia),
            archives:  toSet(decoyArchives),
            packages:  toSet(decoyPackages),
        },
        kindOf, runClass, directOn, installNote,
    };
})();
