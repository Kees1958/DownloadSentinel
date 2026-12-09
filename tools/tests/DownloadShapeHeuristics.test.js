"use strict";

// v3.4.0 — heuristics R1 (extensionless generic binary), R2 (risky host,
// reached through R1) and R4 (visible extension vs MIME type).
// Pure-module tests plus one checkHostReputation() run with the network
// stubbed to fail (DNS/RDAP then report "unknown", which scores neutral).

import { test, describe, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { FilenameAnalysis } from "../../util/FilenameAnalysis.js";
import { DangerousMimes } from "../../util/DangerousMimes.js";
import { MimeCheck } from "../../protection/MimeCheck.js";
import { ScoringEngineV2, SCORING_CONFIG } from "../../protection/ScoringEngineV2.js";
import { CombinationScoring } from "../../protection/CombinationScoring.js";
import { BrowserProtection } from "../../protection/BrowserProtection.js";
import { APP } from "../../util/AppConstants.js";
import { DownloadShape } from "../../util/DownloadShape.js";
import { WarnPolicy } from "../../protection/WarnPolicy.js";   // next version — the no-file-type reason
import { RiskyHostingSites } from "../../util/RiskyHostingSites.js";

const { FILE_TYPE } = FilenameAnalysis;

// The URLhaus sample that started this (2026-10-24): Discord CDN attachment,
// no extension in the path, served as application/octet-stream.
const DISCORD_URL = "https://cdn.discordapp.com/attachments/1561097940687265932/1561098130198495273/6962f1be0c?ex=6add066e&is=6adbb4ee&hm=a5064184";
const OCTET = "application/octet-stream";

function classify(url, filename, mime, rawUrl = url) {
    return FilenameAnalysis.classifyDownload(url, rawUrl, filename, mime);
}

describe("FilenameAnalysis.getVisibleExt", () => {
    test("ordinary extensions are visible", () => {
        assert.equal(FilenameAnalysis.getVisibleExt("report.PDF"), "pdf");
        assert.equal(FilenameAnalysis.getVisibleExt("data.json"), "json");
        assert.equal(FilenameAnalysis.getVisibleExt("clip.mp4"), "mp4");
    });
    test("no dot, a version number or a dashed tail is not an extension", () => {
        assert.equal(FilenameAnalysis.getVisibleExt("6962f1be0c"), null);
        assert.equal(FilenameAnalysis.getVisibleExt("tool-v1.2"), null);
        assert.equal(FilenameAnalysis.getVisibleExt("rg-14.1.0-x86_64-unknown-linux-musl"), null);
        assert.equal(FilenameAnalysis.getVisibleExt(""), null);
    });
});

describe("R1 — extensionless generic binary is monitored", () => {
    test("the Discord sample is classified UNKNOWN_BINARY", () => {
        const r = classify(DISCORD_URL, "", OCTET);
        assert.ok(r, "must be monitored");
        assert.equal(r.fileType, FILE_TYPE.UNKNOWN_BINARY);
        assert.equal(r.isUnknownBinary, true);
        assert.equal(r.ext, null);
        assert.equal(r.visibleExt, null);
    });
    test("every GENERIC_BINARY_MIMES entry triggers it, case and parameters ignored", () => {
        for (const mime of DangerousMimes.GENERIC_BINARY_MIMES) {
            const r = classify("https://example.com/f/abc123", "abc123", mime.toUpperCase() + "; charset=binary");
            assert.equal(r?.fileType, FILE_TYPE.UNKNOWN_BINARY, mime);
        }
    });
    test("a Linux release binary with a dashed name is monitored too (warn, never block)", () => {
        const url = "https://github.com/x/y/releases/download/v1/tool-linux-amd64";
        assert.equal(classify(url, "tool-linux-amd64", OCTET)?.fileType, FILE_TYPE.UNKNOWN_BINARY);
    });
    test("an unnamed URL of an ordinary file is NOT monitored once its name is visible", () => {
        assert.equal(classify("https://cdn.example.com/a1b2c3", "clip.mp4", OCTET), null);
        assert.equal(classify("https://example.com/files/clip.mp4", "", OCTET), null);
    });
    test("an unknown MIME at onCreated never triggers R1 (late entry decides later)", () => {
        assert.equal(classify(DISCORD_URL, "", ""), null);
    });
    test("a specific, non-generic MIME without extension is not R1", () => {
        assert.equal(classify("https://example.com/x/abc", "abc", "image/png"), null);
    });
    test("an extension anywhere (filename, final or original URL) prevents R1", () => {
        assert.equal(classify("https://example.com/dl?id=1", "notes.txt", OCTET), null);
        assert.equal(classify("https://example.com/redirect", "", OCTET, "https://example.com/notes.txt"), null);
    });
    test("a dangerous extension stays EXECUTABLE (R1 only covers the extensionless case)", () => {
        const r = classify("https://example.com/setup.exe", "setup.exe", OCTET);
        assert.equal(r.fileType, FILE_TYPE.EXECUTABLE);
        assert.equal(r.isUnknownBinary, false);
    });
});

describe("R4 — visible extension vs MIME type", () => {
    test("invoice.pdf served as an executable type keeps the visible extension for MimeCheck", () => {
        const r = classify("https://example.com/invoice.pdf", "invoice.pdf", "application/x-msdownload");
        assert.equal(r.fileType, FILE_TYPE.EXECUTABLE);
        assert.equal(r.ext, null);
        assert.equal(r.visibleExt, "pdf");
        assert.equal(MimeCheck.checkMime(r.ext || r.visibleExt, r.mime).score, SCORING_CONFIG.MIME_MISMATCH_SCORE);
    });
    test("invoice.pdf served as an archive type is now monitored as ARCHIVE", () => {
        const r = classify("https://example.com/invoice.pdf", "invoice.pdf", "application/zip");
        assert.equal(r?.fileType, FILE_TYPE.ARCHIVE);
        assert.equal(r.isMimeArchive, true);
        assert.equal(MimeCheck.checkMime(r.visibleExt, r.mime).consistent, false);
    });
    test("an archive MIME that matches the visible extension adds nothing new", () => {
        const r = classify("https://example.com/b.zip", "b.zip", "application/zip");
        assert.equal(r.isArchive, true);
        assert.equal(r.isMimeArchive, false);
    });
    test("zip-based formats served as application/zip are not a mismatch (fp-sweep wheel case)", () => {
        assert.equal(classify("https://files.pythonhosted.org/p/requests-2.32.3-py3-none-any.whl",
            "requests-2.32.3-py3-none-any.whl", "application/zip"), null);
        assert.equal(classify("https://example.com/report.docx", "report.docx", "application/x-zip-compressed"), null);
        assert.equal(classify("https://example.com/book.epub", "book.epub", "application/zip"), null);
        assert.equal(MimeCheck.checkMime("docx", "application/zip").consistent, true);
    });
    test("ARCHIVE_MIMES is derived from the MIME table (zip in, pdf out)", () => {
        assert.ok(DangerousMimes.ARCHIVE_MIMES.has("application/zip"));
        assert.ok(!DangerousMimes.ARCHIVE_MIMES.has("application/pdf"));
    });
    test("generic labels are neutral in MimeCheck — force-download no longer a false mismatch", () => {
        assert.equal(MimeCheck.checkMime("exe", "application/force-download").neutral, true);
        assert.equal(MimeCheck.checkMime("exe", "binary/octet-stream").neutral, true);
        assert.equal(MimeCheck.checkMime("sh", "text/plain").neutral, true);
    });
});

// Next version (3P Matrix 6.2.0, owner 2026-12-09): an extensionless program is an OS-aware file-type sign
// ("FileType", Check 11) — Windows cannot start it (×0.5), macOS/Linux must make it executable first (×1.0), OS unknown
// counts as a direct threat. No "always warn" any more. Large/huge sizes keep their own sign (ExtensionlessSizeTiers).
describe("Extensionless binary — the OS-aware file-type sign", () => {
    const baseParams = () => ({
        dnsChecks: [{ status: "ALLOWED" }], rdap: null,
        domainHit: null, tldHit: null, sketchyUrl: null,
        mimeResult: null, sizeResult: null, riskyHosting: null,
        url: DISCORD_URL, fileType: FILE_TYPE.UNKNOWN_BINARY, isUnknownBinary: true, ext: "",
    });
    const fileType = (os) => ScoringEngineV2.evaluateHostReputation({ ...baseParams(), os }).breakdown.find(b => b.source === "FileType");
    // Next version (owner 2026-12-09): on Windows a file without any file type is the "no file type" case (a warning
    // of its own, no base value); macOS / Linux need it made executable (action base); an unknown OS = direct.
    test("adds a FileType base value by the OS; Windows = the no-file-type case", () => {
        const win = fileType("win"), linux = fileType("linux"), unknown = fileType(null);
        assert.ok(win && linux && unknown);
        // With no other sign the base value is dropped (shown at 0, baseDropped, rawScore = the base value).
        const base = (row) => row.rawScore ?? row.score;
        assert.equal(base(win), 0);
        assert.equal(win.meta.noFileType, true);
        assert.equal(linux.meta.noFileType, false);
        assert.ok(base(linux) < 0, "macOS / Linux: the action base value");
        assert.ok(base(linux) > base(unknown), "OS unknown counts as a direct threat: heaviest");
        assert.equal(WarnPolicy.downloadDecision({ entries: [{ ...win, source: "FileType" }] }).reason, WarnPolicy.REASON.NO_FILE_TYPE);
    });
    test("absent when the file is not an extensionless binary (older callers unchanged)", () => {
        const r = ScoringEngineV2.evaluateHostReputation({ ...baseParams(), fileType: undefined, isUnknownBinary: false });
        assert.equal(r.breakdown.find(b => b.source === "FileType"), undefined);
    });
    test("with a Discord risky-host hit, the platform is NOT halved and both combine", () => {
        const discord = RiskyHostingSites.lookup("cdn.discordapp.com");
        const solo = ScoringEngineV2.evaluateHostReputation({ ...baseParams(), fileType: undefined, isUnknownBinary: false, riskyHosting: discord });
        const both = ScoringEngineV2.evaluateHostReputation({ ...baseParams(), os: "linux", riskyHosting: discord });
        const soloRow = solo.breakdown.find(b => b.source === "RiskyHosting"), bothRow = both.breakdown.find(b => b.source === "RiskyHosting");
        assert.ok(bothRow.score < soloRow.score, "corroborated → full, alone → halved");
        assert.ok(both.score < solo.score, `${both.score} should be worse than ${solo.score}`);
    });
    test("the always-warn switch is gone", () => {
        assert.equal(APP.EXTENSIONLESS_BINARY_ALWAYS_WARN, undefined);
        assert.equal(DownloadShape.mustAlwaysWarn, undefined);
    });
});

describe("DownloadShape — onChanged decisions shared by DS and 3P Matrix", () => {
    const { OUTCOME } = DownloadShape;
    function r1Record(extra = {}) {
        const c = classify(DISCORD_URL, "", OCTET);
        return { url: DISCORD_URL, originalUrl: DISCORD_URL, mime: c.mime, fileType: c.fileType,
                 visibleExt: c.visibleExt, isUnknownBinary: c.isUnknownBinary, lateEntry: false, ...extra };
    }

    test("still extensionless at completion → KEEP (R1 stays)", () => {
        assert.equal(DownloadShape.reevaluate(r1Record(), "6962f1be0c").outcome, OUTCOME.KEEP);
    });
    test("confirmed name is an ordinary file → RELEASE (no warning)", () => {
        assert.equal(DownloadShape.reevaluate(r1Record(), "holiday.mp4").outcome, OUTCOME.RELEASE);
    });
    test("confirmed name reveals an executable → BECAME_KNOWN with the new type", () => {
        const r = DownloadShape.reevaluate(r1Record(), "setup.exe");
        assert.equal(r.outcome, OUTCOME.BECAME_KNOWN);
        assert.equal(r.classified.fileType, FILE_TYPE.EXECUTABLE);
        assert.equal(r.classified.isUnknownBinary, false);
    });
    test("non-R1 and late-entry records are never touched", () => {
        assert.equal(DownloadShape.reevaluate({ fileType: FILE_TYPE.EXECUTABLE }, "x.mp4").outcome, OUTCOME.KEEP);
        assert.equal(DownloadShape.reevaluate(r1Record({ lateEntry: true }), "x.mp4").outcome, OUTCOME.KEEP);
        assert.equal(DownloadShape.reevaluate(null, "x").outcome, OUTCOME.KEEP);
    });
    test("contextOf copies only the fields checkHostReputation needs", () => {
        // Next version: no fpLevel / platformDeflator (owner 2026-12-09); + quietExts (the silenced file types).
        assert.deepEqual(DownloadShape.contextOf({ visibleExt: "pdf", isUnknownBinary: 0, fpLevel: "LOW", os: "win", other: 1,
                                                   quietExts: ["sh"] }),
                         { visibleExt: "pdf", isUnknownBinary: false, os: "win", noClick: null, redirectSites: 0, quietExts: ["sh"] });
        assert.deepEqual(DownloadShape.contextOf(undefined), { visibleExt: null, isUnknownBinary: false, os: null,
                                                               noClick: null, redirectSites: 0, quietExts: [] });
    });
});

describe("checkHostReputation — downloadContext end to end (network stubbed to fail)", () => {
    let originalFetch;
    beforeEach(() => {
        originalFetch = globalThis.fetch;
        globalThis.fetch = async () => { throw new Error("offline (test)"); };
    });
    afterEach(() => {
        if (originalFetch === undefined) delete globalThis.fetch;
        else globalThis.fetch = originalFetch;
    });

    test("the Discord sample gets the file-type sign + RiskyHosting", async () => {
        const c = classify(DISCORD_URL, "", OCTET);
        const r = await BrowserProtection.checkHostReputation(
            DISCORD_URL, c.fileType, c.ext, c.mime, 0, DISCORD_URL, c.isScript, null, null, false,
            "", false, null, { first: APP.DNS_NONE, second: APP.DNS_NONE },
            DownloadShape.contextOf(c));
        const sources = r.breakdown.map(b => b.source);
        assert.ok(sources.includes("FileType"), sources.join(","));
        assert.ok(sources.includes("RiskyHosting"), sources.join(","));
        assert.ok(r.score < 0);
    });
    test("invoice.pdf as an executable type gets the MimeCheck mismatch (R4)", async () => {
        const url = "https://example.com/invoice.pdf";
        const c = classify(url, "invoice.pdf", "application/x-msdownload");
        const r = await BrowserProtection.checkHostReputation(
            url, c.fileType, c.ext, c.mime, 0, url, c.isScript, null, null, false,
            "invoice.pdf", false, null, { first: APP.DNS_NONE, second: APP.DNS_NONE },
            DownloadShape.contextOf(c));
        const mime = r.breakdown.find(b => b.source === "MimeCheck");
        assert.ok(mime, r.breakdown.map(b => b.source).join(","));
        assert.equal(mime.score, SCORING_CONFIG.MIME_MISMATCH_SCORE);
    });
});
