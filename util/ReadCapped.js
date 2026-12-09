"use strict";

/**
 * ReadCapped.js — read a fetch() answer body with a size cap (3P Matrix 6.2.0, security review L2 / rule C50).
 *
 * The online checks (VirusTotal, domain age RDAP, DNS-over-HTTPS) were read with res.json() / res.arrayBuffer() and
 * only a timeout as limit: a huge or endless answer could use a lot of memory before the timer fired. This reads the
 * body as a stream and stops at maxBytes (the stream is cancelled, the partial data released) — the caller treats an
 * over-long answer like any other unreadable answer ("unavailable"), never as a verdict.
 *
 * Public interface:
 *   ReadCapped.LIMIT                         — the caps per answer kind, one place
 *   ReadCapped.bytes(res, maxBytes)          — Promise<ArrayBuffer>; throws ReadCapped.TOO_LARGE when over the cap
 *   ReadCapped.json(res, maxBytes)           — Promise<any>; parsed JSON of a capped body
 *   ReadCapped.TOO_LARGE                     — the error name thrown
 *
 * Pure: no chrome.* access, no state.
 */
export const ReadCapped = (function () {

    const KB = 1024;
    const LIMIT = Object.freeze({
        VIRUSTOTAL: 2048 * KB,   // a URL report with every engine listed is a few hundred KB
        RDAP:        256 * KB,   // a registry answer is a few KB; generous for verbose registries
        DOH:          64 * KB,   // a DNS message is at most 65 535 bytes
    });
    const TOO_LARGE = "AnswerTooLarge";

    function tooLarge() { const e = new Error("answer larger than allowed"); e.name = TOO_LARGE; return e; }

    async function bytes(res, maxBytes) {
        const declared = Number(res.headers && res.headers.get && res.headers.get("content-length"));
        if (Number.isFinite(declared) && declared > maxBytes) throw tooLarge();
        if (!res.body || typeof res.body.getReader !== "function") {       // environments without streams
            const buf = await res.arrayBuffer();
            if (buf.byteLength > maxBytes) throw tooLarge();
            return buf;
        }
        const reader = res.body.getReader();
        const chunks = [];
        let total = 0;
        try {
            for (;;) {
                const { done, value } = await reader.read();
                if (done) break;
                total += value.byteLength;
                if (total > maxBytes) { await reader.cancel().catch(() => {}); throw tooLarge(); }
                chunks.push(value);
            }
        } finally {
            reader.releaseLock();                                          // released on every path
        }
        const out = new Uint8Array(total);
        let at = 0;
        for (const c of chunks) { out.set(c, at); at += c.byteLength; }
        return out.buffer;
    }

    async function json(res, maxBytes) {
        const buf = await bytes(res, maxBytes);
        return JSON.parse(new TextDecoder().decode(buf));
    }

    return { LIMIT, TOO_LARGE, bytes, json };
})();
