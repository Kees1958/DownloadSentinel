"use strict";

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { SketchyUrlCheck } from "../../protection/SketchyUrlCheck.js";

describe("SketchyUrlCheck — exact brand impersonation", () => {
    test("legitimate brand domain scores 0", () => {
        assert.equal(SketchyUrlCheck.check("https://www.google.com/file.exe").score, 0);
    });

    test("legitimate brand subdomain scores 0", () => {
        assert.equal(SketchyUrlCheck.check("https://accounts.google.com/file.exe").score, 0);
    });

    test("brand keyword on an unrelated host is flagged", () => {
        const r = SketchyUrlCheck.check("https://paypal-login-secure.com/file.exe");
        assert.ok(r.score > 0);
        assert.ok(r.signals.some(s => s.includes("paypal")));
    });

    // v3.2.0 (3P Matrix alignment §2): short/ordinary-word keywords (< 5
    // letters, or an explicitly-listed common word — see Brands.js) are now
    // wholeNameOnly: they only match when the registered domain's WHOLE
    // name is the keyword, never as a word merely appearing inside a
    // longer compound name. "zoom" (4 letters) is one of these — a known,
    // accepted precision/recall trade-off (measured false-alarm rate on a
    // 215,348-site CrUX sample: substring matching on short/common words
    // was the single biggest source of false alarms).
    test("a short wholeNameOnly keyword used as a hyphen-prefix is NOT flagged (known trade-off)", () => {
        assert.equal(SketchyUrlCheck.check("https://zoom-login-secure.com/file.exe").score, 0);
    });

    test("a short wholeNameOnly keyword used as the WHOLE registered name IS flagged", () => {
        const r = SketchyUrlCheck.check("https://zoom.cc/file.exe"); // fake domain, different TLD
        assert.ok(r.score > 0);
        assert.ok(r.signals.some(s => s.includes("zoom")));
    });

    test("unrelated URL with no brand keyword scores 0", () => {
        assert.equal(SketchyUrlCheck.check("https://download.example.com/setup.exe").score, 0);
    });
});

describe("SketchyUrlCheck — fuzzy (typo) brand impersonation", () => {
    // v3.2.0 (3P Matrix alignment §2.3): FUZZY_MIN_BRAND_LENGTH raised 5 -> 7
    // (Brands.js) — "google" (6 letters) is no longer fuzzy-eligible at all,
    // a deliberate trade-off (measured: the remaining 5-6 letter noise
    // disappears once only 7+-letter keywords fuzzy-match). The "fuzzy
    // distance scales with keyword length" describe block below already
    // covers the 7+-letter case this test used to exercise with "google".
    test("a one-letter typo of a 6-letter-or-shorter brand name is NOT fuzzy-flagged (known trade-off)", () => {
        assert.equal(SketchyUrlCheck.check("https://gooogle.com/file.exe").score, 0);
    });

    test("a short (< 5 char) brand keyword is never fuzzy-matched", () => {
        // "bmq" is edit-distance 1 from "bmw", but "bmw" is too short to fuzzy-match
        assert.equal(SketchyUrlCheck.check("https://bmq.com/file.exe").score, 0);
    });

    test("exact match and fuzzy match don't both fire for the same brand", () => {
        // "google" itself — exact match should fire, fuzzy should not add a second hit
        const r = SketchyUrlCheck.check("https://google-secure-login.info/file.exe");
        const googleHits = r.signals.filter(s => s.includes("google"));
        assert.equal(googleHits.length, 1);
    });
});

describe("SketchyUrlCheck — generic-word brand guards (booking.com / monsterenergy)", () => {
    test("a hostname with the bare word 'booking' is not flagged", () => {
        assert.equal(SketchyUrlCheck.check("https://mybookingapp.com/file.exe").score, 0);
    });

    test("booking.com used as a subdomain-prefix trick IS flagged", () => {
        const r = SketchyUrlCheck.check("https://booking.com.evil-login.net/file.exe");
        assert.ok(r.signals.some(s => s.includes("booking.com")));
    });

    test("a hostname with the bare word 'monster' is not flagged", () => {
        assert.equal(SketchyUrlCheck.check("https://monstertrucks.com/file.exe").score, 0);
    });

    test("a fake monsterenergy domain IS flagged", () => {
        const r = SketchyUrlCheck.check("https://monsterenergy-rewards.net/file.exe");
        assert.ok(r.signals.some(s => s.includes("monsterenergy")));
    });
});

describe("SketchyUrlCheck — non-obvious canonical domains verified during the V2.6.1 audit", () => {
    test("Schneider Electric's real domain (se.com) is not flagged", () => {
        assert.equal(SketchyUrlCheck.check("https://se.com/file.exe").score, 0);
    });

    test("a fake schneiderelectric domain IS flagged", () => {
        const r = SketchyUrlCheck.check("https://schneiderelectric-secure.net/file.exe");
        assert.ok(r.signals.some(s => s.includes("schneiderelectric")));
    });
});

describe("SketchyUrlCheck — exceptions (unrelated company sharing a keyword)", () => {
    test("zoominfo.com is not flagged as a Zoom impersonation", () => {
        assert.equal(SketchyUrlCheck.check("https://zoominfo.com/file.exe").score, 0);
    });

    test("a subdomain of zoominfo.com is also not flagged", () => {
        assert.equal(SketchyUrlCheck.check("https://app.zoominfo.com/file.exe").score, 0);
    });

    test("common generic subdomain labels are never fuzzy-matched (app~apple, mail~gmail)", () => {
        // Regression test: "app" was previously edit-distance 2 from "apple",
        // and "mail" is edit-distance 1 from "gmail" — pure coincidence, not
        // typosquatting. See FUZZY_EXCLUDED_LABELS in SketchyUrlCheck.js.
        assert.equal(SketchyUrlCheck.check("https://app.example.com/file.exe").score, 0);
        assert.equal(SketchyUrlCheck.check("https://mail.example.com/file.exe").score, 0);
    });

    test("two real, unrelated brands in the table that are coincidentally near each other are not cross-flagged", () => {
        // Regression test: shopify.com is edit-distance 2 from "spotify", and
        // cisco.com is edit-distance 2 from "costco" — both real, unrelated
        // brand pairs already in BRANDS. See isKnownLegitimateBrandHost().
        assert.equal(SketchyUrlCheck.check("https://shopify.com/file.exe").score, 0);
        assert.equal(SketchyUrlCheck.check("https://spotify.com/file.exe").score, 0);
        assert.equal(SketchyUrlCheck.check("https://cisco.com/file.exe").score, 0);
        assert.equal(SketchyUrlCheck.check("https://costco.com/file.exe").score, 0);
    });

    test("ordinary English words are not fuzzy-matched against short brand keywords", () => {
        // Regression test: "space"/"place" are edit-distance 2 from "slack",
        // and "teach" is edit-distance 2 from "teams" — both 5-letter
        // keywords, where a distance of 2 is 40% of the word. See
        // maxAllowedDistance() and FUZZY_LONG_KEYWORD_LENGTH.
        assert.equal(SketchyUrlCheck.check("https://space.unrelated-example.net/file.exe").score, 0);
        assert.equal(SketchyUrlCheck.check("https://place.unrelated-example.net/file.exe").score, 0);
        assert.equal(SketchyUrlCheck.check("https://teach.unrelated-example.net/file.exe").score, 0);
    });
});

describe("SketchyUrlCheck — fuzzy distance scales with keyword length", () => {
    test("a 7+ letter keyword catches a 2-character typo", () => {
        // "microsft" is edit-distance 1 from "microsoft" (9 letters, long enough for distance 2)
        const r = SketchyUrlCheck.check("https://microsft.com/file.exe");
        assert.ok(r.signals.some(s => s.includes("microsoft")));
    });

    test("known accepted gap: a 2-edit homograph trick on a 6-letter-or-shorter brand is not caught", () => {
        // "arnazon" (the classic "rn"→"m" visual trick) is edit-distance 2
        // from "amazon" (6 letters) — deliberately NOT caught, because
        // loosening the threshold for short keywords reintroduces real false
        // positives (see the slack/teams test above). This test documents
        // the known gap rather than silently leaving it unverified — see
        // maxAllowedDistance() in SketchyUrlCheck.js for the full rationale.
        assert.equal(SketchyUrlCheck.check("https://arnazon.com/file.exe").score, 0);
    });
});

describe("SketchyUrlCheck — blob: URLs (trusted-domain / hostname extraction fix)", () => {
    test("a blob: URL wrapping a brand's real domain is not flagged", () => {
        // Regression test: SketchyUrlCheck used to read url.hostname
        // directly, which is "" for blob: URLs — now routed through
        // UrlUtils.getHostname(), which unwraps blob: URLs correctly.
        assert.equal(SketchyUrlCheck.check("blob:https://google.com/uuid-here").score, 0);
    });

    test("a blob: URL wrapping an unrelated host with a brand keyword is still flagged", () => {
        const r = SketchyUrlCheck.check("blob:https://paypal-login-secure.com/uuid-here");
        assert.ok(r.score > 0);
    });
});

// v3.6.1 (from 3P Matrix 5.1.3, missed until now; URLhaus: www-featherwallet.com, a fake wallet) — check 7.
describe("SketchyUrlCheck — registered domain starting with \"www-\"", () => {
    const FAKE_WWW_DASH   = "https://www-featherwallet.com/download/files/release.exe";
    const WWW_DASH_SUBDOM = "https://www-01.ibm.com/support/";          // registered domain is ibm.com
    const TRANSLATE_PROXY = "https://www-scribd-com.translate.goog/doc/1"; // exempt proxy naming

    // Next version (3P Matrix 6.2.0): a level-1 hard fact of its own (WwwDomain, always warns) — wwwDashDomain(host);
    // no longer part of the sketchy-URL score.
    const host = (url) => new URL(url).hostname;
    test("a \"www-\" registered domain is flagged", () => {
        assert.equal(SketchyUrlCheck.wwwDashDomain(host(FAKE_WWW_DASH)), true);
        assert.ok(!SketchyUrlCheck.check(FAKE_WWW_DASH).signals.some(s => s.includes("www-")));   // not counted twice
    });
    test("a \"www-\" SUBDOMAIN of a real site is not this pattern", () => {
        assert.equal(SketchyUrlCheck.wwwDashDomain(host(WWW_DASH_SUBDOM)), false);
    });
    test("Google Translate's proxy host is exempt", () => {
        assert.equal(SketchyUrlCheck.wwwDashDomain(host(TRANSLATE_PROXY)), false);
    });
});

// Next version (from 3P Matrix 6.1.0, owner 2026-12-07) — check 8 (domain shape) and check 9 (file from a WordPress
// system folder), plus hackedWordPressPage() (pages; used by 3P Matrix / Safe Surfing Sentinel's site check).
describe("SketchyUrlCheck — odd domain-name shape (check 8)", () => {
    const SHAPE = "Unusual domain name";
    test("five or more hyphens is flagged", () => {
        assert.ok(SketchyUrlCheck.check("https://get-free-office-key-now-fast.example/a.zip").signals.some(s => s.includes(SHAPE)));
    });
    test("\"--\" outside punycode is flagged, inside punycode it is not", () => {
        assert.ok(SketchyUrlCheck.check("https://login--microsoft.com/a.zip").signals.some(s => s.includes(SHAPE)));
        assert.ok(!SketchyUrlCheck.check("https://xn--bcher-kva.example/a.zip").signals.some(s => s.includes(SHAPE)));
    });
    test("an underscore is flagged", () => {
        assert.ok(SketchyUrlCheck.check("https://a_b.example.com/a.zip").signals.some(s => s.includes(SHAPE)));
    });
    test("several shapes count once", () => {
        const r = SketchyUrlCheck.check("https://a_b-c-d-e-f-g--h.example.com/");
        assert.equal(r.signals.filter(s => s.includes(SHAPE)).length, 1);
    });
    test("an ordinary host is not flagged", () => {
        assert.ok(!SketchyUrlCheck.check("https://download.mozilla.org/firefox.exe").signals.some(s => s.includes(SHAPE)));
    });
});

describe("SketchyUrlCheck — file from a WordPress system folder (check 9) and hackedWordPressPage()", () => {
    const WP = "WordPress system folder";
    test("a program in a plugin folder is flagged", () => {
        assert.ok(SketchyUrlCheck.check("https://bakery.example/wp-content/plugins/x/update.exe").signals.some(s => s.includes(WP)));
    });
    test("a file in wp-content/uploads is not (real sites serve their downloads there)", () => {
        assert.ok(!SketchyUrlCheck.check("https://bakery.example/wp-content/uploads/2024/05/menu.pdf").signals.some(s => s.includes(WP)));
    });
    test("pages: a kit folder in uploads is a hacked-WordPress page, a picture is not", () => {
        assert.equal(SketchyUrlCheck.hackedWordPressPage("/wp-content/uploads/2024/secure/"), "/wp-content/");
        assert.equal(SketchyUrlCheck.hackedWordPressPage("/wp-content/uploads/2024/05/photo.jpg"), null);
    });
    test("pages: the real admin and Chrome's change-password address are not", () => {
        assert.equal(SketchyUrlCheck.hackedWordPressPage("/wp-admin/edit.php"), null);
        assert.equal(SketchyUrlCheck.hackedWordPressPage("/.well-known/change-password"), null);
        assert.equal(SketchyUrlCheck.hackedWordPressPage("/wp-admin/office365.html"), "/wp-admin/");
    });
});
