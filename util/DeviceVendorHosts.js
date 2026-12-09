"use strict";

/**
 * DeviceVendorHosts.js — next version (owner 2026-12-09, project doc claude/warning-redesign-2026-12-09.md §II.7).
 *
 * Dynamic-DNS services that belong to a DEVICE maker: an address there only exists for someone who owns that
 * device (a Synology / QNAP NAS, a FRITZ!Box, a TP-Link or ASUS router). That is a high barrier for attackers, so
 * these hosts give NO sign in the site and download checks (they are on the Combined hosts list through HaGeZi
 * DynDNS), and the vendor's own standard ports count as usual ports there (a home NAS opens on :5001).
 *
 * Public interface:
 *   DeviceVendorHosts.LIST                 frozen [{ domain, vendor, ports }]
 *   DeviceVendorHosts.isVendorHost(host)   → boolean (the domain itself or any subdomain)
 *   DeviceVendorHosts.usualPortsFor(host)  → number[] (the vendor's standard ports; [] for any other host)
 *
 * Pure: no chrome.* access, no state. To add a vendor service: one row below.
 */
export const DeviceVendorHosts = (function () {

    // ── Settings (one place) ────────────────────────────────────────────────────
    // ports: the vendor's documented standard ports for its web interface (besides 443 / 8443, usual everywhere).
    const SYNOLOGY_PORTS = Object.freeze([5000, 5001]);          // DSM http / https
    const QNAP_PORTS     = Object.freeze([8080, 8081]);          // QTS http / https
    const NO_EXTRA_PORTS = Object.freeze([]);
    const LIST = Object.freeze([
        Object.freeze({ domain: "synology.me",     vendor: "Synology", ports: SYNOLOGY_PORTS }),
        Object.freeze({ domain: "myds.me",         vendor: "Synology", ports: SYNOLOGY_PORTS }),
        Object.freeze({ domain: "diskstation.me",  vendor: "Synology", ports: SYNOLOGY_PORTS }),
        Object.freeze({ domain: "i234.me",         vendor: "Synology", ports: SYNOLOGY_PORTS }),
        Object.freeze({ domain: "quickconnect.to", vendor: "Synology", ports: SYNOLOGY_PORTS }),
        Object.freeze({ domain: "myqnapcloud.com", vendor: "QNAP",     ports: QNAP_PORTS }),
        Object.freeze({ domain: "myfritz.net",     vendor: "AVM",      ports: NO_EXTRA_PORTS }),
        Object.freeze({ domain: "tplinkdns.com",   vendor: "TP-Link",  ports: NO_EXTRA_PORTS }),
        Object.freeze({ domain: "asuscomm.com",    vendor: "ASUS",     ports: NO_EXTRA_PORTS }),
    ]);

    function rowOf(host) {
        const h = String(host || "").toLowerCase().replace(/\.$/, "");
        if (!h) return null;
        return LIST.find((r) => h === r.domain || h.endsWith("." + r.domain)) || null;
    }

    function isVendorHost(host) { return !!rowOf(host); }

    function usualPortsFor(host) { return rowOf(host)?.ports ?? NO_EXTRA_PORTS; }

    return { LIST, isVendorHost, usualPortsFor };
})();
