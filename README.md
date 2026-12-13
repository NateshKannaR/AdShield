# BenX AdShield 2.0

A native Java DNS privacy app for Android 10 and later. This is a test build. It uses Android VPN consent without root, Shizuku, an unlocked bootloader or installing certificates.

[Debug APK](downloads/BenX-AdShield-debug.apk) · [Unsigned AAB](downloads/BenX-AdShield-release-unsigned.aab) · [SHA-256](downloads/SHA256SUMS) · [Moto G96 test plan](MOTO-G96.md) · [Privacy](PRIVACY.md) · [Notices](NOTICES.md)

## Install and try

1. Verify the download against SHA256SUMS. From a checkout, run `sha256sum -c downloads/SHA256SUMS`. Keep Play Protect enabled. Install through the Android package installer or use `adb install -r downloads/BenX-AdShield-debug.apk` on an authorized device. Other debug builds may have different keys. Export your block rules before uninstalling a differently signed build.
2. Read the disclosure and tap Start VPN. Android requests consent and may replace another VPN. Confirm the status, provider and failure count. Only one VPN can be active. The notification opens controls.
3. In Domain rules, check ad.doubleclick.net and example.org. Test using a browser that follows Android DNS. Cached answers can persist. First-party ads, YouTube video ads, embedded media, hardcoded IPs and app-level encrypted DNS can bypass domain blocking.
4. To investigate a broken service enable local history, reproduce the problem, then open Smart Recovery. Check the source and exact hostname. Try a short pause first. A ten-minute exception overrides even alias filtering. Do not trust a domain based on volume alone. Manual single-rule edits can be undone in reverse order. Bulk merges are outside the undo stack.
5. For a sensitive app, select its exclusion and restart protection. The app keeps internet access and bypasses the VPN. No integrity or banking checks are modified. If a portal, lockdown policy or network issue prevents resolution, stop the VPN and sign in or diagnose the underlying link. Check Private DNS and browser DNS settings. No automatic downgrade to plaintext is provided.

## Release notes

This upgrade preserves the original namespace, VPN routes, scheduled maintenance, browser, preferences and Keystore alias. Room migrates v1 to v2 by adding encrypted rule details. Old rows retain their outcome without inferred attribution.

- Balanced uses AdAway and SDK categories with optional TIF Mini. Strict also enables HaGeZi Light, TIF and CNAME checks. Custom exposes individual switches. Refresh after enabling a source. Until successful download, an enabled feed can have zero loaded entries.
- Custom rules support exact names prefixed with = and suffix matches at label boundaries. Settings imports plain names, loopback hosts mappings and simple ||domain^ blocks from a text document. Limits are 256 KiB and 5,000 unique rules. Unsupported syntax rejects the import. Export covers custom blocks only.
- Activity Explorer searches the newest 150 saved outcomes. Network Radar renders up to 30 distinct destinations from that window. Its scrubber moves by event, including across sessions. Particles represent observations, not packet volumes. The week summary counts retained events only. No geographic or app identity inference.
- Cloudflare is the default. Quad9, Google and AdGuard use their own endpoints. Presets retry between DoH and DoT at the same provider. Custom HTTPS POST accepts no credentials, query string or fragment. Probes request example.org.
- The optional WebView blocks filtered resource hosts, suppresses new windows and disables cookies. Site scripting is off by default. Opting in also enables CSS hiding of common ad elements. Redirects, site policies and WebView limitations can interfere. Browser exceptions are session-only and cannot override VPN blocks.

## Data flow

```mermaid
flowchart LR
    Client[Android DNS] --> Tun[VPN DNS routes]
    Tun --> UDP
    Tun --> TCP[Short TCP DNS flow]
    UDP --> Parse[Wire validation]
    TCP --> Parse
    Parse --> Policy
    Policy -->|blocked| NX[NXDOMAIN]
    Policy -->|permitted| Cache
    Cache -->|miss| Up[Network-bound DoH or protected DoT]
    Up --> Verify[Response checks and optional CNAME policy]
    Cache -->|hit| Verify
    Verify --> Return[Checksummed reply]
    NX --> Return
    Return --> Tun
    Lists[WorkManager and atomic files] --> Policy
    Return -. optional .-> Room[Keystore and Room] --> Radar
```

Only 192.0.2.2/32 and fd42:be::2/128 enter the tunnel. Six workers share a queue of 96 requests. Up to 64 partial TCP queries expire on subsequent traffic after 15 seconds. Each connection serves one query. The local TCP adapter assumes ordered delivery and does not implement retransmission, general congestion control or pipelining. UDP respects EDNS limits to 4 KiB and sets TC for larger replies. Query length is limited to 4 KiB. Unsupported input is counted in Smart Recovery.

The 256-entry resolver cache separates providers, transport preferences and networks. Positive TTLs and negative SOA lifetimes limit reuse to at most five minutes. Network changes clear the cache. DNS service failures return SERVFAIL. The upstream counter measures forwarded responses including DNS error codes. Local rules apply before cache lookup. Precedence is temporary exception, allowlist, custom block, threats, tracker and ad categories, AdAway, then Light. The SDK categories are curated and incomplete. List matches retain source and matched domain. Only aliases reachable from the question are inspected. Format validation and HTTPS cannot guarantee source accuracy.

## Support matrix

| Area | Supported | Limits |
|---|---|---|
| VPN | IPv4 and IPv6 DNS over UDP and short TCP | No general TCP/UDP relay, IP fragments, IPv4 options or IPv6 extension headers |
| Apps | Launcher-visible apps, search, alphabetical order, exclusion filter | No complete internet, background, Wi-Fi or mobile firewall. No per-app attribution |
| Network | Handover callbacks, portal indication, encrypted fallback | No guaranteed IPv6-only upstream connectivity or automatic portal login |
| Sources | AdAway, HaGeZi Light and TIF Mini, local custom blocks | No arbitrary remote subscriptions, full Adblock syntax or public suffix validation |
| Recovery | Exact exception, source inspection, manual rule undo | No automatic exemptions or confirmed causal attribution |
| Visualization | Canvas perspective, zoom, rotate, playback, static mode | Retained recent events only |
| Device | API 29 minimum, API 36 target | Moto G96 and real banking, gaming and carrier testing pending |

## Build

Use Android Studio or JDK 17, SDK 36 and Build Tools 36.0.0.

```sh
./gradlew testDebugUnitTest assembleDebug assembleDebugAndroidTest bundleRelease runtimeInventory
python3 tools/audit.py
./gradlew connectedDebugAndroidTest
```

The release bundle under app/build/outputs/bundle/release requires private signing for distribution. No signing material is in the repository. CI checks OSV for the resolved release runtime coordinates. A clean scan only reflects advisories indexed at that time. Hosted Android 14 emulator tests additionally enable the disposable test argument, reserved for CI emulators.

See [validation notes](VALIDATION.md) for results and pending work.
