# BenX AdShield 3.0

A native Java, privacy-first, system-wide Android advertisement and tracker blocking engine for Android 10 (API 29) and later. Built on Android `VpnService` without root, bootloader unlocking, Shizuku, HTTPS MITM certificates, or app modification.

[Debug APK](downloads/BenX-AdShield-debug.apk) · [Unsigned AAB](downloads/BenX-AdShield-release-unsigned.aab) · [SHA-256](downloads/SHA256SUMS) · [Moto G96 5G Test Plan](MOTO-G96.md) · [Validation Results](VALIDATION.md) · [Privacy Policy](PRIVACY.md) · [Third-Party Notices](NOTICES.md)

## What is new in 3.0

- **Full-Network Local VPN Forwarding (`TunnelEngine` + `IpPacket`)**: Pure-Java NIO IPv4 & IPv6 TCP/UDP forwarding engine with IPv4 fragment reassembly, TCP 3-way handshake, out-of-order segment buffering, exponential RTO retransmission, receive-window flow control, UDP NAT, protected loop-free upstream sockets, configurable LAN bypass, and DNS-only fallback mode.
- **5-Layer Filtering Architecture**:
  - **Layer 1 (DNS)**: Exact (`=`), suffix, CNAME alias inspection, DoH & DoT with fallback, primary/secondary provider fallback, port 53 interception, and EDNS/TTL caching.
  - **Layer 2 (Endpoint Intelligence)**: Maintained multi-source `DomainTrie` with deduplication and provenance.
  - **Layer 3 (Connection-Level)**: Passive, non-decrypting TLS ClientHello SNI & cleartext HTTP Host inspection, conservative DNS-to-IP shared-CDN handling, user IP/CIDR rules, and optional port-853 DoT bypass guard. Unknown destinations are never auto-blocked.
  - **Layer 4 (Protected Private Browser)**: WebView with EasyList/EasyPrivacy network filtering, browser-scoped CSS cosmetic hiding, popup suppression, third-party cookie blocking, per-site exceptions, and session wipe on exit.
  - **Layer 5 (SDK Catalog)**: Categorized Google Ads, Unity Ads, AppLovin, Meta Ads, InMobi, IronSource, Adjust, AppsFlyer, and telemetry toggles without breaking authentication or payments.
- **Blocklist Aggregation Studio**: AdAway, OISD Small, HaGeZi Multi Light, StevenBlack Unified, HaGeZi Multi Pro, HaGeZi TIF Mini, EasyList, EasyPrivacy, plus validated custom HTTPS subscriptions with atomic updates and last-known-good (`.lkg`) snapshots.
- **4 Protection Modes**: `Balanced`, `Aggressive`, `Maximum Protection` (with breakage warning), and `Custom`, with one-tap switching and `Restore previous`.
- **Explainable Classifier & Per-App Firewall**: Uses Android `ConnectivityManager.getConnectionOwnerUid` (API 29+) when available, displays unattributed system connections honestly, and supports `Protected`, `Excluded`, `Block Internet`, `Block Wi-Fi`, and `Block Mobile` policies.
- **BenX Safe Pay Mode**: Detects installed UPI/banking apps, enables one-tap exclusions and timed Safe Pay pauses with automatic restoration — without touching Play Integrity or banking security checks.
- **Live 3D Network Radar & OLED UI**: Interactive 3D digital twin (`BattlefieldView`) with yaw/pitch rotation, zoom, node inspection, filters, timeline replay, 2D eco mode, Quick Settings tile, home-screen widget, and full JSON backup/restore.

## Install and try

1. Verify checksums before installing: `sha256sum -c downloads/SHA256SUMS`.
2. Keep Google Play Protect enabled. Install via Android package installer or `adb install -r downloads/BenX-AdShield-debug.apk`.
3. Read the disclosure and tap **Start Shield 3.0**. Grant Android VPN consent.
4. Select **Balanced** (default), **Aggressive**, **Maximum Protection**, or **Custom** in **Profiles & Rules** or **Blocklist Studio**, and refresh enabled lists.
5. For banking/UPI apps (Google Pay, PhonePe, Paytm, BHIM, bank apps), open **App Firewall** to exclude them or use **Safe Pay 5m** for a timed pause.

## Architecture

```mermaid
flowchart LR
    Apps[Device Apps & Browsers] --> Tun[VpnService TUN 0.0.0.0/0 & ::/0]
    Tun --> Parse[IpPacket IPv4/IPv6 + Fragment Reassembly]
    Parse -->|Port 53 DNS| DnsFilter[Layer 1/2/5 DNS & CNAME Engine]
    DnsFilter -->|Blocked| NX[NXDOMAIN]
    DnsFilter -->|Permitted| UpDns[Protected DoH / DoT + Fallback]
    UpDns --> IpMap[DnsIpMap Shared-IP Tracker]
    Parse -->|TCP/UDP| L3[Layer 3 App Firewall + IP Rules + SNI/HTTP Inspect]
    L3 -->|Blocked| RST[RST / Drop + Explain Reason]
    L3 -->|Permitted| Proxy[Protected NIO SocketChannel / DatagramChannel]
    Proxy --> Tun
    NX --> Tun
```

## Compatibility & limitations

| Area | Supported | Unavoidable Limitations |
|---|---|---|
| Network | IPv4 & IPv6 TCP/UDP forwarding, IPv4 fragment reassembly, DNS over UDP/TCP | ICMP/non-TCP/UDP protocols are not proxied; IPv6 non-atomic fragments are dropped |
| Ad Blocking | DNS, CNAME, TLS SNI, cleartext HTTP, SDK endpoints, EasyList/EasyPrivacy in Private Browser | Cannot remove encrypted first-party ads (e.g. YouTube video streams) or server-side injected ads without breaking HTTPS privacy |
| Cosmetic Hiding | CSS element hiding inside BenX's Private Browser | Does not modify or hide UI placeholders inside unrelated third-party Android apps |
| Attribution | `getConnectionOwnerUid` on Android 10+ | System `netd` DNS lookups and OS-unattributed sockets display honestly as `Unattributed / System` |
| Banking | User exclusions & timed Safe Pay pause | No Play Integrity bypass; physical Moto G96 5G & banking verification remains pending |
| SDK | API 29 minimum, API 36 target | Release `.aab` requires private keystore signing prior to store distribution |

## Build and verify

```sh
./gradlew testDebugUnitTest assembleDebug assembleDebugAndroidTest bundleRelease runtimeInventory
python3 tools/audit.py
./gradlew connectedDebugAndroidTest -Pandroid.testInstrumentationRunnerArguments.disposable=true
```
