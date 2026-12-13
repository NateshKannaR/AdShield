# BenX AdShield
An experimental, local DNS filter for Android 10+ built in Java. Inspired by [AdAway](https://github.com/AdAway/AdAway). No root, system hosts edits, certificate installation or remote VPN gateway.

**[Download debug APK](downloads/BenX-AdShield-debug.apk)** · [SHA-256](downloads/SHA256SUMS) · [Privacy](PRIVACY.md) · [Credits](NOTICES.md)

This debug build is for controlled testing. Device validation is pending. Keep Play Protect on. Verify the checksum with `sha256sum -c downloads/SHA256SUMS` from the repository root. With USB debugging authorized, run `adb install -r downloads/BenX-AdShield-debug.apk`. Alternatively open the APK on the phone and allow installation from that source temporarily. Debug builds from other machines can have different signing keys.

## First session
1. Open BenX AdShield, read the disclosure, select **Start protection** and approve the Android VPN prompt. This replaces another active VPN.
2. Check **Overview** for active status and resolver failures. For a controlled check, add a custom block for example.org, open it in a browser using Android DNS, then remove the rule. Compare with example.com. Flush cached DNS or wait for expiry between changes.
3. **DNS & storage** enables optional history. **DNS activity** opens exact-domain rules when you tap a row. Review an unexpected block by pausing filtering for five minutes. Only allow a domain you trust. Report AdAway false positives at the link in Credits after removing private information.
4. **Apps** exclusions take effect after stopping and restarting protection. They preserve internet access. A pause keeps Cloudflare forwarding active. Stop the VPN for normal system routing.

## Architecture

```mermaid
flowchart LR
  Apps --> System[Android DNS] --> TUN[VPN DNS routes only]
  TUN --> Parser[IPv4 or IPv6 UDP decoder] --> Rules
  Rules -->|blocked| NX[NXDOMAIN]
  Rules -->|allowed| Cache -->|miss| Cloudflare[DoH or DoT]
  Cloudflare --> Reply[Validated question + packet checksums]
  NX --> Reply
  Cache -->|hit| Reply
  Reply --> TUN
  Worker[WorkManager HTTPS refresh] --> Validator[Validate then atomic replace] --> Rules
  Rules -. optional .-> Room[Encrypted domain history] --> Orbit[Canvas network view]
```

Only 192.0.2.2/32 and fd42:be::2/128 are routed to the tunnel. DoH uses the underlying non-VPN network and DoT also protects its TCP socket. Both target Cloudflare 1.1.1.1. Network changes clear the cache. A 256-entry cache ages simple positive answers for at most five minutes. Transport failures return SERVFAIL. An upstream DNS error response still counts as a forwarded query.

Rule precedence is allow, custom block, optional threat feed, known trackers, known ads, AdAway hosts. Plain rules include subdomains and an initial = means exact. Ad and tracker counts use small curated sets. Ambiguous hosts remain in the overall blocked count. Uptime includes pauses. The dashboard shows the current or last in-process session. The map displays up to 30 unique destinations from the latest 150 stored events across sessions.

## Compatibility and limits

| Area | Implementation and limits |
| --- | --- |
| Android | min 29, compile/target 36. Moto G96 5G and other devices still need testing. |
| DNS | IPv4/IPv6 UDP to local DNS. Encrypted upstream TCP fallback via DoT. No inbound TCP DNS server, fragments or IPv6 extension handling. Responses exceeding tunnel capacity return SERVFAIL. IPv4 resolver connectivity required. |
| Coverage | Hardcoded IPs, app-managed encrypted DNS, strict Private DNS, first-party ads and embedded video can bypass filtering. No HTTPS inspection. |
| Apps | Launcher app exclusions. No firewall, per-app attribution, separate Wi-Fi policies or banking security modifications. |
| Lists | Bundled AdAway plus optional HaGeZi TIF Mini. Fixed HTTPS sources only. No arbitrary feed import. Syntax and size checks cannot detect every poisoned or inaccurate entry. |
| Browser | Restricted HTTPS WebView. Cookies and site JavaScript disabled. Cosmetic removal attempt is confined to this WebView and may fail with scripting disabled. Redirects and WebView interception limitations apply. |
| Analysis | Local repeat threshold, 10 or more events within one minute among latest 150. No inferred app identity, AI or bandwidth estimates. |
| Visualization | Canvas perspective projection, drag, zoom, inspection and lower-power static mode. Unattributed queries only. |

If connectivity fails, stop protection, check Wi-Fi or cellular access, captive portals, VPN lockdown, Private DNS and resolver reachability. Switch transport under DNS & storage. Do not change payment app integrity settings. This app does not support always-on lockdown.

## Development and results
Use JDK 17, Android SDK 36 and Build Tools 36.0.0. Open in Android Studio or run:

```sh
./gradlew testDebugUnitTest assembleDebug assembleDebugAndroidTest
./gradlew connectedDebugAndroidTest  # authorized test device
./gradlew assembleRelease           # minified, unsigned
```

Local debug assembly and instrumentation APK assembly passed. 11 JVM tests passed with zero failures, including controlled packets, 20,000 randomized inputs, TTL aging, encrypted transport fallback with test doubles, suffix boundaries, real bundled ad.doubleclick.net matching and rejected list replacement. The downloaded HaGeZi snapshot parsed to 125,801 entries. Android Build Tools verified the APK v2 signature.

No device or emulator run. Instrumentation covers Room pruning, Keystore and allowlist precedence. Still needed: consent and revocation, service restart and cleanup, handover, app exclusions, actual DNS traffic, TCP client behavior, update interruption, UI and battery tests. Schema v1 has no prior migration. No CPU, memory, battery or latency benchmark results are claimed. For a device baseline, compare equivalent timed workloads with protection off, on, then with history and orbit active. Record Android Studio profiler CPU, adb shell dumpsys meminfo io.benx.shield, batterystats and measured resolver latencies.
