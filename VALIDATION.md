# BenX AdShield 3.0 Verification Log

## Build & Dependency Audit
- Toolchain: JDK 21 (compiling Java 17 bytecode), Gradle 8.14.3, AGP 8.10.1, `compileSdk 36`, `targetSdk 36`, `minSdk 29`, Build Tools `36.0.0`.
- `bundleRelease`: R8 minification and `lintVitalRelease` succeeded cleanly.
- OSV dependency audit (`python3 tools/audit.py`): 66 resolved runtime Maven coordinates checked against `https://api.osv.dev/v1/querybatch` with 0 reported advisories at check time.

## Automated Unit Tests (`./gradlew testDebugUnitTest`)
34 unit tests executed and passed with 0 failures and 0 skips across:
- `DnsTest` (11 tests): IDN normalization, bounds, fuzzing, rule boundary matching, bundled `hosts.txt` check (`ad.doubleclick.net` blocked, `www.example.org` allowed), response validation, threat format, TTL aging, IPv4/IPv6 checksums, truncation fallback, resolver unavailability.
- `EngineTest` (10 tests): EDNS0 limits, CNAME compression & loop rejection, negative SOA TTL, split TCP DNS across IPv4/IPv6, untrusted endpoint rejection, malformed packet corpus (5,000 cases), rule import validation, TLS error fail-closed, UDP integrity, TCP capacity & expiry.
- `TrieAndBlocklistTest` (3 tests): `DomainTrie` exact/suffix/exception deduplication, StevenBlack & OISD format parsing, 50,000-rule trie memory & lookup latency benchmark.
- `AdblockFilterTest` (2 tests): EasyList/EasyPrivacy `$third-party`, `$domain=`, `@@` exceptions, browser-only cosmetic CSS scoping, and atomic `clear()` resetting both rule lists and `DomainTrie`.
- `PacketAndForwardingTest` (5 tests): IPv4/IPv6 TCP & UDP checksum roundtrip, out-of-order IPv4 fragment reassembly, TLS ClientHello SNI & cleartext HTTP Host/path extraction, CIDR IP rules & conservative shared-CDN handling, and Layer 3 Pause / Safe Pay window bypass.
- `ClassifierAndValidationTest` (3 tests): Unknown domains never auto-blocked, `SdkCatalog` precision preserving auth/payment domains (`accounts.google.com`, `pay.google.com`, `graph.facebook.com`), and `ValidationSuite.runControlled` (zero false positives, separated DNS / Layer 3 / Browser metrics).

## Android Emulator Instrumentation (`connectedDebugAndroidTest` on `emulator-5554`, API 37 `ranchu`)
All 7 instrumentation tests executed and passed with 0 skips:
- `DeviceTest.navigation`: Rendered all 15 screens (`0..14`).
- `DeviceTest.aliasOverride`: CNAME alias blocking and exact allowlist precedence.
- `DeviceTest.migration`: Room v1-to-v2 schema migration.
- `StorageTest.overrideAndPrune`: Android Keystore AES-GCM roundtrip, rule priority, and Room pruning.
- `FullTunnelIntegrationTest.backupRestoreLkgAndValidation`: JSON backup/restore schema validation, last-known-good (`.lkg`) fallback when primary subscription file is corrupted, and `ValidationSuite.runControlled` on Android runtime.
- `FullTunnelIntegrationTest.fullTunnelForwardingAndSniBlocking`: Live `0.0.0.0/0` + `::/0` full-tunnel VPN forwarding real HTTP/TCP traffic (`HEAD /` to `example.org:80`) through `TunnelEngine` AND blocking direct-IP `ad.doubleclick.net` TLS ClientHello via Layer 3 SNI inspection.
- `TunnelTest.consentBlockAndRestart`: Android VPN consent dialog, IPv4/IPv6 UDP & TCP DNS blocking, permitted live DNS resolution, and app exclusion restart.

## Pending Physical Verification
Physical Moto G96 5G hardware, carrier 5G handover, real mobile games, Google Pay / PhonePe live transactions, and 30-minute CPU/memory/battery benchmarks have not been executed in this workspace. See [MOTO-G96.md](MOTO-G96.md).
