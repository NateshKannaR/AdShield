# 2.0 verification log

## Local build
JDK 17, Gradle 8.14.3, Android Gradle Plugin 8.10.1, API 36, Build Tools 36.0.0. The cloud workspace lacks /dev/kvm. Emulator checks run on GitHub Actions. The SDK emitted an optional platform-tools warning locally. No local ADB test is claimed.

The unit suite passed 21 tests across DnsTest and EngineTest with no skips. It exercises UDP integrity, both IP families, segmented TCP requests, SYN capacity and expiry, compressed CNAME targets and pointer loops, EDNS limits, negative SOA and positive TTLs, normalization, exact and suffix rules, invalid imports, list rejection, TLS error doubles, truncation fallback and malformed inputs. The controlled bundled-list check matches ad.doubleclick.net and leaves www.example.org clear.

The runtime audit sent 66 resolved Maven coordinates to OSV. No matching advisories were returned at the time of the check. This does not cover every build tool or unpublished vulnerability. Feed verification used HTTPS and parsed 91,009 Multi Light rules and 125,801 TIF Mini rules in the snapshots inspected. The app downloads its own copies, so counts vary.

## Android checks
DeviceTest exercises creation of each navigation destination, Room v1 migration and opt-in CNAME blocking with exact allowlist precedence. StorageTest exercises Keystore round-trip, override priority and pruning. TunnelTest uses the Android permission dialog on a disposable emulator only. It sends controlled queries directly to the two virtual DNS addresses. This differs from testing a game or browser that may use its own resolver. See the [CI runs](https://github.com/NateshKannaR/AdShield/actions/workflows/android.yml) for each commit's status.

## Outstanding
The suite does not certify real Wi-Fi/mobile handover, portal sign-in, forced consent withdrawal, third-party app attribution, production signing, every resolver, long-running battery use or universal ad blocking. No physical Moto G96 5G, banking, UPI, game, CPU, memory, DNS latency distribution or battery benchmark result is claimed. Use the [physical device checklist](MOTO-G96.md).
