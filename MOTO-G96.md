# Moto G96 5G Physical Device Validation Matrix

Status: pending physical device testing. Record Android version, build fingerprint, carrier, signal strength, app version (`3.0`), active profile, and date for every run. Never fabricate measurements or test with real financial credentials without verifying exclusions first.

- [ ] **Install & Integrity**: Verify `sha256sum -c downloads/SHA256SUMS`. Keep Google Play Protect enabled. Install `BenX-AdShield-debug.apk`. Deny VPN consent once (verify connectivity unaffected), then grant VPN consent.
- [ ] **Ordinary Browsing**: Compare Chrome (with system DNS) and BenX Private Browser on 3 everyday news/media sites under `Balanced` and `Aggressive`. Verify IPv4 & IPv6 resolution and cosmetic hiding inside BenX Private Browser.
- [ ] **Mobile Games**: Launch at least 3 free ad-supported games; test gameplay, multiplayer/cloud save sync, and compare `Balanced` vs `Aggressive`. Document any rewarded-ad breakage.
- [ ] **Free Apps, News & Shopping**: Test 3 ad-supported apps, news readers, and shopping apps; record observed DNS blocks vs Layer 3 SNI blocks vs remaining first-party/server-side ads honestly.
- [ ] **Wi-Fi / Cellular & 5G Handover**: Switch Wi-Fi -> 5G mobile data -> Wi-Fi during active browsing and streaming. Confirm `Guard.link` transitions (`Wi-Fi` / `Mobile • 5G`), DNS cache clears cleanly, and active TCP/UDP sessions recover without stalled sockets.
- [ ] **Battery & Memory**: Run a standardized 30-minute workload 3 times (`Off`, `Balanced`, `Aggressive` with 3D Radar vs 2D Eco). Capture `adb shell dumpsys meminfo io.benx.shield` and `adb shell dumpsys batterystats`.
- [ ] **Long-Running Stability**: Leave protection active overnight (8+ hours); verify persistent notification, Quick Settings tile, Home-screen widget sync, and zero leaked sockets/threads.
- [ ] **VPN Conflict Handling**: Activate another VPN app while BenX is running; confirm `Guard.onRevoke()` cleanly updates status to `Consent withdrawn` and releases resources.
- [ ] **Google Pay / PhonePe / Banking**: Test Safe Pay Mode (`Exclude Banking Apps` and `Pause 5 min` auto-restore). Confirm normal UPI/banking launch and non-transactional navigation without any Play Integrity bypasses.
- [ ] **Reboot Recovery**: Enable `Attempt resume on device reboot`, reboot device, and verify post-boot notification / service recovery within Android background restrictions.
