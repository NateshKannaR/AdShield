# Moto G96 5G validation checklist

Status: pending physical testing. Record Android version, build fingerprint, carrier, Wi-Fi conditions, app version, profile and time for each run. Use a test account and keep personal information out of reports.

- [ ] Install the checksum-verified debug APK. Leave Play Protect and integrity checks enabled. Verify initial history is off. Deny VPN authorization and confirm that traffic is unchanged. Then grant it.
- [ ] **Ordinary browsing** — compare example.org and two everyday sites with VPN off and Balanced active. Test A and AAAA resolution on dual-stack Wi-Fi and cellular. Record strict Private DNS and browser Secure DNS settings.
- [ ] **Filtering** — test a controlled domain you own. Block its exact name and test sibling access. Repeat with a suffix, add a narrow exception, then remove it. Avoid browser cache when comparing results. Inspect the source and reason.
- [ ] **Recovery** — test a ten-minute exception through expiry and after process exit. Confirm immediate revoke and undo of a permanent change. Confirm deletion of history and separate rule history.
- [ ] **Games** — launch a free game, sign in with a test profile, play a match and check reconnect and save sync. Compare Strict and Balanced. A blocked rewarded ad can prevent rewards.
- [ ] **Sensitive apps** — try the app launch and ordinary non-transactional screens separately with VPN off, on and excluded after restart. Do not record PINs, OTPs or payment details. Stop if the app warns about a VPN. No bypasses.
- [ ] **Network changes** — switch Wi-Fi to mobile and back during repeated permitted and blocked lookups. Verify the link label, portal warning, state after airplane mode, and behavior when TCP 853 is unavailable. Test each provider and an unavailable HTTPS endpoint.
- [ ] **Lifecycle** — revoke VPN through Android, replace with another VPN, stop and restart 20 times, sleep overnight and check notification, memory, sockets, worker threads and DNS recovery. Always-on lockdown is unsupported.
- [ ] **Subscriptions** — interrupt a refresh. Verify the prior list still blocks. Check malformed imports, valid imports, disabled categories and export contents.
- [ ] **UI** — use TalkBack, large font, rotation and reduced motion. Replay history, select a filtered node, compare low-power mode, then verify session and browser data deletion.
- [ ] **Measurements** — repeat the same 30-minute workload three times for off, Balanced, Strict and history with Radar. Capture Android Studio CPU traces, adb shell dumpsys meminfo io.benx.shield, batterystats deltas and median/p95 provider probe latency. Match brightness and signal strength. Report variation and sample sizes.
