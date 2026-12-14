# BenX AdShield 3.0 Privacy Policy

BenX AdShield 3.0 operates locally on your device using Android's `VpnService` API. It requires no root access, no Shizuku, no cloud filtering proxy, no login, no third-party analytics SDK, and no HTTPS MITM certificate installation.

## Network Data Handling
- **Local Packet Forwarding**: TCP and UDP packets routed through the local VPN tunnel are forwarded directly from your device to their destination via Android-protected sockets. BenX never decrypts TLS/HTTPS payloads or reads encrypted application data.
- **Passive Metadata Inspection**: When enabled (Layer 3), BenX inspects only the unencrypted TLS ClientHello SNI hostname and cleartext HTTP `Host`/path headers in memory to evaluate active block rules. Cookies, passwords, authorization headers, payment details, and message contents are never stored or transmitted.
- **Encrypted DNS**: Permitted DNS queries are sent over DoH or DoT only to the DNS provider you select (Cloudflare by default; alternatives include Quad9, Google, AdGuard, or a validated custom HTTPS endpoint). That resolver receives your DNS query and IP address under its own privacy policy.
- **Filter List Updates**: Enabled blocklists (AdAway, OISD, HaGeZi, StevenBlack, EasyList, EasyPrivacy, and user-added HTTPS subscriptions) are downloaded directly over HTTPS when refreshed or scheduled daily.

## Local Storage & User Control
- **Optional Encrypted Activity History**: Activity history starts OFF. When enabled, up to 2,000 events are stored locally in Room with hostnames and rule details encrypted via AES-256-GCM using an Android Keystore key (`benx.dns.history`). Retention defaults to 24 hours (configurable: 1h, 24h, 168h) and can be deleted immediately at any time.
- **Private Browser**: Cookies and third-party cookies are disabled, cache is off, and leaving or wiping the browser clears WebView history, cache, cookies, and web storage.
- **Backups**: JSON configuration exports contain only settings, custom rules, app firewall selections, and subscription URLs — never encrypted activity history.
- **Erase All Data**: Settings provides one-tap deletion of history and full app data reset. Android Auto Backup is disabled (`android:allowBackup="false"`).
