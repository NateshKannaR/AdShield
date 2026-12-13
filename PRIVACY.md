# Privacy
AdShield inspects domain lookups routed into its local VPN. It does not decrypt other applications' HTTPS content. No account, advertising SDK, analytics service or hidden telemetry is included.

Cloudflare receives permitted DNS messages over HTTPS or TLS and can see your source IP. See [Cloudflare's resolver policy](https://developers.cloudflare.com/1.1.1.1/privacy/public-dns-resolver/). AdAway receives daily and manual list requests. Enabling the optional threat feed also contacts GitHub. These downloads reveal your IP and ordinary request metadata. Browser destinations receive web requests directly.

Rules, selected packages and preferences are in app-private storage. Recent DNS answers reside in memory. Optional history defaults off. Room stores AES-GCM encrypted hostnames with an Android Keystore key, plus plaintext timestamps and outcomes. A debug build permits debugging. Do not use it for sensitive sessions.

History is capped at 2,000 events with 1, 24 or 168 hour retention. Pruning occurs on use and hourly via WorkManager subject to system delays. Turning logging off stops new entries. Delete history separately or erase app data in DNS & storage. Leaving the browser requests cache, cookies, web storage and history clearing. Android backup is disabled.
