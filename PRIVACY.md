# BenX AdShield 2.0 privacy policy

AdShield uses Android VPN consent to handle DNS queries sent to two virtual addresses on the phone. Other traffic follows normal Android routes. No login, telemetry SDK, HTTPS interception, custom certificate, root or accessibility service is required.

## Network recipients

Allowed questions, including any client-supplied DNS options, go to the resolver selected in Settings. That service can see the query and source IP. The default is [Cloudflare](https://developers.cloudflare.com/1.1.1.1/privacy/public-dns-resolver/). Alternatives include [Google](https://developers.google.com/speed/public-dns/privacy), [Quad9](https://quad9.net/privacy/policy/) and [AdGuard](https://adguard-dns.io/en/privacy.html). Custom HTTPS endpoints are operated independently. Android may use underlying network DNS to bootstrap a resolver hostname. Encrypted transports do not retry user questions over plaintext. The provider probe sends example.org. Pausing skips local DNS filtering and keeps forwarding active. CNAME checks occur after forwarding the original question.

Enabled lists refresh daily and on request. AdAway and GitHub receive download requests including normal network metadata. Browser destinations receive normal web requests. Turning on scripts enables third-party page code in that session. Site exceptions end on leaving the browser. The browser requests clearing of cache, cookies, history and web storage on exit. WebView and Android may retain their own operating data.

## Local data and control

History starts off. DNS messages may be cached in memory for up to five minutes of reuse. Counters work without saving domains. When enabled, up to 2,000 events are retained in Room. Hostnames and matching details use AES-GCM with an Android Keystore key. Timestamps and coarse outcomes remain plaintext. A bounded writer may omit events under load or when the key is unavailable. Deletion runs on the writer queue. Disable recording before deletion to prevent new entries. Choose 1, 24 or 168 hours. Expiry is enforced on use and by scheduled maintenance subject to Android delays.

App selections, resolver settings, permanent domain rules and the last 20 manual rule edits are app-private preferences. These settings are separate from encrypted activity history. Do not enter secret-bearing provider URLs. Smart Recovery lets you forget rule history. Temporary exceptions live in memory for up to ten minutes or until process exit. Exports contain plaintext custom block rules in a destination you select. Delete exported files separately.

Use Settings → Erase all app data to remove local data. Android backup is disabled. Debug builds are debuggable. Keep Play Protect enabled and avoid sensitive production use until device testing is complete.
