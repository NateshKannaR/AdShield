package io.benx.shield;

import android.app.AlertDialog;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.graphics.drawable.Drawable;
import android.net.*;
import android.os.Build;
import android.os.SystemClock;
import android.provider.Settings;
import android.view.Gravity;
import android.widget.*;
import androidx.work.*;
import java.text.DateFormat;
import java.util.*;
import java.util.concurrent.TimeUnit;

/**
 * Renders the specialized BenX AdShield 3.0 workspaces: Application Firewall + Safe Pay Mode,
 * Profile & Domain/IP Rules Editor, Tracker Explorer, Secure DNS Configuration, Privacy
 * Intelligence Reports, Performance & Validation Runner, Backup & Restore, and Advanced Settings.
 */
final class Screens {
  private Screens() {}

  // ==================== 2. Application Firewall & Safe Pay ====================

  static void appsFirewall(Main m) {
    // Safe Pay Banner
    LinearLayout safeCard = UiTheme.card(m, UiTheme.SURFACE_GRAPHITE, UiTheme.EMERALD);
    boolean active = SafePayManager.isActive();
    safeCard.addView(
        UiTheme.text(
            m,
            active
                ? "BenX Safe Pay Mode ACTIVE • Resumes in " + SafePayManager.remainingSeconds() + "s"
                : "BenX Safe Pay Mode (UPI & Banking Compatibility)",
            15,
            active ? UiTheme.TRACKER_ORANGE : UiTheme.EMERALD,
            true));
    safeCard.addView(
        UiTheme.text(
            m,
            SafePayManager.diagnosticsSummary(m),
            12,
            UiTheme.TEXT_SECONDARY,
            false));
    safeCard.addView(UiTheme.spacer(m, 8));
    LinearLayout spRow = new LinearLayout(m);
    spRow.setOrientation(LinearLayout.HORIZONTAL);
    spRow.addView(
        UiTheme.actionButton(
            m,
            "Exclude Banking Apps",
            UiTheme.SURFACE_ELEVATED,
            UiTheme.EMERALD,
            () -> {
              SafePayManager.excludeAllDetected(m);
              m.toast("Detected payment apps excluded — restart VPN to apply route changes");
              m.show(2);
            }),
        new LinearLayout.LayoutParams(0, -2, 1f));
    spRow.addView(
        UiTheme.actionButton(
            m,
            active ? "Resume Shield Now" : "Pause 5 min",
            active ? UiTheme.EMERALD : UiTheme.SURFACE_ELEVATED,
            active ? 0xFF002418 : UiTheme.TRACKER_ORANGE,
            () -> {
              if (active) SafePayManager.endSafePay(m);
              else SafePayManager.startTimedSafePay(m, 5);
              m.show(2);
            }),
        new LinearLayout.LayoutParams(0, -2, 1f));
    safeCard.addView(spRow);
    m.root.addView(safeCard);

    // Honest Unattributed System row
    AppAttribution.AppStats unattr = AppAttribution.UNATTRIBUTED;
    LinearLayout unattrCard = UiTheme.card(m, UiTheme.SURFACE_GRAPHITE, UiTheme.BORDER_SUBTLE);
    unattrCard.addView(
        UiTheme.text(
            m,
            "Unattributed / System DNS (" + unattr.observedRequests.get() + " req)",
            14,
            UiTheme.BLUE_ACCENT,
            true));
    unattrCard.addView(
        UiTheme.text(
            m,
            "Connections where Android getConnectionOwnerUid returns INVALID_UID or system netd performs DNS are shown honestly here.",
            12,
            UiTheme.TEXT_SECONDARY,
            false));
    m.root.addView(unattrCard);

    EditText query = new EditText(m);
    query.setHint("Search app or package");
    query.setTextColor(UiTheme.TEXT_PRIMARY);
    query.setHintTextColor(UiTheme.TEXT_MUTED);
    m.root.addView(query);

    Spinner filterSpin = new Spinner(m);
    String[] filterOptions = {"All Apps", "Excluded", "Internet Blocked", "Active Traffic"};
    filterSpin.setAdapter(
        new ArrayAdapter<>(m, android.R.layout.simple_spinner_dropdown_item, filterOptions));
    m.root.addView(filterSpin);

    LinearLayout target = m.root;
    m.io.execute(
        () -> {
          PackageManager pm = m.getPackageManager();
          record AppItem(String name, String pkg, Drawable icon) {}
          Map<String, AppItem> items = new TreeMap<>();
          for (ResolveInfo info :
              pm.queryIntentActivities(
                  new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0)) {
            String pkg = info.activityInfo.packageName;
            if (!items.containsKey(pkg)) {
              items.put(
                  pkg,
                  new AppItem(info.loadLabel(pm).toString(), pkg, info.loadIcon(pm)));
            }
          }
          List<AppItem> sorted = new ArrayList<>(items.values());
          sorted.sort((a, b) -> a.name.compareToIgnoreCase(b.name));

          m.runOnUiThread(
              () -> {
                if (m.root != target || m.isDestroyed()) return;
                LinearLayout list = new LinearLayout(m);
                list.setOrientation(LinearLayout.VERTICAL);
                m.root.addView(list);

                Runnable draw =
                    () -> {
                      list.removeAllViews();
                      String q = query.getText().toString().toLowerCase(Locale.ROOT);
                      int modeIdx = filterSpin.getSelectedItemPosition();
                      for (AppItem item : sorted) {
                        if (!(item.name + " " + item.pkg).toLowerCase(Locale.ROOT).contains(q))
                          continue;
                        AppAttribution.AppPolicy pol =
                            AppAttribution.policyFor(m.prefs, item.pkg);
                        AppAttribution.AppStats st =
                            AppAttribution.forPackage(item.pkg, item.name);
                        if (modeIdx == 1 && pol != AppAttribution.AppPolicy.EXCLUDED) continue;
                        if (modeIdx == 2
                            && pol != AppAttribution.AppPolicy.BLOCK_ALL
                            && pol != AppAttribution.AppPolicy.BLOCK_WIFI
                            && pol != AppAttribution.AppPolicy.BLOCK_MOBILE) continue;
                        if (modeIdx == 3
                            && st.bytesTx.get() + st.bytesRx.get() + st.observedRequests.get()
                                == 0) continue;

                        LinearLayout row =
                            UiTheme.card(m, UiTheme.SURFACE_GRAPHITE, UiTheme.BORDER_SUBTLE);
                        LinearLayout top = new LinearLayout(m);
                        top.setOrientation(LinearLayout.HORIZONTAL);
                        ImageView icon = new ImageView(m);
                        icon.setImageDrawable(item.icon);
                        LinearLayout.LayoutParams iconLp =
                            new LinearLayout.LayoutParams(m.dp(36), m.dp(36));
                        iconLp.setMargins(0, 0, m.dp(12), 0);
                        top.addView(icon, iconLp);

                        LinearLayout meta = new LinearLayout(m);
                        meta.setOrientation(LinearLayout.VERTICAL);
                        meta.addView(UiTheme.text(m, item.name, 14, UiTheme.TEXT_PRIMARY, true));
                        meta.addView(UiTheme.text(m, item.pkg, 11, UiTheme.TEXT_MUTED, false));
                        top.addView(meta, new LinearLayout.LayoutParams(0, -2, 1f));

                        int badgeColor =
                            pol == AppAttribution.AppPolicy.PROTECTED
                                ? UiTheme.EMERALD
                                : pol == AppAttribution.AppPolicy.EXCLUDED
                                    ? UiTheme.BLUE_ACCENT
                                    : UiTheme.AD_RED;
                        top.addView(
                            UiTheme.badge(
                                m, pol.label, badgeColor, UiTheme.SURFACE_ELEVATED));
                        row.addView(top);

                        String statsLine =
                            "Traffic: "
                                + UiTheme.formatBytes(st.bytesTx.get() + st.bytesRx.get())
                                + " • Obs: "
                                + st.observedRequests.get()
                                + " • Blk: "
                                + st.blockedRequests.get()
                                + " (Ads "
                                + st.adsBlocked.get()
                                + " / Trk "
                                + st.trackersBlocked.get()
                                + ")";
                        row.addView(UiTheme.text(m, statsLine, 11, UiTheme.TEXT_SECONDARY, false));
                        row.setOnClickListener(v -> showAppPolicyDialog(m, item.name, item.pkg));
                        list.addView(row);
                      }
                    };
                draw.run();
                m.watch(query, draw);
                filterSpin.setOnItemSelectedListener(
                    new AdapterView.OnItemSelectedListener() {
                      public void onItemSelected(
                          AdapterView<?> p, android.view.View v, int pos, long id) {
                        draw.run();
                      }

                      public void onNothingSelected(AdapterView<?> p) {}
                    });
              });
        });
  }

  private static void showAppPolicyDialog(Main m, String name, String pkg) {
    AppAttribution.AppPolicy[] policies = AppAttribution.AppPolicy.values();
    String[] labels = new String[policies.length];
    for (int i = 0; i < policies.length; i++) labels[i] = policies[i].label;
    new AlertDialog.Builder(m)
        .setTitle(name + " (" + pkg + ")")
        .setItems(
            labels,
            (d, idx) -> {
              AppAttribution.AppPolicy chosen = policies[idx];
              AppAttribution.setPolicy(m.prefs, pkg, chosen);
              if (chosen == AppAttribution.AppPolicy.EXCLUDED) {
                m.toast("Excluded • Restart VPN for route bypass to take effect");
              } else {
                m.toast("Policy set: " + chosen.label);
              }
              m.show(2);
            })
        .setNegativeButton("Cancel", null)
        .show();
  }

  // ==================== 5. Protection Profile Editor & Domain/IP Rules ====================

  static void profileAndRules(Main m, String initial) {
    m.studio.profiles();
    if ("Custom".equals(m.prefs.getString("mode", "Balanced"))) {
      LinearLayout catCard = UiTheme.card(m, UiTheme.SURFACE_GRAPHITE, UiTheme.BORDER_SUBTLE);
      catCard.addView(UiTheme.text(m, "Custom Filtering Layers", 15, UiTheme.TEXT_PRIMARY, true));
      String[][] keys = {
        {"cname", "Inspect CNAME alias chains"},
        {"sni_inspect", "Layer 3 passive TLS SNI & HTTP Host inspection"},
        {"block_quic", "Block UDP/443 QUIC so browsers/apps fall back to TCP SNI inspection"},
        {"block_bypass_dns", "Block port 853 DoT & public DoH bypass IPs"},
        {"strict_http_path", "Block cleartext ad endpoint paths (/pagead/, /vast)"},
        {"telemetry", "Block OEM & browser telemetry endpoints"},
        {"browser_filter", "Layer 4 Browser network & cosmetic filtering"}
      };
      for (String[] pair : keys) {
        CheckBox cb = new CheckBox(m);
        cb.setText(pair[1]);
        cb.setTextColor(UiTheme.TEXT_PRIMARY);
        cb.setChecked(Policy.enabled(m.prefs, pair[0]));
        cb.setOnCheckedChangeListener(
            (v, on) -> m.prefs.edit().putBoolean(pair[0], on).apply());
        catCard.addView(cb);
      }
      catCard.addView(UiTheme.spacer(m, 6));
      catCard.addView(UiTheme.text(m, "Per-SDK Vendor Policies", 14, UiTheme.BLUE_ACCENT, true));
      for (SdkCatalog.Vendor v : SdkCatalog.VENDORS) {
        CheckBox cb = new CheckBox(m);
        cb.setText(v.name() + " (" + v.domains().size() + " endpoints)");
        cb.setTextColor(UiTheme.TEXT_SECONDARY);
        cb.setChecked(m.prefs.getBoolean(v.id(), v.defaultOn()));
        cb.setOnCheckedChangeListener(
            (b, on) -> m.prefs.edit().putBoolean(v.id(), on).apply());
        catCard.addView(cb);
      }
      m.root.addView(catCard);
    }

    // Domain rules
    m.note("Include subdomains by default. Prefix = for exact match. Allow rules take priority.");
    EditText input = new EditText(m);
    input.setHint("example.org");
    input.setText(initial);
    input.setTextColor(UiTheme.TEXT_PRIMARY);
    input.setHintTextColor(UiTheme.TEXT_MUTED);
    m.root.addView(input);
    m.button(
        "Check domain & explain classification",
        () -> {
          try {
            String host = m.rule(input).replace("=", "");
            Policy pol = Policy.decide(m.prefs, host);
            ClassifierEngine.Classification cls =
                ClassifierEngine.classify(
                    m.prefs, host, pol, List.of(), null, System.currentTimeMillis());
            m.toast(cls.summary());
          } catch (Exception e) {
            m.toast("Invalid domain");
          }
        });
    for (String key : List.of("allow", "deny")) {
      m.button(
          key.equals("allow") ? "Allow domain" : "Block domain",
          () -> {
            try {
              m.permanent(key, m.rule(input), true);
            } catch (Exception e) {
              m.toast("Invalid domain");
            }
          });
      Set<String> all = m.prefs.getStringSet(key, Set.of());
      m.note(all.size() + " " + key + " rules • showing first 40 matches");
      int shown = 0;
      for (String value : new TreeSet<>(all)) {
        if (value.contains(initial) && shown++ < 40) {
          m.button("Remove " + key + " • " + value, () -> m.permanent(key, value, false));
        }
      }
    }

    // Layer 3 User-Defined IP / CIDR Rules
    LinearLayout ipCard = UiTheme.card(m, UiTheme.SURFACE_GRAPHITE, UiTheme.BORDER_SUBTLE);
    ipCard.addView(UiTheme.text(m, "Layer 3 IP / CIDR Rules", 15, UiTheme.TEXT_PRIMARY, true));
    EditText ipInput = new EditText(m);
    ipInput.setHint("203.0.113.10 or 198.51.100.0/24");
    ipInput.setTextColor(UiTheme.TEXT_PRIMARY);
    ipInput.setHintTextColor(UiTheme.TEXT_MUTED);
    ipCard.addView(ipInput);
    for (String ipKey : List.of("ip_allow", "ip_deny")) {
      ipCard.addView(
          UiTheme.actionButton(
              m,
              ipKey.equals("ip_allow") ? "Add IP Allow" : "Add IP Block",
              UiTheme.SURFACE_ELEVATED,
              ipKey.equals("ip_allow") ? UiTheme.EMERALD : UiTheme.AD_RED,
              () -> {
                try {
                  String raw = ipInput.getText().toString().trim();
                  DnsIpMap.parseRule(raw, ipKey.equals("ip_allow"));
                  m.update(ipKey, raw, true);
                  m.show(5);
                } catch (Exception e) {
                  m.toast("Enter a valid numeric IPv4/IPv6 or CIDR");
                }
              }));
      for (String r : new TreeSet<>(m.prefs.getStringSet(ipKey, Set.of()))) {
        ipCard.addView(
            UiTheme.actionButton(
                m,
                "Remove " + ipKey + " • " + r,
                UiTheme.SURFACE_ELEVATED,
                UiTheme.TEXT_SECONDARY,
                () -> {
                  m.update(ipKey, r, false);
                  m.show(5);
                }));
      }
    }
    m.root.addView(ipCard);
  }

  // ==================== 11. Tracker Explorer ====================

  static void trackerExplorer(Main m) {
    m.note("Live & categorized tracker/SDK activity observed by BenX AdShield 3.0.");
    List<TelemetryFeed.LiveEvent> events = TelemetryFeed.recent(300);
    Map<String, Long> vendorCounts = new LinkedHashMap<>();
    for (SdkCatalog.Vendor v : SdkCatalog.VENDORS) vendorCounts.put(v.name(), 0L);

    for (TelemetryFeed.LiveEvent e : events) {
      if ("Allowed".equals(e.result())) continue;
      for (SdkCatalog.Vendor v : SdkCatalog.VENDORS) {
        if (e.detail().contains(v.name()) || SdkCatalog.match(m.prefs, e.host()) != null && v.name().equals(SdkCatalog.match(m.prefs, e.host()).vendor().name())) {
          vendorCounts.merge(v.name(), 1L, Long::sum);
          break;
        }
      }
    }
    List<ChartsView.HorizontalBarChart.Bar> bars = new ArrayList<>();
    for (var entry : vendorCounts.entrySet()) {
      if (entry.getValue() > 0) {
        bars.add(new ChartsView.HorizontalBarChart.Bar(entry.getKey(), entry.getValue(), UiTheme.TRACKER_ORANGE));
      }
    }
    if (!bars.isEmpty()) {
      ChartsView.HorizontalBarChart chart = new ChartsView.HorizontalBarChart(m, bars);
      m.root.addView(chart, -1, m.dp(Math.max(120, bars.size() * 54)));
    } else {
      m.note("No SDK tracker blocks observed yet in the current session (enable history to inspect live tracker events).");
    }

    for (SdkCatalog.Vendor v : SdkCatalog.VENDORS) {
      LinearLayout card = UiTheme.card(m, UiTheme.SURFACE_GRAPHITE, UiTheme.BORDER_SUBTLE);
      boolean on = SdkCatalog.isVendorEnabled(m.prefs, v);
      card.addView(
          UiTheme.text(
              m,
              v.name() + " • " + (on ? "ACTIVE" : "DISABLED"),
              14,
              on ? UiTheme.TRACKER_ORANGE : UiTheme.TEXT_MUTED,
              true));
      card.addView(
          UiTheme.text(
              m,
              "Endpoints: " + String.join(", ", v.domains()),
              12,
              UiTheme.TEXT_SECONDARY,
              false));
      m.root.addView(card);
    }
  }

  // ==================== 12. Secure DNS Configuration ====================

  static void secureDns(Main m) {
    SharedPreferences p = m.prefs;
    Provider selected = Provider.selected(p);
    LinearLayout card = UiTheme.card(m, UiTheme.SURFACE_GRAPHITE, UiTheme.BORDER_SUBTLE);
    card.addView(UiTheme.text(m, "Primary Encrypted Resolver: " + selected.name(), 15, UiTheme.EMERALD, true));
    card.addView(
        UiTheme.text(
            m,
            "Endpoint: " + selected.endpoint() + "\nLast transport: " + Resolver.last,
            12,
            UiTheme.TEXT_SECONDARY,
            false));
    m.root.addView(card);

    m.button(
        "Select Primary Provider (" + selected.name() + ")",
        () ->
            m.studio.choose(
                "Encrypted DNS Provider",
                new String[] {"Cloudflare", "Quad9", "Google", "AdGuard", "Custom"},
                name -> {
                  if (!name.equals("Custom")) {
                    p.edit().putString("provider", name).apply();
                    m.show(12);
                    return;
                  }
                  EditText input = new EditText(m);
                  input.setHint("https://resolver.example/dns-query");
                  new AlertDialog.Builder(m)
                      .setTitle("Custom HTTPS DoH Endpoint")
                      .setView(input)
                      .setPositiveButton(
                          "Save",
                          (d, w) -> {
                            try {
                              p.edit()
                                  .putString(
                                      "provider",
                                      Provider.custom(input.getText().toString().trim()).endpoint())
                                  .apply();
                              m.show(12);
                            } catch (Exception e) {
                              m.toast("Provide an HTTPS URL without credentials or query parameters");
                            }
                          })
                      .setNegativeButton("Cancel", null)
                      .show();
                }));

    String fb = p.getString("fallback_provider", "None");
    m.button(
        "Secondary Fallback Provider (" + fb + ")",
        () ->
            m.studio.choose(
                "Fallback Resolver on Primary Outage",
                new String[] {"None", "Cloudflare", "Quad9", "Google", "AdGuard"},
                name -> {
                  p.edit().putString("fallback_provider", name).apply();
                  m.show(12);
                }));

    m.toggle("Prefer DNS-over-TLS (port 853) before DoH", "tls");
    m.toggle("Intercept all UDP/TCP port 53 traffic (blocks hardcoded 8.8.8.8 DNS)", "intercept_dns_53");

    m.button(
        "Probe primary resolver • example.org",
        () ->
            m.io.execute(
                () -> {
                  try {
                    Network n = m.getSystemService(ConnectivityManager.class).getActiveNetwork();
                    long start = SystemClock.elapsedRealtime();
                    Dns d = new Dns(RecoveryEngine.buildDnsQuery("example.org"));
                    byte[] r = new Resolver(null).request(selected, n, d, p.getBoolean("tls", false));
                    long ms = SystemClock.elapsedRealtime() - start;
                    Resolver.recordLatency(ms);
                    m.runOnUiThread(
                        () ->
                            m.toast(
                                selected.name() + " • " + ms + " ms • RCODE " + (r[3] & 15)));
                  } catch (Exception e) {
                    m.runOnUiThread(
                        () -> m.toast("Probe failed • " + e.getClass().getSimpleName()));
                  }
                }));
  }

  // ==================== 13. Performance Monitoring & Real Validation ====================

  static void performanceAndValidation(Main m) {
    Runtime rt = Runtime.getRuntime();
    long usedHeap = rt.totalMemory() - rt.freeMemory();
    long p50 = Resolver.percentileLatency(50);
    long p95 = Resolver.percentileLatency(95);
    long hits = Resolver.cacheHits.get();
    long misses = Resolver.cacheMisses.get();
    String hitRate =
        (hits + misses) == 0
            ? "—"
            : String.format(Locale.ROOT, "%.1f%%", (100.0 * hits) / (hits + misses));

    LinearLayout engCard = UiTheme.card(m, UiTheme.SURFACE_GRAPHITE, UiTheme.BORDER_SUBTLE);
    engCard.addView(UiTheme.text(m, "Full-Forwarding Engine Telemetry", 15, UiTheme.EMERALD, true));
    engCard.addView(
        UiTheme.text(
            m,
            "Active TCP sessions: "
                + TunnelEngine.activeTcp.get()
                + " • Active UDP NAT: "
                + TunnelEngine.activeUdp.get()
                + "\nTUN Packets In / Out: "
                + TunnelEngine.packetsIn.get()
                + " / "
                + TunnelEngine.packetsOut.get()
                + "\nForwarded TX / RX: "
                + UiTheme.formatBytes(TunnelEngine.bytesTx.get())
                + " / "
                + UiTheme.formatBytes(TunnelEngine.bytesRx.get())
                + "\nTCP Retransmits: "
                + TunnelEngine.tcpRetransmits.get()
                + " • IPv4 Fragments Reassembled: "
                + TunnelEngine.fragmentsReassembled.get()
                + "\nDNS Cache Hit Rate: "
                + hitRate
                + " • Latency p50/p95: "
                + (p50 < 0 ? "—" : p50 + "ms")
                + " / "
                + (p95 < 0 ? "—" : p95 + "ms")
                + "\nApp JVM Heap: "
                + UiTheme.formatBytes(usedHeap)
                + " • Blocklist Trie: "
                + UiTheme.formatBytes(SubscriptionManager.estimateTotalMemoryBytes()),
            12,
            UiTheme.TEXT_SECONDARY,
            false));
    m.root.addView(engCard);

    TextView reportBox =
        UiTheme.text(
            m,
            "Run the controlled validation suite to verify DNS, CNAME, Layer 3 TLS SNI, Shared-IP conservatism, IPv6, malformed packet rejection, and Browser filtering.",
            12,
            UiTheme.TEXT_SECONDARY,
            false);
    m.button(
        "Run Controlled Ad-Blocking Validation Suite",
        () ->
            m.io.execute(
                () -> {
                  ValidationSuite.Report rep = ValidationSuite.runControlled(m.prefs);
                  m.runOnUiThread(() -> reportBox.setText(rep.formatSummary()));
                }));
    LinearLayout repCard = UiTheme.card(m, UiTheme.SURFACE_GRAPHITE, UiTheme.BORDER_SUBTLE);
    repCard.addView(reportBox);
    m.root.addView(repCard);
  }

  // ==================== 14. Backup & Restore ====================

  static void backupAndRestore(Main m) {
    m.note(
        "Export/import validated JSON configuration (profiles, custom domain & IP rules, app firewall policies, DNS settings) or plain-text domain block rules. Private encrypted history is never exported.");
    m.button(
        "Export Full Config (JSON)",
        () ->
            m.startActivityForResult(
                new Intent(Intent.ACTION_CREATE_DOCUMENT)
                    .setType("application/json")
                    .putExtra(Intent.EXTRA_TITLE, "BenX-AdShield-3.0-backup.json"),
                22));
    m.button(
        "Import Full Config (JSON)",
        () ->
            m.startActivityForResult(
                new Intent(Intent.ACTION_OPEN_DOCUMENT)
                    .addCategory(Intent.CATEGORY_OPENABLE)
                    .setType("*/*"),
                23));
    m.button(
        "Import Block Rules (TXT/ABP/Hosts)",
        () ->
            m.startActivityForResult(
                new Intent(Intent.ACTION_OPEN_DOCUMENT)
                    .addCategory(Intent.CATEGORY_OPENABLE)
                    .setType("text/*"),
                20));
    m.button(
        "Export Block Rules (TXT)",
        () ->
            m.startActivityForResult(
                new Intent(Intent.ACTION_CREATE_DOCUMENT)
                    .setType("text/plain")
                    .putExtra(Intent.EXTRA_TITLE, "AdShield-blocks.txt"),
                21));
  }

  // ==================== 9. Settings & Troubleshooting ====================

  static void settingsScreen(Main m) {
    m.studio.profiles();
    m.toggle("Full-network VPN forwarding (required for Layer 3 SNI & App Firewall)", "full_tunnel");
    m.toggle("Bypass local LAN subnets (RFC1918/Link-local on Android 13+)", "bypass_lan");
    m.toggle("Prefer DNS-over-TLS (port 853)", "tls");
    m.toggle("Save local encrypted activity history (AES-GCM Keystore)", "logging");
    m.toggle("Low power • static 2D radar and slower refresh", "eco");
    m.toggle("Attempt resume on device reboot (Android background limits apply)", "auto_start");
    m.toggle("Daily local privacy summary notification", "daily_report");
    m.toggle("Scheduled profile (Aggressive at night 22:00–07:00)", "schedule_enabled");

    m.button("Configure Secure DNS", () -> m.show(12));
    m.button("Backup & Restore", () -> m.show(14));

    m.button(
        "Battery optimization guidance (Moto G96 / Android)",
        () -> {
          new AlertDialog.Builder(m)
              .setTitle("Battery & Background Stability")
              .setMessage(
                  "For uninterrupted long-running VPN protection on Moto G96 5G and modern Android, open Battery Usage for BenX AdShield and select Unrestricted. Never disable Google Play Protect.")
              .setPositiveButton(
                  "Open Battery Settings",
                  (d, w) -> {
                    try {
                      m.startActivity(
                          new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
                    } catch (Exception ignored) {
                    }
                  })
              .setNegativeButton("Close", null)
              .show();
        });

    m.note(
        "History retention: "
            + m.prefs.getInt("hours", 24)
            + " h (max 2,000 encrypted rows).");
    LinearLayout retentionRow = new LinearLayout(m);
    retentionRow.setOrientation(LinearLayout.HORIZONTAL);
    for (int hours : new int[] {1, 24, 168}) {
      retentionRow.addView(
          UiTheme.actionButton(
              m,
              hours + "h",
              m.prefs.getInt("hours", 24) == hours ? UiTheme.EMERALD : UiTheme.SURFACE_ELEVATED,
              m.prefs.getInt("hours", 24) == hours ? 0xFF002418 : UiTheme.TEXT_PRIMARY,
              () -> {
                m.prefs.edit().putInt("hours", hours).apply();
                m.io.execute(() -> History.clean(m));
                m.show(9);
              }),
          new LinearLayout.LayoutParams(0, -2, 1f));
    }
    m.root.addView(retentionRow);

    m.button(
        "Delete encrypted history",
        () -> {
          History.erase(m.getApplicationContext());
          TelemetryFeed.clear();
          m.toast("History erased");
        });
    m.button(
        "Erase all app data",
        () ->
            new AlertDialog.Builder(m)
                .setMessage("Erase all rules, history, settings and stop VPN protection?")
                .setPositiveButton(
                    "Erase",
                    (d, w) ->
                        m.getSystemService(android.app.ActivityManager.class)
                            .clearApplicationUserData())
                .setNegativeButton("Cancel", null)
                .show());

    // Schedule workers when enabled
    WorkManager wm = WorkManager.getInstance(m);
    if (m.prefs.getBoolean("schedule_enabled", false)) {
      wm.enqueueUniquePeriodicWork(
          "profile_schedule",
          ExistingPeriodicWorkPolicy.KEEP,
          new PeriodicWorkRequest.Builder(ProfileScheduleWorker.class, 2, TimeUnit.HOURS).build());
    }
    if (m.prefs.getBoolean("daily_report", false)) {
      wm.enqueueUniquePeriodicWork(
          "daily_report",
          ExistingPeriodicWorkPolicy.KEEP,
          new PeriodicWorkRequest.Builder(DailyReportWorker.class, 1, TimeUnit.DAYS).build());
    }
  }
}
