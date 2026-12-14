package io.benx.shield;

import android.app.*;
import android.content.*;
import android.net.*;
import android.widget.*;
import androidx.work.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.text.DateFormat;
import java.util.*;

/** Manages Blocklist Studio, Protection Profiles, Document Import/Export, and JSON Backup/Restore. */
final class Studio {
  final Main m;
  final SharedPreferences p;

  Studio(Main m) {
    this.m = m;
    p = m.prefs;
  }

  void choose(String title, String[] names, java.util.function.Consumer<String> select) {
    new AlertDialog.Builder(m)
        .setTitle(title)
        .setItems(names, (dialog, i) -> select.accept(names[i]))
        .show();
  }

  void confirm(String text, Runnable yes) {
    new AlertDialog.Builder(m)
        .setMessage(text)
        .setNegativeButton("Cancel", null)
        .setPositiveButton("Confirm", (d, w) -> yes.run())
        .show();
  }

  void refresh() {
    WorkManager.getInstance(m)
        .enqueueUniqueWork(
            "manual", ExistingWorkPolicy.KEEP, new OneTimeWorkRequest.Builder(Lists.class).build());
    m.toast("Subscription refresh scheduled • LKG snapshots preserved on failure");
  }

  void profiles() {
    String current = Policy.canonicalMode(p);
    LinearLayout card = UiTheme.card(m, UiTheme.SURFACE_GRAPHITE, UiTheme.BORDER_SUBTLE);
    LinearLayout topRow = new LinearLayout(m);
    topRow.setOrientation(LinearLayout.HORIZONTAL);
    topRow.addView(
        UiTheme.text(m, "Protection Mode: " + current, 15, UiTheme.TEXT_PRIMARY, true),
        new LinearLayout.LayoutParams(0, -2, 1f));
    topRow.addView(UiTheme.badge(m, "ONE-TAP", UiTheme.EMERALD, UiTheme.EMERALD_SOFT));
    card.addView(topRow);
    card.addView(UiTheme.spacer(m, 8));

    LinearLayout row = new LinearLayout(m);
    row.setOrientation(LinearLayout.HORIZONTAL);
    String[] shortLabels = {"Balanced", "Aggressive", "Max", "Custom"};
    String[] fullModes = {"Balanced", "Aggressive", "Maximum Protection", "Custom"};
    for (int i = 0; i < 4; i++) {
      final String target = fullModes[i];
      boolean selected = current.equals(target);
      var btn =
          UiTheme.actionButton(
              m,
              shortLabels[i],
              selected ? UiTheme.EMERALD : UiTheme.SURFACE_ELEVATED,
              selected ? 0xFF002418 : UiTheme.TEXT_PRIMARY,
              () -> switchMode(target));
      LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, -2, 1f);
      lp.setMargins(m.dp(2), 0, m.dp(2), 0);
      row.addView(btn, lp);
    }
    card.addView(row);

    if (Policy.hasPreviousSnapshot(p)) {
      card.addView(UiTheme.spacer(m, 6));
      card.addView(
          UiTheme.actionButton(
              m,
              "Restore previous (" + p.getString("prev_mode", "Balanced") + ")",
              UiTheme.SURFACE_ELEVATED,
              UiTheme.BLUE_ACCENT,
              () -> {
                Policy.restorePrevious(p);
                Guard.refreshNotification(m);
                m.show(m.page);
              }));
    }
    m.root.addView(card);
  }

  void switchMode(String target) {
    String current = Policy.canonicalMode(p);
    if (current.equals(target)) return;
    Runnable apply =
        () -> {
          Policy.snapshotPrevious(p);
          p.edit().putString("mode", target).apply();
          refresh();
          Guard.refreshNotification(m);
          m.show(m.page);
        };
    if ("Maximum Protection".equals(target)) {
      confirm(
          "Maximum Protection enables all high-confidence ad, tracker, CNAME, SNI, OEM telemetry, and port-853 DoT bypass blocks. Some apps or sites may break. Continue?",
          apply);
    } else if ("Aggressive".equals(target)) {
      confirm(
          "Aggressive enables HaGeZi Pro, StevenBlack, TIF Mini, CNAME alias checks, and EasyList/EasyPrivacy browser filters. Continue?",
          apply);
    } else {
      apply.run();
    }
  }

  void lists() {
    profiles();
    LinearLayout summary = UiTheme.card(m, UiTheme.SURFACE_GRAPHITE, UiTheme.BORDER_SUBTLE);
    summary.addView(
        UiTheme.text(
            m,
            "Active DNS rules: "
                + SubscriptionManager.totalDnsRulesLoaded()
                + " • Browser network/cosmetic: "
                + SubscriptionManager.browserEngine.networkRuleCount()
                + " / "
                + SubscriptionManager.browserEngine.cosmeticRuleCount()
                + "\nEstimated trie heap: "
                + UiTheme.formatBytes(SubscriptionManager.estimateTotalMemoryBytes())
                + (SubscriptionManager.lastBenchmarkNs > 0
                    ? " • Lookup: " + (SubscriptionManager.lastBenchmarkNs / 1000.0) + " µs"
                    : ""),
            13,
            UiTheme.TEXT_SECONDARY,
            false));
    m.root.addView(summary);

    boolean custom = p.getString("mode", "Balanced").equals("Custom");
    for (SubscriptionManager.Feed feed : SubscriptionManager.FEEDS) {
      LinearLayout card = UiTheme.card(m, UiTheme.SURFACE_GRAPHITE, UiTheme.BORDER_SUBTLE);
      boolean enabled = Policy.enabled(p, feed.id());
      int count =
          switch (feed.id()) {
            case "away" -> Lists.base.size();
            case "light" -> Threats.light.size();
            case "threats" -> Threats.hosts.size();
            default -> SubscriptionManager.counts.getOrDefault(feed.id(), 0);
          };
      LinearLayout hdr = new LinearLayout(m);
      hdr.setOrientation(LinearLayout.HORIZONTAL);
      hdr.addView(
          UiTheme.text(m, feed.name() + " (" + feed.license() + ")", 14, UiTheme.TEXT_PRIMARY, true),
          new LinearLayout.LayoutParams(0, -2, 1f));
      hdr.addView(
          UiTheme.badge(
              m,
              enabled ? "ON • " + count : "OFF",
              enabled ? UiTheme.EMERALD : UiTheme.TEXT_MUTED,
              enabled ? UiTheme.EMERALD_SOFT : UiTheme.SURFACE_ELEVATED));
      card.addView(hdr);

      long time = p.getLong(feed.id() + "Updated", 0);
      String err = p.getString(feed.id() + "Error", "");
      String meta =
          (feed.browserOnly() ? "Browser-only URL & CSS rules • " : "DNS/SNI Trie • ")
              + (time == 0
                  ? (feed.id().equals("away") ? "Bundled fallback active" : "Not yet downloaded")
                  : DateFormat.getDateTimeInstance().format(new Date(time)))
              + (err.isEmpty() ? "" : "\nLast update failed (" + err + ") — LKG snapshot retained");
      card.addView(UiTheme.text(m, meta, 12, UiTheme.TEXT_SECONDARY, false));

      if (custom || (feed.id().equals("threats") && Policy.canonicalMode(p).equals("Balanced"))) {
        CheckBox box = new CheckBox(m);
        box.setText("Enable " + feed.name());
        box.setTextColor(UiTheme.TEXT_PRIMARY);
        box.setChecked(enabled);
        box.setOnCheckedChangeListener((b, on) -> p.edit().putBoolean(feed.id(), on).apply());
        card.addView(box);
      }
      m.root.addView(card);
    }

    // Custom HTTPS Subscriptions
    LinearLayout subCard = UiTheme.card(m, UiTheme.SURFACE_GRAPHITE, UiTheme.BORDER_SUBTLE);
    subCard.addView(UiTheme.text(m, "Custom HTTPS Subscriptions", 15, UiTheme.TEXT_PRIMARY, true));
    subCard.addView(
        UiTheme.text(
            m,
            "Validated HTTPS domain/hosts/ABP lists (max 2 MiB each). Loaded rules: "
                + SubscriptionManager.customSubRuleCount,
            12,
            UiTheme.TEXT_SECONDARY,
            false));
    Set<String> customUrls = new TreeSet<>(p.getStringSet("custom_subs", Set.of()));
    for (String u : customUrls) {
      subCard.addView(
          UiTheme.actionButton(
              m,
              "Remove • " + u,
              UiTheme.SURFACE_ELEVATED,
              UiTheme.AD_RED,
              () -> {
                SubscriptionManager.removeCustomSubscription(m, u);
                m.show(4);
              }));
    }
    subCard.addView(UiTheme.spacer(m, 6));
    subCard.addView(
        UiTheme.actionButton(
            m,
            "Add custom subscription URL",
            UiTheme.SURFACE_ELEVATED,
            UiTheme.BLUE_ACCENT,
            () -> {
              EditText input = new EditText(m);
              input.setHint("https://example.org/blocklist.txt");
              new AlertDialog.Builder(m)
                  .setTitle("Add HTTPS Subscription")
                  .setView(input)
                  .setPositiveButton(
                      "Fetch & Validate",
                      (d, w) -> {
                        String url = input.getText().toString().trim();
                        m.toast("Downloading & validating...");
                        m.io.execute(
                            () -> {
                              try {
                                SubscriptionManager.addCustomSubscription(m, url);
                                m.runOnUiThread(
                                    () -> {
                                      m.toast("Subscription added");
                                      m.show(4);
                                    });
                              } catch (Exception e) {
                                m.runOnUiThread(
                                    () -> m.toast("Rejected: " + e.getMessage()));
                              }
                            });
                      })
                  .setNegativeButton("Cancel", null)
                  .show();
            }));
    m.root.addView(subCard);

    m.root.addView(
        UiTheme.iconButton(
            m,
            "Refresh all enabled sources",
            R.drawable.ic_mod_recovery,
            UiTheme.EMERALD,
            0xFF002418,
            this::refresh));
    m.root.addView(UiTheme.spacer(m, 6));
    m.root.addView(
        UiTheme.iconButton(
            m,
            "Measure trie memory & lookup speed",
            R.drawable.ic_mod_perf,
            UiTheme.SURFACE_GRAPHITE,
            UiTheme.BLUE_ACCENT,
            () -> {
              long ns = SubscriptionManager.runLookupBenchmark();
              m.toast(
                  String.format(
                      Locale.ROOT,
                      "Avg lookup: %.2f µs • Est heap: %s",
                      ns / 1000.0,
                      UiTheme.formatBytes(SubscriptionManager.estimateTotalMemoryBytes())));
              m.show(4);
            }));
    m.root.addView(UiTheme.spacer(m, 6));
    m.root.addView(
        UiTheme.iconButton(
            m,
            "Edit Protection Profile & Rules",
            R.drawable.ic_mod_rules,
            UiTheme.SURFACE_GRAPHITE,
            UiTheme.TEXT_PRIMARY,
            () -> m.show(5)));
  }

  void settings() {
    profiles();
  }

  void document(int request, Uri uri) {
    m.io.execute(
        () -> {
          try {
            if (!"content".equals(uri.getScheme())) throw new IOException();
            if (request == 22) {
              byte[] json = BackupManager.exportJson(m);
              try (OutputStream out = m.getContentResolver().openOutputStream(uri, "wt")) {
                out.write(json);
              }
              m.runOnUiThread(() -> m.toast("BenX 3.0 backup exported"));
              return;
            }
            if (request == 23) {
              byte[] data = Lists.read(m.getContentResolver().openInputStream(uri), 512 * 1024);
              String summary = BackupManager.importJson(m, data);
              m.runOnUiThread(
                  () -> {
                    m.toast(summary);
                    m.show(14);
                  });
              return;
            }
            Set<String> rules = new TreeSet<>(p.getStringSet("deny", Set.of()));
            if (request == 21) {
              try (OutputStream out = m.getContentResolver().openOutputStream(uri, "wt")) {
                out.write(String.join("\n", rules).getBytes(StandardCharsets.UTF_8));
              }
              m.runOnUiThread(() -> m.toast("Block rules exported"));
              return;
            }
            Set<String> additions =
                Imports.parse(Lists.read(m.getContentResolver().openInputStream(uri), 262144));
            rules.addAll(additions);
            Wire.check(rules.size() <= 5000);
            m.runOnUiThread(
                () ->
                    confirm(
                        "Merge "
                            + additions.size()
                            + " block rules? First entry: "
                            + additions.iterator().next(),
                        () -> {
                          p.edit().putStringSet("deny", rules).apply();
                          m.show(5);
                        }));
          } catch (Exception e) {
            m.runOnUiThread(
                () ->
                    m.toast(
                        request == 22 || request == 23
                            ? "Backup rejected: " + e.getMessage()
                            : "File rejected • use plain domains, hosts or ||domain^, up to 5,000 rules / 256 KiB"));
          }
        });
  }
}
