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
    m.toast("Refresh scheduled • reopen Studio for results");
  }

  void profiles() {
    m.button(
        "Profile    /    " + p.getString("mode", "Balanced"),
        () ->
            choose(
                "Protection profile",
                new String[] {"Balanced", "Strict", "Custom"},
                name -> {
                  Runnable change =
                      () -> {
                        p.edit().putString("mode", name).apply();
                        refresh();
                        m.show(m.page);
                      };
                  if (name.equals("Strict"))
                    confirm(
                        "Enable CNAME filtering and download HaGeZi Light and TIF Mini from GitHub?"
                            + " This can break sites.",
                        change);
                  else change.run();
                }));
  }

  void lists() {
    profiles();
    m.note(
        "Balanced uses AdAway and SDK rules, with optional threats. Strict adds both HaGeZi lists"
            + " and CNAME checks. Choose Custom to edit all categories.");
    boolean custom = p.getString("mode", "Balanced").equals("Custom");
    String[] ids = {"away", "light", "threats", "ads", "trackers", "cname"};
    String[] titles = {
      "AdAway",
      "HaGeZi Light",
      "HaGeZi TIF Mini",
      "Advertising SDKs",
      "Tracker rules",
      "Inspect CNAME targets"
    };
    int[] sizes = {
      Lists.base.size(),
      Threats.light.size(),
      Threats.hosts.size(),
      Lists.ads.size(),
      Lists.trackers.size(),
      0
    };
    for (int i = 0; i < ids.length; i++) {
      String key = ids[i];
      boolean enabled = Policy.enabled(p, key);
      String text = titles[i] + (i == 5 ? "" : "   ·   " + sizes[i]);
      if (custom || key.equals("threats") && p.getString("mode", "Balanced").equals("Balanced")) {
        CheckBox box = new CheckBox(m);
        box.setMinHeight(m.dp(50));
        box.setText(text);
        box.setChecked(enabled);
        box.setOnCheckedChangeListener((b, on) -> p.edit().putBoolean(key, on).apply());
        m.root.addView(box);
      } else m.label(text + (enabled ? "    ON" : "    OFF"), 16, enabled ? Main.MINT : Main.BLUE);
      if (i < 3) {
        long time = p.getLong(key + "Updated", 0);
        m.note(
            (time == 0
                    ? (i == 0 ? "Bundled snapshot" : "No local refresh recorded")
                    : DateFormat.getDateTimeInstance().format(new Date(time)))
                + (p.contains(key + "Error")
                    ? " • Failed: " + p.getString(key + "Error", "")
                    : ""));
      }
    }
    m.note(
        "Refresh after enabling. Daily HTTPS from AdAway and GitHub. Failed updates retain prior"
            + " rules.");
    m.button("Refresh enabled sources", this::refresh);
    m.button("Manage domain rules", () -> m.show(5));
  }

  void settings() {
    profiles();
    m.button(
        "Provider   /   " + Provider.selected(p).name(),
        () ->
            choose(
                "Encrypted DNS",
                new String[] {"Cloudflare", "Quad9", "Google", "AdGuard", "Custom"},
                name -> {
                  if (!name.equals("Custom")) {
                    provider(name);
                    return;
                  }
                  EditText input = new EditText(m);
                  input.setHint("https://resolver.example/dns-query");
                  new AlertDialog.Builder(m)
                      .setTitle("Custom HTTPS only")
                      .setView(input)
                      .setPositiveButton(
                          "Save",
                          (d, w) -> {
                            try {
                              provider(
                                  Provider.custom(input.getText().toString().trim()).endpoint());
                            } catch (Exception e) {
                              m.toast(
                                  "Provide an HTTPS URL without credentials or query parameters");
                            }
                          })
                      .setNegativeButton("Cancel", null)
                      .show();
                }));
    m.note(
        "Preset providers retry over the other encrypted transport. Custom uses HTTPS POST only."
            + " The network may resolve the provider hostname.");
    m.button(
        "Probe provider • example.org",
        () ->
            m.io.execute(
                () -> {
                  try {
                    Network n = m.getSystemService(ConnectivityManager.class).getActiveNetwork();
                    Provider provider = Provider.selected(p);
                    long start = android.os.SystemClock.elapsedRealtime();
                    Dns d =
                        new Dns(
                            new byte[] {
                              21, 10, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 101, 120, 97, 109, 112, 108,
                              101, 3, 111, 114, 103, 0, 0, 1, 0, 1
                            });
                    byte[] r =
                        new Resolver(null).request(provider, n, d, p.getBoolean("tls", false));
                    long ms = android.os.SystemClock.elapsedRealtime() - start;
                    m.runOnUiThread(
                        () ->
                            m.toast(
                                provider.name() + " • " + ms + " ms • DNS code " + (r[3] & 15)));
                  } catch (Exception e) {
                    m.runOnUiThread(
                        () -> m.toast("Probe failed • " + e.getClass().getSimpleName()));
                  }
                }));
    m.button(
        "Import block rules",
        () ->
            m.startActivityForResult(
                new Intent(Intent.ACTION_OPEN_DOCUMENT)
                    .addCategory(Intent.CATEGORY_OPENABLE)
                    .setType("text/*"),
                20));
    m.button(
        "Export block rules",
        () ->
            m.startActivityForResult(
                new Intent(Intent.ACTION_CREATE_DOCUMENT)
                    .setType("text/plain")
                    .putExtra(Intent.EXTRA_TITLE, "AdShield-blocks.txt"),
                21));
  }

  void provider(String name) {
    p.edit().putString("provider", name).apply();
    m.show(9);
  }

  void document(int request, Uri uri) {
    m.io.execute(
        () -> {
          try {
            if (!"content".equals(uri.getScheme())) throw new IOException();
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
                        "File rejected • use plain domains, hosts or ||domain^, up to 5,000 rules /"
                            + " 256 KiB"));
          }
        });
  }
}
