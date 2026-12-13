package io.benx.shield;

import android.app.*;
import android.content.*;
import android.content.pm.*;
import android.graphics.*;
import android.net.*;
import android.os.*;
import android.os.SystemClock;
import android.view.*;
import android.webkit.*;
import android.widget.*;
import androidx.work.*;
import com.google.android.material.button.MaterialButton;
import java.text.DateFormat;
import java.util.*;
import java.util.concurrent.*;

public class Main extends Activity {
  static final int MINT = 0xff55f1bc, BLUE = 0xff73baff;
  static final String[] pages = {
    "Overview",
    "Network orbit",
    "Apps",
    "DNS activity",
    "Blocklists",
    "Domain rules",
    "Privacy insights",
    "Private browser",
    "Troubleshooting",
    "DNS & storage",
    "Privacy & credits"
  };
  final Handler handler = new Handler(Looper.getMainLooper());
  final ExecutorService io = Executors.newSingleThreadExecutor();
  SharedPreferences prefs;
  LinearLayout root;
  TextView stats;
  int page;
  WebView web;
  Orbit orbit;
  boolean busy;
  final Runnable tick =
      new Runnable() {
        public void run() {
          if (stats != null) stats.setText(metrics());
          if (page == 1 && !busy && prefs.getBoolean("logging", false)) events();
          handler.postDelayed(this, prefs.getBoolean("eco", false) ? 5000 : 1500);
        }
      };

  public void onCreate(Bundle b) {
    super.onCreate(b);
    prefs = Lists.prefs(this);
    io.execute(
        () -> {
          try {
            Lists.load(this);
            History.clean(this);
          } catch (Exception e) {
            runOnUiThread(() -> toast("Check local list or history"));
          }
          WorkManager w = WorkManager.getInstance(this);
          w.enqueueUniquePeriodicWork(
              "hosts",
              ExistingPeriodicWorkPolicy.KEEP,
              new PeriodicWorkRequest.Builder(Lists.class, 1, TimeUnit.DAYS)
                  .setConstraints(
                      new Constraints.Builder()
                          .setRequiredNetworkType(NetworkType.CONNECTED)
                          .build())
                  .build());
          w.enqueueUniquePeriodicWork(
              "cleanup",
              ExistingPeriodicWorkPolicy.KEEP,
              new PeriodicWorkRequest.Builder(Cleanup.class, 1, TimeUnit.HOURS).build());
        });
    show(prefs.getBoolean("intro", false) ? 0 : -1);
  }

  protected void onResume() {
    super.onResume();
    handler.post(tick);
  }

  protected void onPause() {
    handler.removeCallbacks(tick);
    super.onPause();
  }

  protected void onDestroy() {
    clearWeb();
    io.shutdown();
    super.onDestroy();
  }

  public void onBackPressed() {
    if (page > 0) show(0);
    else super.onBackPressed();
  }

  int dp(int n) {
    return Math.round(n * getResources().getDisplayMetrics().density);
  }

  TextView label(String s, int size, int color) {
    TextView t = new TextView(this);
    t.setText(s);
    t.setTextSize(size);
    t.setTextColor(color);
    t.setPadding(0, dp(9), 0, dp(9));
    t.setLineSpacing(dp(3), 1);
    root.addView(t);
    return t;
  }

  void note(String s) {
    label(s, 16, 0xffc0d0df);
  }

  void toast(String s) {
    Toast.makeText(this, s, Toast.LENGTH_LONG).show();
  }

  void button(String name, Runnable action) {
    MaterialButton b = new MaterialButton(this);
    b.setText(name);
    b.setAllCaps(false);
    b.setMinHeight(dp(54));
    if (root.getChildCount() > 4) {
      b.setBackgroundTintList(android.content.res.ColorStateList.valueOf(0xff132434));
      b.setTextColor(0xffd9edff);
      b.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
    }
    b.setOnClickListener(v -> action.run());
    root.addView(b, -1, -2);
  }

  void toggle(String title, String key) {
    CheckBox box = new CheckBox(this);
    box.setText(title);
    box.setMinHeight(dp(48));
    box.setChecked(prefs.getBoolean(key, false));
    box.setOnCheckedChangeListener((b, on) -> prefs.edit().putBoolean(key, on).apply());
    root.addView(box);
  }

  String metrics() {
    long n = Guard.total.get(), b = Guard.blocked.get(), now = SystemClock.elapsedRealtime();
    return (Guard.pause > now ? "Filtering paused" : Guard.status)
        + "    /    "
        + (Guard.since == 0 ? 0 : (now - Guard.since) / 1000)
        + " s\n"
        + n
        + " observed    •    "
        + Guard.allowed
        + " allowed\n"
        + b
        + " blocked    •    "
        + (n == 0 ? "—" : String.format(Locale.ROOT, "%.1f%%", 100.0 * b / n))
        + "\n"
        + Guard.ads
        + " ads    /    "
        + Guard.track
        + " trackers\n"
        + Guard.errors
        + " failures    /    "
        + (Guard.latency < 0 ? "—" : Guard.latency + " ms")
        + " last upstream\nList "
        + Lists.version;
  }

  void show(int id) {
    clearWeb();
    page = id;
    stats = null;
    orbit = null;
    setContentView(R.layout.page);
    root = findViewById(R.id.content);
    label("B E N X    /    A D S H I E L D", 13, MINT);
    if (id > 0) button("‹   Overview", () -> show(0));
    label(id < 0 ? "Your DNS, under control" : pages[id], 31, Color.WHITE)
        .setTypeface(Typeface.DEFAULT_BOLD);
    switch (id) {
      case -1:
        note(
            "AdShield creates a local VPN for DNS. Android will ask permission. Allowed lookups go"
                + " to Cloudflare over encrypted DNS. This replaces any current VPN. AdAway lists"
                + " refresh daily. Domain history starts off.");
        note(
            "Apps using private resolvers can bypass filtering. First-party ads and embedded media"
                + " can remain.");
        button(
            "Continue",
            () -> {
              prefs.edit().putBoolean("intro", true).apply();
              show(0);
            });
        break;
      case 0:
        stats = label(metrics(), 17, MINT);
        stats.setBackgroundColor(0xff0b1c23);
        stats.setPadding(dp(15), dp(15), dp(15), dp(15));
        button("Start protection", this::start);
        button("Stop VPN", () -> stopService(new Intent(this, Guard.class)));
        button(
            "Pause filtering 5 min  /  Resume",
            () -> {
              if (Guard.since == 0) {
                toast("Start protection first");
                return;
              }
              long now = SystemClock.elapsedRealtime();
              Guard.pause = Guard.pause > now ? 0 : now + 300000;
              stats.setText(metrics());
            });
        for (int i = 1; i < pages.length; i++) {
          int index = i;
          button(pages[i] + "    ›", () -> show(index));
        }
        break;
      case 1:
      case 3:
      case 6:
        if (!prefs.getBoolean("logging", false)) {
          note("Enable local DNS history to see domain details.");
          button("DNS & storage", () -> show(9));
          break;
        }
        if (id == 1) {
          stats = label(metrics(), 14, MINT);
          note(
              "Unattributed DNS • Drag to turn, pinch to zoom, tap to inspect. Red ads, orange"
                  + " trackers, green allowed, blue other.");
          EditText filter = new EditText(this);
          filter.setHint("Find a domain");
          root.addView(filter);
          orbit = new Orbit(this, prefs.getBoolean("eco", false));
          root.addView(orbit, -1, dp(340));
          button(
              "Apply domain filter",
              () -> {
                orbit.filter = filter.getText().toString().trim();
                orbit.invalidate();
              });
          button("View timeline", () -> show(3));
        }
        events();
        break;
      case 2:
        apps();
        break;
      case 4:
        note(
            "AdAway • ads and analytics\n"
                + Lists.version
                + "\n"
                + "Daily HTTPS updates. Invalid downloads leave the previous list in place."
                + " Built-in ad and tracker rules also apply.");
        toggle("HaGeZi TIF Mini • optional threat blocking", "threats");
        note(
            "Refresh after enabling. Downloads from GitHub under GPLv3. Loaded domains: "
                + Threats.hosts.size());
        button(
            "Refresh now",
            () -> {
              OneTimeWorkRequest job = new OneTimeWorkRequest.Builder(Lists.class).build();
              WorkManager.getInstance(this).enqueue(job);
              io.execute(
                  () -> {
                    try {
                      WorkInfo info;
                      do {
                        Thread.sleep(500);
                        info = WorkManager.getInstance(this).getWorkInfoById(job.getId()).get();
                      } while (!info.getState().isFinished() && !isDestroyed());
                      String msg = info.getState() + " • " + Lists.version;
                      runOnUiThread(() -> toast(msg));
                    } catch (Exception e) {
                      runOnUiThread(() -> toast("Refresh status unavailable"));
                    }
                  });
            });
        break;
      case 5:
        rules("");
        break;
      case 7:
        browser();
        break;
      case 8:
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        Network net = cm.getActiveNetwork();
        NetworkCapabilities caps = cm.getNetworkCapabilities(net);
        LinkProperties links = cm.getLinkProperties(net);
        note(
            "VPN detected: "
                + (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
                + "\nPrivate DNS active: "
                + (links != null && links.isPrivateDnsActive())
                + "\nResolver failures: "
                + Guard.errors);
        note(
            "Only one VPN can run. Strict Private DNS or browser Secure DNS may bypass the filter."
                + " Check connectivity, switch resolver transport or stop the VPN if lookups fail."
                + " For a broken app, pause and retry, then review recent blocks or exclude the"
                + " app. Keep Play Protect enabled.");
        button(
            "Android VPN settings",
            () -> startActivity(new Intent(android.provider.Settings.ACTION_VPN_SETTINGS)));
        break;
      case 9:
        note(
            "Cloudflare 1.1.1.1 • HTTPS by default, with encrypted fallback between HTTPS and"
                + " TLS.");
        toggle("Prefer DNS over TLS", "tls");
        toggle("Save local DNS history", "logging");
        toggle("Low power • static 2D map and slower refresh", "eco");
        note(
            "History kept for "
                + prefs.getInt("hours", 24)
                + " hours, up to 2,000 entries. Cleanup runs hourly subject to Android"
                + " scheduling.");
        for (int hours : new int[] {1, 24, 168})
          button(
              "Keep " + hours + " h",
              () -> {
                prefs.edit().putInt("hours", hours).apply();
                io.execute(() -> History.clean(this));
                show(9);
              });
        button("Delete history", () -> io.execute(() -> History.get(this).prune(Long.MAX_VALUE)));
        button(
            "Erase all app data",
            () ->
                new AlertDialog.Builder(this)
                    .setMessage("Erase rules, history, settings and stop the VPN?")
                    .setPositiveButton(
                        "Erase",
                        (d, w) ->
                            getSystemService(ActivityManager.class).clearApplicationUserData())
                    .setNegativeButton("Cancel", null)
                    .show());
        break;
      case 10:
        note(
            "No telemetry or HTTPS inspection. Cloudflare receives forwarded queries and your IP."
                + " AdAway receives list downloads. History is optional and local. Browser sites"
                + " see normal web requests.\n\n"
                + "AdAway hosts • Kicelo, Dominik Schuermann and contributors • CC BY 3.0. Material"
                + " Components and AndroidX • Apache 2.0. See repository notices.");
        break;
    }
  }

  void start() {
    if (Build.VERSION.SDK_INT >= 33
        && checkSelfPermission("android.permission.POST_NOTIFICATIONS") != 0) {
      requestPermissions(new String[] {"android.permission.POST_NOTIFICATIONS"}, 2);
      return;
    }
    authorize();
  }

  public void onRequestPermissionsResult(int code, String[] names, int[] results) {
    super.onRequestPermissionsResult(code, names, results);
    if (code == 2) authorize();
  }

  void authorize() {
    Intent ask = VpnService.prepare(this);
    if (ask != null) startActivityForResult(ask, 1);
    else startForegroundService(new Intent(this, Guard.class));
  }

  protected void onActivityResult(int code, int result, Intent data) {
    super.onActivityResult(code, result, data);
    if (code == 1 && result == RESULT_OK) authorize();
  }

  void update(String key, String value, boolean add) {
    Set<String> values = new HashSet<>(prefs.getStringSet(key, Set.of()));
    if (add) values.add(value);
    else values.remove(value);
    prefs.edit().putStringSet(key, values).apply();
  }

  void apps() {
    note(
        "Checked apps bypass this VPN and keep internet access. Stop and start protection after"
            + " changes. Only visible launcher apps appear.");
    LinearLayout target = root;
    io.execute(
        () -> {
          PackageManager pm = getPackageManager();
          Map<String, String> names = new TreeMap<>();
          for (ResolveInfo info :
              pm.queryIntentActivities(
                  new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0))
            names.put(info.activityInfo.packageName, info.loadLabel(pm).toString());
          runOnUiThread(
              () -> {
                if (root != target) return;
                names.forEach(
                    (pkg, name) -> {
                      CheckBox b = new CheckBox(this);
                      b.setText(name + "\n" + pkg);
                      b.setMinHeight(dp(60));
                      b.setChecked(prefs.getStringSet("excluded", Set.of()).contains(pkg));
                      b.setOnCheckedChangeListener((v, on) -> update("excluded", pkg, on));
                      root.addView(b);
                    });
              });
        });
  }

  String rule(EditText input) {
    String s = input.getText().toString().trim();
    return s.startsWith("=") ? "=" + Dns.normalize(s.substring(1)) : Dns.normalize(s);
  }

  void rules(String initial) {
    note("Include subdomains by default. Prefix = for an exact match. Allow rules take priority.");
    EditText input = new EditText(this);
    input.setHint("example.org");
    input.setText(initial);
    root.addView(input);
    button(
        "Check domain",
        () -> {
          try {
            toast(Lists.verdict(prefs, rule(input).replace("=", "")));
          } catch (Exception e) {
            toast("Invalid domain");
          }
        });
    for (String key : List.of("allow", "deny")) {
      button(
          key.equals("allow") ? "Allow" : "Block",
          () -> {
            try {
              String value = rule(input);
              update(key, value, true);
              show(5);
            } catch (Exception e) {
              toast("Invalid domain");
            }
          });
      for (String value : prefs.getStringSet(key, Set.of()))
        button(
            "Remove " + key + " • " + value,
            () -> {
              update(key, value, false);
              show(5);
            });
    }
  }

  void events() {
    busy = true;
    LinearLayout target = root;
    io.execute(
        () -> {
          History.clean(this);
          List<History.Event> rows = History.get(this).recent();
          rows.removeIf(
              e -> {
                try {
                  e.host = Vault.open(e.host);
                  return false;
                } catch (Exception unavailable) {
                  return true;
                }
              });
          runOnUiThread(
              () -> {
                busy = false;
                if (root != target) return;
                if (orbit != null) {
                  orbit.rows = rows;
                  orbit.invalidate();
                  return;
                }
                note("Latest " + rows.size() + " local events • Tap a domain to review rules.");
                Map<String, Integer> counts = new HashMap<>();
                for (History.Event e : rows) {
                  if (page == 3)
                    button(
                        DateFormat.getTimeInstance().format(new Date(e.time))
                            + "  "
                            + e.result
                            + "\n"
                            + e.host,
                        () -> review(e.host));
                  else if (System.currentTimeMillis() - e.time < 60000)
                    counts.merge(e.host, 1, Integer::sum);
                }
                if (page == 6) {
                  note(
                      "10+ requests in the past minute may indicate retries. A repeated block can"
                          + " break a service. Test with a short pause before allowing a trusted"
                          + " domain.");
                  counts.forEach(
                      (h, n) -> {
                        if (n >= 10) button(n + " × " + h, () -> review(h));
                      });
                }
              });
        });
  }

  void review(String h) {
    show(5);
    ((EditText) root.getChildAt(4)).setText("=" + h);
  }

  boolean safe(String url) {
    try {
      Uri u = Uri.parse(url);
      return "https".equals(u.getScheme())
          && "Allowed".equals(Lists.verdict(prefs, Dns.normalize(u.getHost())));
    } catch (Exception e) {
      return false;
    }
  }

  void browser() {
    note(
        "HTTPS only • Site scripts and cookies disabled. Cosmetic filtering applies here only."
            + " Leaving clears browser data.");
    EditText url = new EditText(this);
    url.setHint("https://example.org");
    root.addView(url);
    web = new WebView(this);
    CookieManager.getInstance().setAcceptCookie(false);
    WebSettings s = web.getSettings();
    s.setAllowFileAccess(false);
    s.setAllowContentAccess(false);
    s.setCacheMode(WebSettings.LOAD_NO_CACHE);
    web.setWebViewClient(
        new WebViewClient() {
          public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
            return !safe(r.getUrl().toString());
          }

          public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest r) {
            return safe(r.getUrl().toString())
                ? null
                : new WebResourceResponse(
                    "text/plain", "UTF-8", new java.io.ByteArrayInputStream(new byte[0]));
          }

          public void onPageFinished(WebView v, String u) {
            v.evaluateJavascript(
                "document.querySelectorAll('.advertisement,ins.adsbygoogle,[id^=ad-slot]').forEach(e=>e.remove())",
                null);
          }
        });
    button(
        "Open",
        () -> {
          String u = url.getText().toString().trim();
          if (!u.contains("://")) u = "https://" + u;
          if (safe(u) && !Lists.base.isEmpty()) web.loadUrl(u);
          else toast("Blocked, invalid, or list loading");
        });
    button("Clear session", () -> show(7));
    root.addView(web, -1, dp(560));
  }

  void clearWeb() {
    if (web == null) return;
    web.stopLoading();
    web.clearHistory();
    web.clearCache(true);
    CookieManager.getInstance().removeAllCookies(null);
    WebStorage.getInstance().deleteAllData();
    root.removeView(web);
    web.destroy();
    web = null;
  }
}
