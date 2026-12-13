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
    "Network Radar",
    "Apps",
    "Activity Explorer",
    "Blocklist Studio",
    "Domain rules",
    "Privacy Intelligence",
    "Private browser",
    "Smart Recovery",
    "Settings",
    "Privacy & credits"
  };
  final Handler handler = new Handler(Looper.getMainLooper());
  final ExecutorService io = Executors.newSingleThreadExecutor();
  SharedPreferences prefs;
  LinearLayout root;
  TextView stats;
  int page;
  WebView web;
  final Set<String> browserAllowed = ConcurrentHashMap.newKeySet();
  boolean scripts;
  Orbit orbit;
  boolean busy;
  Studio studio;
  Pulse pulse;
  TextView focus, clock;
  String ruleInitial = "", search = "";
  int offset;
  SeekBar timeline;
  boolean playing;
  final Runnable playback =
      new Runnable() {
        public void run() {
          if (playing && orbit != null && offset > 0) {
            scrub(offset - 1);
            handler.postDelayed(this, 550);
          } else playing = false;
        }
      };
  final Runnable tick =
      new Runnable() {
        public void run() {
          if (stats != null) stats.setText(metrics());
          if (pulse != null) pulse.invalidate();
          if (page == 1 && offset == 0 && !playing && !busy && prefs.getBoolean("logging", false))
            events();
          handler.postDelayed(this, prefs.getBoolean("eco", false) ? 5000 : 1500);
        }
      };

  public void onCreate(Bundle b) {
    super.onCreate(b);
    prefs = Lists.prefs(this);
    studio = new Studio(this);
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
    handler.removeCallbacks(playback);
    playing = false;
    super.onPause();
  }

  protected void onDestroy() {
    clearWeb();
    handler.removeCallbacksAndMessages(null);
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
    b.setMinHeight(dp(56));
    b.setCornerRadius(dp(16));
    b.setTextSize(15);
    if (root.getChildCount() > 2) {
      b.setBackgroundTintList(android.content.res.ColorStateList.valueOf(0xff121d29));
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
    return prefs.getString("mode", "Balanced")
        + "    /    "
        + Guard.link
        + "\n"
        + (Guard.pause > now ? "Filtering paused" : Guard.status)
        + "    /    "
        + (Guard.since == 0 ? 0 : (now - Guard.since) / 1000)
        + " s\n"
        + n
        + " observed    •    "
        + Guard.allowed
        + " allowed\n"
        + Guard.minute()
        + " observed in the last minute\n"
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
        + " last upstream\n"
        + Resolver.last
        + "\nList "
        + Lists.version;
  }

  void show(int id) {
    clearWeb();
    page = id;
    pulse = null;
    offset = 0;
    playing = false;
    handler.removeCallbacks(playback);
    search = "";
    stats = null;
    orbit = null;
    focus = null;
    clock = null;
    timeline = null;
    setContentView(R.layout.page);
    root = findViewById(R.id.content);
    if (android.animation.ValueAnimator.areAnimatorsEnabled()) {
      root.setAlpha(.65f);
      root.animate().alpha(1).setDuration(180).start();
    }
    label("B E N X     /     AD SHIELD     2.0", 13, MINT);
    if (id > 0) button("‹   Overview", () -> show(0));
    label(id < 0 ? "Your DNS, under control" : pages[id], 31, Color.WHITE)
        .setTypeface(Typeface.DEFAULT_BOLD);
    switch (id) {
      case -1:
        note(
            "AdShield creates a local VPN for DNS. Android will ask permission. Allowed lookups go"
                + " to your selected provider over encrypted DNS. This replaces any current VPN."
                + " AdAway lists refresh daily. Domain history starts off.");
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
        pulse = new Pulse(this);
        root.addView(pulse, -1, dp(174));
        stats = label(metrics(), 16, 0xffdae8f2);
        stats.setGravity(Gravity.CENTER);
        android.graphics.drawable.GradientDrawable card =
            new android.graphics.drawable.GradientDrawable(
                android.graphics.drawable.GradientDrawable.Orientation.TL_BR,
                new int[] {0xff10232a, 0xff101825});
        card.setCornerRadius(dp(22));
        stats.setBackground(card);
        stats.setPadding(dp(14), dp(17), dp(14), dp(17));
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
        label("WORKSPACE", 12, BLUE);
        int[] order = {1, 3, 4, 8, 2, 6, 5, 7, 9, 10};
        for (int i = 0; i < order.length; i += 2) {
          LinearLayout row = new LinearLayout(this);
          root.addView(row, -1, -2);
          for (int index : new int[] {order[i], order[i + 1]}) {
            MaterialButton b = new MaterialButton(this);
            b.setText(pages[index]);
            b.setAllCaps(false);
            b.setCornerRadius(dp(18));
            b.setTextColor(index == 1 || index == 3 ? MINT : 0xffdbe8fa);
            b.setBackgroundTintList(android.content.res.ColorStateList.valueOf(0xff121b26));
            b.setOnClickListener(v -> show(index));
            b.setMinHeight(dp(72));
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, -2, 1);
            lp.setMargins(dp(2), 0, dp(2), 0);
            row.addView(b, lp);
          }
        }
        break;
      case 1:
      case 3:
      case 6:
        if (!prefs.getBoolean("logging", false)) {
          note("Enable local DNS history to see domain details.");
          button("Settings", () -> show(9));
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
          focus = label("Tap a destination for its rule", 15, MINT);
          orbit.inspect =
              e -> {
                focus.setText(e.host + " • " + e.result + "\n" + e.detail);
                focus.setOnClickListener(v -> recover(e));
              };
          clock = label("Live • newest first", 14, BLUE);
          SeekBar bar = new SeekBar(this);
          timeline = bar;
          bar.setMax(149);
          bar.setContentDescription("Events back from newest");
          root.addView(bar);
          bar.setOnSeekBarChangeListener(
              new SeekBar.OnSeekBarChangeListener() {
                public void onProgressChanged(SeekBar b, int value, boolean user) {
                  if (user) scrub(value);
                }

                public void onStartTrackingTouch(SeekBar b) {
                  playing = false;
                }

                public void onStopTrackingTouch(SeekBar b) {}
              });
          button(
              "Replay from selection",
              () -> {
                if (orbit.rows.isEmpty()) return;
                if (offset == 0) scrub(orbit.rows.size() - 1);
                playing = true;
                handler.removeCallbacks(playback);
                handler.post(playback);
              });
          button(
              "Return to live",
              () -> {
                playing = false;
                bar.setProgress(0);
                scrub(0);
              });
          button("View timeline", () -> show(3));
        }
        events();
        break;
      case 2:
        apps();
        break;
      case 4:
        studio.lists();
        break;
      case 5:
        rules(ruleInitial);
        ruleInitial = "";
        break;
      case 7:
        browser();
        break;
      case 8:
        changes();
        note("Unsupported or malformed packets: " + Guard.unsupported + " • " + Guard.link);
        if (prefs.getBoolean("logging", false)) events();
        else note("Turn on history before reproducing a problem to inspect recent blocks.");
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
        studio.settings();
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
        button("Delete history", () -> History.erase(getApplicationContext()));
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
            "No telemetry or HTTPS inspection. Your selected resolver receives forwarded queries"
                + " and your IP. AdAway receives list downloads. History is optional and local."
                + " Browser sites see normal web requests.\n\n"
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
    if ((code == 20 || code == 21) && result == RESULT_OK && data != null && data.getData() != null)
      studio.document(code, data.getData());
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
    EditText query = new EditText(this);
    query.setHint("Search app or package");
    root.addView(query);
    CheckBox excluded = new CheckBox(this);
    excluded.setText("Excluded only");
    root.addView(excluded);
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
                LinearLayout results = new LinearLayout(this);
                results.setOrientation(LinearLayout.VERTICAL);
                root.addView(results);
                Runnable draw =
                    () -> {
                      results.removeAllViews();
                      names.entrySet().stream()
                          .sorted(Map.Entry.comparingByValue(String.CASE_INSENSITIVE_ORDER))
                          .forEach(
                              item -> {
                                String name = item.getValue(), pkg = item.getKey();
                                if (excluded.isChecked()
                                    && !prefs.getStringSet("excluded", Set.of()).contains(pkg))
                                  return;
                                if (!(name + " " + pkg)
                                    .toLowerCase(Locale.ROOT)
                                    .contains(query.getText().toString().toLowerCase(Locale.ROOT)))
                                  return;
                                CheckBox b = new CheckBox(this);
                                b.setText(name + "\n" + pkg);
                                b.setMinHeight(dp(60));
                                b.setChecked(
                                    prefs.getStringSet("excluded", Set.of()).contains(pkg));
                                b.setOnCheckedChangeListener(
                                    (v, on) -> update("excluded", pkg, on));
                                results.addView(b);
                              });
                    };
                draw.run();
                watch(query, draw);
                excluded.setOnCheckedChangeListener((v, on) -> draw.run());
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
            toast(Policy.decide(prefs, rule(input).replace("=", "")).detail());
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
              permanent(key, value, true);
            } catch (Exception e) {
              toast("Invalid domain");
            }
          });
      Set<String> all = prefs.getStringSet(key, Set.of());
      note(all.size() + " " + key + " rules • showing first 40 matches");
      button(
          "Find " + key + " rules",
          () -> {
            ruleInitial = input.getText().toString();
            show(5);
          });
      int shown = 0;
      for (String value : new TreeSet<>(all))
        if (value.contains(initial) && shown++ < 40)
          button(
              "Remove " + key + " • " + value,
              () -> {
                permanent(key, value, false);
              });
    }
  }

  void watch(EditText input, Runnable render) {
    input.addTextChangedListener(
        new android.text.TextWatcher() {
          public void beforeTextChanged(CharSequence s, int start, int count, int after) {}

          public void onTextChanged(CharSequence s, int start, int before, int count) {}

          public void afterTextChanged(android.text.Editable s) {
            render.run();
          }
        });
  }

  void scrub(int n) {
    if (orbit == null || orbit.rows.isEmpty()) return;
    offset = Math.min(n, orbit.rows.size() - 1);
    orbit.cursor = offset;
    timeline.setProgress(offset);
    clock.setText(
        offset == 0
            ? "Live"
            : DateFormat.getDateTimeInstance().format(new Date(orbit.rows.get(offset).time)));
    orbit.invalidate();
  }

  void permanent(String key, String value, boolean add) {
    studio.confirm(
        (add ? "Add " : "Remove ") + key + " rule for " + value + " permanently?",
        () -> {
          if (prefs.getStringSet(key, Set.of()).contains(value) == add) {
            toast("Rule unchanged");
            return;
          }
          if (add && key.equals("deny") && prefs.getStringSet(key, Set.of()).size() >= 5000) {
            toast("Block rule limit reached");
            return;
          }
          update(key, value, add);
          String item = System.currentTimeMillis() + " " + key + " " + add + " " + value;
          String[] log = (item + "\n" + prefs.getString("changes", "")).split("\n");
          prefs
              .edit()
              .putString("changes", String.join("\n", Arrays.copyOf(log, Math.min(log.length, 20))))
              .apply();
          show(8);
        });
  }

  void changes() {
    note(
        "Reproduce the issue, then inspect a recent block. DNS timing alone cannot identify an app."
            + " Never trust a destination solely because it was requested.");
    for (String h : new TreeSet<>(Policy.temporary.keySet()))
      if (Policy.temporary(h))
        button(
            "Revoke temporary exception • " + h,
            () -> {
              Policy.temporary.remove(h);
              show(8);
            });
    String log = prefs.getString("changes", "");
    if (!log.isEmpty()) {
      label("Rule history", 18, BLUE);
      String[] entries = log.split("\n");
      String[] first = entries[0].split(" ", 4);
      button(
          "Undo latest change",
          () ->
              studio.confirm(
                  "Restore previous rule for " + first[3] + "?",
                  () -> {
                    update(first[1], first[3], !Boolean.parseBoolean(first[2]));
                    prefs
                        .edit()
                        .putString(
                            "changes",
                            String.join("\n", Arrays.copyOfRange(entries, 1, entries.length)))
                        .apply();
                    show(8);
                  }));
      for (String entry : entries) {
        String[] fields = entry.split(" ", 4);
        note(
            DateFormat.getDateTimeInstance().format(new Date(Long.parseLong(fields[0])))
                + " • "
                + (Boolean.parseBoolean(fields[2]) ? "Added " : "Removed ")
                + fields[1]
                + " "
                + fields[3]);
      }
      button(
          "Forget rule history",
          () -> {
            prefs.edit().remove("changes").apply();
            show(8);
          });
    }
  }

  void recover(History.Event e) {
    AlertDialog.Builder box =
        new AlertDialog.Builder(this)
            .setTitle(e.host)
            .setMessage(
                e.result
                    + " • "
                    + e.detail
                    + "\n"
                    + new Date(e.time)
                    + "\nCurrent policy: "
                    + Policy.decide(prefs, e.host).detail()
                    + "\nNo app attribution. Review the exact name before making an exception.")
            .setNegativeButton("Close", null)
            .setPositiveButton("Exact rule", (d, w) -> review(e.host));
    if (!e.result.equals("Allowed") && !e.result.equals("Failure") && !e.result.equals("Threat"))
      box.setNeutralButton(
          "Allow 10 min",
          (d, w) ->
              studio.confirm(
                  "Trust only "
                      + e.host
                      + " for ten minutes? This overrides all DNS rules including CNAME checks.",
                  () -> {
                    Policy.temporary.put(e.host, SystemClock.elapsedRealtime() + 600000);
                    show(8);
                  }));
    box.show();
  }

  void events() {
    busy = true;
    LinearLayout target = root;
    int id = page;
    Map<Long, History.Event> previous = new HashMap<>();
    if (orbit != null) for (History.Event event : orbit.rows) previous.put(event.id, event);
    io.execute(
        () -> {
          History.clean(this);
          History.Events dao = History.get(this);
          List<History.Event> rows = dao.recent();
          List<History.Summary> report =
              id == 6 ? dao.report(System.currentTimeMillis() - 604800000L) : List.of();
          rows.removeIf(
              e -> {
                History.Event old = previous.get(e.id);
                if (old != null) {
                  e.host = old.host;
                  e.detail = old.detail;
                  return false;
                }
                try {
                  e.host = Vault.open(e.host);
                  e.detail = e.detail == null ? "Legacy event" : Vault.open(e.detail);
                  return false;
                } catch (Exception unavailable) {
                  return true;
                }
              });
          runOnUiThread(
              () -> {
                busy = false;
                if (root != target || isDestroyed()) return;
                if (orbit != null) {
                  if (offset == 0 && !playing) {
                    orbit.rows = rows;
                    timeline.setMax(Math.max(0, rows.size() - 1));
                    orbit.invalidate();
                  }
                  return;
                }
                if (id == 6) {
                  label("Last 7 days • retained events only", 18, MINT);
                  for (History.Summary s : report) note(s.result + "   /   " + s.count);
                  note(
                      "Frequency among the latest "
                          + rows.size()
                          + " events. Ten requests in a minute can indicate retries. Check Smart"
                          + " Recovery before tightening rules.");
                  Map<String, Integer> all = new HashMap<>(), minute = new HashMap<>();
                  for (History.Event e : rows) {
                    all.merge(e.host, 1, Integer::sum);
                    if (System.currentTimeMillis() - e.time < 60000)
                      minute.merge(e.host, 1, Integer::sum);
                  }
                  all.entrySet().stream()
                      .sorted(Map.Entry.<String, Integer>comparingByValue().reversed())
                      .limit(20)
                      .forEach(
                          item -> {
                            String h = item.getKey();
                            button(
                                item.getValue()
                                    + " × "
                                    + h
                                    + (minute.getOrDefault(h, 0) >= 10 ? " • frequent" : ""),
                                () -> review(h));
                          });
                  if (!Policy.enabled(prefs, "light"))
                    button("Review Strict coverage", () -> show(4));
                  return;
                }
                if (id == 8)
                  rows.removeIf(e -> e.result.equals("Allowed") || e.result.equals("Failure"));
                note(
                    rows.size()
                        + " retained "
                        + (id == 8 ? "blocks" : "events")
                        + " • Tap for details");
                EditText input = new EditText(this);
                input.setHint("Search domain, rule or outcome");
                root.addView(input);
                LinearLayout list = new LinearLayout(this);
                list.setOrientation(LinearLayout.VERTICAL);
                root.addView(list);
                Runnable draw =
                    () -> {
                      list.removeAllViews();
                      String query = input.getText().toString().toLowerCase(Locale.ROOT);
                      for (History.Event e : rows) {
                        if (!(e.host + " " + e.detail + " " + e.result)
                            .toLowerCase(Locale.ROOT)
                            .contains(query)) continue;
                        TextView row = new TextView(this);
                        row.setText(
                            DateFormat.getTimeInstance().format(new Date(e.time))
                                + "     "
                                + e.result
                                + "\n"
                                + e.host
                                + "\n"
                                + e.detail);
                        row.setTextSize(15);
                        row.setTextColor(e.result.equals("Allowed") ? MINT : 0xffffbc90);
                        row.setPadding(dp(12), dp(12), dp(12), dp(12));
                        row.setBackgroundColor(
                            list.getChildCount() % 2 == 0 ? 0xff101922 : 0xff081119);
                        row.setOnClickListener(v -> recover(e));
                        list.addView(row, -1, -2);
                      }
                    };
                watch(input, draw);
                draw.run();
              });
        });
  }

  void review(String h) {
    ruleInitial = "=" + h;
    show(5);
  }

  boolean safe(String url) {
    try {
      Uri u = Uri.parse(url);
      String h = Dns.normalize(u.getHost());
      return "https".equals(u.getScheme())
          && u.getUserInfo() == null
          && (browserAllowed.contains(h) || "Allowed".equals(Lists.verdict(prefs, h)));
    } catch (Exception e) {
      return false;
    }
  }

  void browser() {
    note(
        "HTTPS only • Cookies blocked. Optional scripts enable cosmetic filters and site code."
            + " Leaving clears browser data.");
    EditText url = new EditText(this);
    url.setHint("https://example.org");
    root.addView(url);
    web = new WebView(this);
    CookieManager.getInstance().setAcceptCookie(false);
    WebSettings s = web.getSettings();
    s.setSupportMultipleWindows(true);
    s.setJavaScriptCanOpenWindowsAutomatically(false);
    web.setWebChromeClient(
        new WebChromeClient() {
          public boolean onCreateWindow(
              WebView view, boolean dialog, boolean gesture, Message result) {
            return false;
          }
        });
    CheckBox js = new CheckBox(this);
    js.setText("Enable site scripts and element hiding for this session");
    js.setMinHeight(dp(52));
    root.addView(js);
    js.setOnCheckedChangeListener(
        (v, on) -> {
          scripts = on;
          s.setJavaScriptEnabled(on);
          web.reload();
        });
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
            if (v != web || !scripts || !safe(u)) return;
            v.evaluateJavascript(
                "(()=>{const"
                    + " s=document.createElement('style');s.textContent='.advertisement,ins.adsbygoogle,[id^=ad-slot],.ad-banner,[data-ad-slot]{display:none!important}';document.head?.appendChild(s)})()",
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
    button(
        "Trust entered host in browser",
        () -> {
          try {
            String value = url.getText().toString().trim();
            String h =
                Dns.normalize(
                    Uri.parse(value.contains("://") ? value : "https://" + value).getHost());
            studio.confirm(
                "Skip browser domain blocking for "
                    + h
                    + " until you leave? VPN policy still applies.",
                () -> browserAllowed.add(h));
          } catch (Exception e) {
            toast("Enter a valid hostname");
          }
        });
    button("Clear session", () -> show(7));
    root.addView(web, -1, dp(560));
  }

  void clearWeb() {
    if (web == null) return;
    scripts = false;
    browserAllowed.clear();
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
