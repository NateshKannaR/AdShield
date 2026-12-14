package io.benx.shield;

import android.app.*;
import android.content.*;
import android.graphics.*;
import android.net.*;
import android.os.*;
import android.os.SystemClock;
import android.view.*;
import android.widget.*;
import androidx.work.*;
import com.google.android.material.button.MaterialButton;
import java.text.DateFormat;
import java.util.*;
import java.util.concurrent.*;

public class Main extends Activity {
  static final int MINT = UiTheme.EMERALD, BLUE = UiTheme.BLUE_ACCENT;
  static final String[] pages = {
    "Protection Shield", // 0
    "3D Network Radar", // 1
    "App Firewall", // 2
    "Activity Explorer", // 3
    "Blocklist Studio", // 4
    "Profiles & Rules", // 5
    "Privacy Intelligence", // 6
    "Private Browser", // 7
    "Smart Recovery", // 8
    "Settings", // 9
    "Privacy & Notices", // 10
    "Tracker Explorer", // 11
    "Secure DNS", // 12
    "Performance & Validation", // 13
    "Backup & Restore" // 14
  };

  final Handler handler = new Handler(Looper.getMainLooper());
  final ExecutorService io = Executors.newSingleThreadExecutor();
  SharedPreferences prefs;
  LinearLayout root;
  LinearLayout bottomNav;
  TextView stats;
  int page;
  BrowserView browserView;
  BattlefieldView radar;
  boolean busy;
  Studio studio;
  Pulse pulse;
  ChartsView.ThroughputSparkline sparkline;
  TextView focus, clock;
  String ruleInitial = "";
  int offset;
  SeekBar timeline;
  boolean playing;

  final Runnable playback =
      new Runnable() {
        public void run() {
          if (playing && radar != null && offset > 0) {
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
          if (sparkline != null) sparkline.invalidate();
          if (page == 1 && offset == 0 && !playing && !busy && !radar.demoMode) refreshRadarLive();
          handler.postDelayed(this, prefs.getBoolean("eco", false) ? 5000 : 1200);
        }
      };

  public void onCreate(Bundle b) {
    super.onCreate(b);
    prefs = Lists.prefs(this);
    if (!prefs.contains("full_tunnel")) {
      prefs
          .edit()
          .putBoolean("full_tunnel", true)
          .putBoolean("bypass_lan", true)
          .putBoolean("intercept_dns_53", true)
          .apply();
    }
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
    return UiTheme.dp(this, n);
  }

  TextView label(String s, int size, int color) {
    TextView t = UiTheme.text(this, s, size, color, false);
    t.setPadding(0, dp(7), 0, dp(7));
    root.addView(t);
    return t;
  }

  void note(String s) {
    label(s, 14, UiTheme.TEXT_SECONDARY);
  }

  void toast(String s) {
    Toast.makeText(this, s, Toast.LENGTH_LONG).show();
  }

  void button(String name, Runnable action) {
    MaterialButton b =
        UiTheme.actionButton(
            this,
            name,
            root.getChildCount() > 2 ? UiTheme.SURFACE_GRAPHITE : UiTheme.EMERALD,
            root.getChildCount() > 2 ? UiTheme.TEXT_PRIMARY : 0xFF002418,
            action);
    LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
    lp.setMargins(0, dp(3), 0, dp(3));
    root.addView(b, lp);
  }

  void toggle(String title, String key) {
    boolean def =
        key.equals("full_tunnel") || key.equals("bypass_lan") || key.equals("intercept_dns_53");
    CheckBox box = new CheckBox(this);
    box.setText(title);
    box.setTextColor(UiTheme.TEXT_PRIMARY);
    box.setMinHeight(dp(48));
    box.setChecked(prefs.getBoolean(key, def));
    box.setOnCheckedChangeListener((b, on) -> prefs.edit().putBoolean(key, on).apply());
    root.addView(box);
  }

  String metrics() {
    long n = Guard.total.get();
    long dnsBlk = Guard.blocked.get();
    long connBlk = ConnectionPolicy.connBlocked.get();
    long now = SystemClock.elapsedRealtime();
    long uptime = Guard.since == 0 ? 0 : (now - Guard.since) / 1000;
    String statusLine =
        SafePayManager.isActive()
            ? "Safe Pay (" + SafePayManager.remainingSeconds() + "s)"
            : Guard.pause > now ? "Filtering paused" : Guard.status;
    return Policy.canonicalMode(prefs)
        + "  •  "
        + Guard.link
        + "\n"
        + statusLine
        + "  •  "
        + uptime
        + "s uptime\n"
        + "DNS: "
        + n
        + " obs / "
        + dnsBlk
        + " blk / "
        + Guard.allowed.get()
        + " ok ("
        + Guard.minute()
        + "/min)\n"
        + "Layer 3 Conn Blocked: "
        + connBlk
        + " (SNI "
        + ConnectionPolicy.sniBlocked.get()
        + " • FW "
        + ConnectionPolicy.firewallBlocked.get()
        + ")\n"
        + "Categories: "
        + Guard.ads.get()
        + " ads • "
        + Guard.track.get()
        + " trackers • "
        + Guard.errors.get()
        + " failures\n"
        + "Forwarded: "
        + UiTheme.formatBytes(TunnelEngine.bytesTx.get() + TunnelEngine.bytesRx.get())
        + " • Latency: "
        + (Guard.latency < 0 ? "—" : Guard.latency + " ms")
        + " • "
        + Resolver.last
        + "\nActive Rules: "
        + SubscriptionManager.totalDnsRulesLoaded()
        + " DNS + "
        + SubscriptionManager.browserEngine.networkRuleCount()
        + " browser";
  }

  void show(int id) {
    clearWeb();
    page = id;
    pulse = null;
    sparkline = null;
    offset = 0;
    playing = false;
    handler.removeCallbacks(playback);
    stats = null;
    radar = null;
    focus = null;
    clock = null;
    timeline = null;
    setContentView(R.layout.page);
    root = findViewById(R.id.content);
    bottomNav = findViewById(R.id.bottom_nav);

    if (android.animation.ValueAnimator.areAnimatorsEnabled()) {
      root.setAlpha(.75f);
      root.animate().alpha(1).setDuration(150).start();
    }

    renderBottomNav(id);

    LinearLayout brandRow = new LinearLayout(this);
    brandRow.setOrientation(LinearLayout.HORIZONTAL);
    brandRow.setGravity(Gravity.CENTER_VERTICAL);
    brandRow.addView(
        UiTheme.text(this, "BENX ADSHIELD 3.0", 12, MINT, true),
        new LinearLayout.LayoutParams(0, -2, 1f));
    if (id > 0) {
      brandRow.addView(
          UiTheme.actionButton(
              this, "‹ Shield", UiTheme.SURFACE_ELEVATED, BLUE, () -> show(0)));
    } else if (id == 0) {
      brandRow.addView(
          UiTheme.badge(
              this,
              Guard.since != 0 ? "PROTECTED" : "STANDBY",
              Guard.since != 0 ? MINT : BLUE,
              Guard.since != 0 ? UiTheme.EMERALD_SOFT : UiTheme.BLUE_SOFT));
    }
    root.addView(brandRow);

    TextView title =
        label(id < 0 ? "System-Wide Local Ad & Tracker Shield" : pages[id], 26, Color.WHITE);
    title.setTypeface(Typeface.DEFAULT_BOLD);

    switch (id) {
      case -1 -> renderOnboarding();
      case 0 -> renderDashboard();
      case 1 -> renderRadar3D();
      case 2 -> Screens.appsFirewall(this);
      case 3 -> renderActivityExplorer(false);
      case 4 -> studio.lists();
      case 5 -> {
        Screens.profileAndRules(this, ruleInitial);
        ruleInitial = "";
      }
      case 6 -> renderPrivacyIntelligence();
      case 7 -> {
        browserView = new BrowserView(this);
        browserView.mount(root);
      }
      case 8 -> renderSmartRecovery();
      case 9 -> Screens.settingsScreen(this);
      case 10 -> renderPrivacyNotices();
      case 11 -> Screens.trackerExplorer(this);
      case 12 -> Screens.secureDns(this);
      case 13 -> Screens.performanceAndValidation(this);
      case 14 -> Screens.backupAndRestore(this);
    }
  }

  private void renderBottomNav(int current) {
    if (bottomNav == null) return;
    if (current < 0 || current == 7) {
      bottomNav.setVisibility(View.GONE);
      return;
    }
    bottomNav.setVisibility(View.VISIBLE);
    bottomNav.removeAllViews();
    int[] tabPages = {0, 1, 2, 4};
    String[] tabLabels = {"Shield", "Radar 3D", "Apps", "Studio"};
    for (int i = 0; i < 4; i++) {
      final int target = tabPages[i];
      boolean selected =
          current == target
              || (target == 4 && (current == 5 || current == 12 || current == 13 || current == 14));
      MaterialButton tab = new MaterialButton(this);
      tab.setText(tabLabels[i]);
      tab.setAllCaps(false);
      tab.setTextSize(12);
      tab.setCornerRadius(dp(12));
      tab.setBackgroundTintList(
          android.content.res.ColorStateList.valueOf(
              selected ? UiTheme.EMERALD_SOFT : Color.TRANSPARENT));
      tab.setTextColor(selected ? MINT : UiTheme.TEXT_SECONDARY);
      tab.setOnClickListener(v -> show(target));
      LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, dp(44), 1f);
      lp.setMargins(dp(2), 0, dp(2), 0);
      bottomNav.addView(tab, lp);
    }
  }

  private void renderOnboarding() {
    LinearLayout card = UiTheme.card(this, UiTheme.SURFACE_GRAPHITE, UiTheme.BORDER_SUBTLE);
    card.addView(
        UiTheme.text(
            this,
            "BenX AdShield 3.0 creates a local Android VpnService tunnel for full IPv4/IPv6 network forwarding and multi-layer ad/tracker filtering.\n\n"
                + "• Zero root, zero Shizuku, zero HTTPS certificate interception, and zero hidden telemetry.\n"
                + "• Allowed DNS queries go only to your chosen encrypted DNS provider (Cloudflare by default).\n"
                + "• First-party encrypted content and server-side video ads (e.g. YouTube streams) cannot be removed without breaking HTTPS privacy.",
            14,
            UiTheme.TEXT_SECONDARY,
            false));
    root.addView(card);
    button(
        "Grant Consent & Continue",
        () -> {
          prefs.edit().putBoolean("intro", true).apply();
          show(0);
        });
  }

  private void renderDashboard() {
    pulse = new Pulse(this);
    root.addView(pulse, -1, dp(164));

    LinearLayout metricsCard = UiTheme.card(this, UiTheme.SURFACE_GRAPHITE, UiTheme.BORDER_SUBTLE);
    stats = UiTheme.text(this, metrics(), 13, UiTheme.TEXT_PRIMARY, false);
    metricsCard.addView(stats);
    metricsCard.addView(UiTheme.spacer(this, 8));
    sparkline = new ChartsView.ThroughputSparkline(this);
    metricsCard.addView(sparkline, -1, dp(48));
    root.addView(metricsCard);

    studio.profiles();

    LinearLayout quickRow = new LinearLayout(this);
    quickRow.setOrientation(LinearLayout.HORIZONTAL);
    quickRow.addView(
        UiTheme.actionButton(
            this,
            Guard.pause > SystemClock.elapsedRealtime() ? "Resume Shield" : "Pause 5 min",
            UiTheme.SURFACE_ELEVATED,
            UiTheme.TRACKER_ORANGE,
            () -> {
              if (Guard.since == 0) {
                toast("Start protection first");
                return;
              }
              long now = SystemClock.elapsedRealtime();
              Guard.pause = Guard.pause > now ? 0 : now + 300_000L;
              Guard.refreshNotification(this);
              stats.setText(metrics());
            }),
        new LinearLayout.LayoutParams(0, -2, 1f));
    quickRow.addView(
        UiTheme.actionButton(
            this,
            SafePayManager.isActive() ? "End Safe Pay" : "Safe Pay 5m",
            UiTheme.SURFACE_ELEVATED,
            MINT,
            () -> {
              if (SafePayManager.isActive()) SafePayManager.endSafePay(this);
              else SafePayManager.startTimedSafePay(this, 5);
              stats.setText(metrics());
            }),
        new LinearLayout.LayoutParams(0, -2, 1f));
    root.addView(quickRow);

    label("MODULES", 11, BLUE).setTypeface(Typeface.DEFAULT_BOLD);
    int[] order = {1, 2, 3, 11, 4, 5, 8, 7, 12, 6, 13, 14, 9, 10};
    for (int i = 0; i < order.length; i += 2) {
      LinearLayout row = new LinearLayout(this);
      row.setOrientation(LinearLayout.HORIZONTAL);
      for (int idx : new int[] {order[i], order[i + 1]}) {
        var b =
            UiTheme.actionButton(
                this,
                pages[idx],
                UiTheme.SURFACE_GRAPHITE,
                idx == 1 || idx == 3 || idx == 13 ? MINT : UiTheme.TEXT_PRIMARY,
                () -> show(idx));
        b.setMinHeight(dp(58));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, -2, 1f);
        lp.setMargins(dp(3), dp(3), dp(3), dp(3));
        row.addView(b, lp);
      }
      root.addView(row);
    }
  }

  private void renderRadar3D() {
    stats = label(metrics(), 12, MINT);
    radar = new BattlefieldView(this, prefs.getBoolean("eco", false));

    LinearLayout filterCard = UiTheme.card(this, UiTheme.SURFACE_GRAPHITE, UiTheme.BORDER_SUBTLE);
    EditText searchBox = new EditText(this);
    searchBox.setHint("Filter domain (e.g. doubleclick)");
    searchBox.setTextColor(UiTheme.TEXT_PRIMARY);
    searchBox.setHintTextColor(UiTheme.TEXT_MUTED);
    filterCard.addView(searchBox);

    Spinner statusSpin = new Spinner(this);
    String[] statuses = {"All", "Blocked", "Ads", "Trackers", "Allowed", "Unknown"};
    statusSpin.setAdapter(
        new ArrayAdapter<>(this, android.R.layout.simple_spinner_dropdown_item, statuses));
    filterCard.addView(statusSpin);
    root.addView(filterCard);

    root.addView(radar, -1, dp(330));

    focus = label("Tap any 3D node to inspect rule, layer, and app attribution", 13, MINT);
    radar.inspect =
        e -> {
          focus.setText(
              e.host()
                  + " • "
                  + e.result()
                  + " ("
                  + e.layer()
                  + ")\nApp: "
                  + e.appName()
                  + " • "
                  + e.detail());
          focus.setOnClickListener(v -> recoverLive(e));
        };

    clock = label("Live observed • newest first", 12, BLUE);
    SeekBar bar = new SeekBar(this);
    timeline = bar;
    bar.setMax(0);
    bar.setContentDescription("Historical event timeline scrubber");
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

    LinearLayout ctrlRow = new LinearLayout(this);
    ctrlRow.setOrientation(LinearLayout.HORIZONTAL);
    ctrlRow.addView(
        UiTheme.actionButton(
            this,
            "Replay",
            UiTheme.SURFACE_ELEVATED,
            MINT,
            () -> {
              if (radar.rows.isEmpty()) return;
              if (offset == 0) scrub(radar.rows.size() - 1);
              playing = true;
              handler.removeCallbacks(playback);
              handler.post(playback);
            }),
        new LinearLayout.LayoutParams(0, -2, 1f));
    ctrlRow.addView(
        UiTheme.actionButton(
            this,
            "2D / 3D",
            UiTheme.SURFACE_ELEVATED,
            BLUE,
            () -> {
              radar.force2D = !radar.force2D;
              radar.invalidate();
            }),
        new LinearLayout.LayoutParams(0, -2, 1f));
    ctrlRow.addView(
        UiTheme.actionButton(
            this,
            "Demo View",
            UiTheme.SURFACE_ELEVATED,
            UiTheme.TRACKER_ORANGE,
            () -> {
              radar.demoMode = !radar.demoMode;
              if (radar.demoMode) loadDemoRadar();
              else refreshRadarLive();
            }),
        new LinearLayout.LayoutParams(0, -2, 1f));
    root.addView(ctrlRow);

    watch(
        searchBox,
        () -> {
          radar.domainFilter = searchBox.getText().toString().trim();
          radar.invalidate();
        });
    statusSpin.setOnItemSelectedListener(
        new AdapterView.OnItemSelectedListener() {
          public void onItemSelected(AdapterView<?> p, View v, int pos, long id) {
            radar.statusFilter = statuses[pos];
            radar.invalidate();
          }

          public void onNothingSelected(AdapterView<?> p) {}
        });

    if (!prefs.getBoolean("logging", false)) {
      note("Local history is currently OFF. Enable history in Settings for live events, or tap Demo View to preview the 3D battlefield.");
    } else {
      refreshRadarLive();
    }
  }

  private void loadDemoRadar() {
    long now = System.currentTimeMillis();
    radar.rows =
        List.of(
            new TelemetryFeed.LiveEvent(
                1, now, "ad.doubleclick.net", "Ad", "Demo: Google Ads & AdMob", "Layer 1 • DNS",
                AppAttribution.UNATTRIBUTED_PKG, "Demo Preview", "Advertising", 0.96f, 0),
            new TelemetryFeed.LiveEvent(
                2, now - 1000, "app.adjust.com", "Tracker", "Demo: Adjust Attribution", "Layer 5 • SDK",
                AppAttribution.UNATTRIBUTED_PKG, "Demo Preview", "Tracking", 0.95f, 0),
            new TelemetryFeed.LiveEvent(
                3, now - 2000, "ads.unity3d.com", "Ad", "Demo: Unity Ads", "Layer 3 • TLS SNI",
                AppAttribution.UNATTRIBUTED_PKG, "Demo Preview", "Advertising", 0.96f, 0),
            new TelemetryFeed.LiveEvent(
                4, now - 3000, "www.example.org", "Allowed", "Demo: Permitted host", "Layer 1 • DNS",
                AppAttribution.UNATTRIBUTED_PKG, "Demo Preview", "Legitimate service", 0.85f, 1240),
            new TelemetryFeed.LiveEvent(
                5, now - 4000, "cdn.unknown-host.test", "Allowed", "Demo: Unknown conservative allow",
                "Layer 3 • Flow", AppAttribution.UNATTRIBUTED_PKG, "Demo Preview", "Unknown", 0.50f, 512));
    timeline.setMax(Math.max(0, radar.rows.size() - 1));
    radar.invalidate();
  }

  private void refreshRadarLive() {
    if (radar == null) return;
    List<TelemetryFeed.LiveEvent> live = TelemetryFeed.recent(150);
    if (!live.isEmpty()) {
      radar.rows = live;
      if (timeline != null) timeline.setMax(Math.max(0, live.size() - 1));
      radar.invalidate();
    }
  }

  private void renderActivityExplorer(boolean blocksOnly) {
    if (!prefs.getBoolean("logging", false)) {
      note("Enable local encrypted activity history in Settings to log and search domain/connection events.");
      button("Open Settings", () -> show(9));
      return;
    }
    List<TelemetryFeed.LiveEvent> live = TelemetryFeed.recent(250);
    if (blocksOnly) {
      live = new ArrayList<>(live);
      live.removeIf(e -> "Allowed".equals(e.result()) || "Failure".equals(e.result()));
    }
    if (!live.isEmpty()) {
      displayLiveList(live);
    } else {
      loadDbEvents(blocksOnly);
    }
  }

  private void displayLiveList(List<TelemetryFeed.LiveEvent> rows) {
    note(rows.size() + " recent observed events • Tap any row for Smart Recovery & classification");
    EditText input = new EditText(this);
    input.setHint("Search domain, app, layer, or rule");
    input.setTextColor(UiTheme.TEXT_PRIMARY);
    input.setHintTextColor(UiTheme.TEXT_MUTED);
    root.addView(input);

    LinearLayout list = new LinearLayout(this);
    list.setOrientation(LinearLayout.VERTICAL);
    root.addView(list);

    Runnable draw =
        () -> {
          list.removeAllViews();
          String q = input.getText().toString().toLowerCase(Locale.ROOT);
          int shown = 0;
          for (TelemetryFeed.LiveEvent e : rows) {
            if (shown >= 80) break;
            String hay =
                (e.host() + " " + e.detail() + " " + e.result() + " " + e.appName() + " " + e.layer())
                    .toLowerCase(Locale.ROOT);
            if (!hay.contains(q)) continue;
            shown++;
            LinearLayout card = UiTheme.card(this, UiTheme.SURFACE_GRAPHITE, UiTheme.BORDER_SUBTLE);
            card.addView(
                UiTheme.text(
                    this,
                    DateFormat.getTimeInstance().format(new Date(e.timeMs()))
                        + "  •  "
                        + e.result()
                        + "  •  "
                        + e.layer(),
                    11,
                    UiTheme.colorForResult(e.result()),
                    true));
            card.addView(UiTheme.text(this, e.host(), 14, UiTheme.TEXT_PRIMARY, true));
            card.addView(
                UiTheme.text(
                    this,
                    e.detail() + " • App: " + e.appName() + " (" + Math.round(e.confidence() * 100) + "%)",
                    12,
                    UiTheme.TEXT_SECONDARY,
                    false));
            card.setOnClickListener(v -> recoverLive(e));
            list.addView(card);
          }
        };
    watch(input, draw);
    draw.run();
  }

  private void loadDbEvents(boolean blocksOnly) {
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
                  e.detail = e.detail == null ? "Legacy event" : Vault.open(e.detail);
                  return blocksOnly && (e.result.equals("Allowed") || e.result.equals("Failure"));
                } catch (Exception unavailable) {
                  return true;
                }
              });
          runOnUiThread(
              () -> {
                busy = false;
                if (root != target || isDestroyed()) return;
                List<TelemetryFeed.LiveEvent> converted = new ArrayList<>();
                for (History.Event e : rows) {
                  converted.add(
                      new TelemetryFeed.LiveEvent(
                          e.id,
                          e.time,
                          e.host,
                          e.result,
                          e.detail,
                          "Retained History",
                          AppAttribution.UNATTRIBUTED_PKG,
                          "Unattributed",
                          e.result,
                          0.9f,
                          0));
                }
                displayLiveList(converted);
              });
        });
  }

  private void renderPrivacyIntelligence() {
    if (!prefs.getBoolean("logging", false)) {
      note("Enable local history in Settings to generate retained 7-day privacy intelligence.");
      button("Settings", () -> show(9));
      return;
    }
    LinearLayout donutCard = UiTheme.card(this, UiTheme.SURFACE_GRAPHITE, UiTheme.BORDER_SUBTLE);
    donutCard.addView(UiTheme.text(this, "Session Classification Breakdown", 15, MINT, true));
    long adsN = Guard.ads.get();
    long trkN = Guard.track.get();
    long othBlk = Math.max(0, Guard.blocked.get() - adsN - trkN) + ConnectionPolicy.connBlocked.get();
    long allowN = Guard.allowed.get();
    donutCard.addView(
        new ChartsView.CategoryDonut(this, adsN + othBlk, trkN, 0, allowN), -1, dp(160));
    root.addView(donutCard);

    LinearLayout target = root;
    io.execute(
        () -> {
          History.clean(this);
          History.Events dao = History.get(this);
          List<History.Summary> report = dao.report(System.currentTimeMillis() - 604800000L);
          List<History.Event> rows = dao.recent();
          rows.removeIf(
              e -> {
                try {
                  e.host = Vault.open(e.host);
                  return false;
                } catch (Exception ex) {
                  return true;
                }
              });
          runOnUiThread(
              () -> {
                if (root != target || isDestroyed()) return;
                LinearLayout repCard =
                    UiTheme.card(this, UiTheme.SURFACE_GRAPHITE, UiTheme.BORDER_SUBTLE);
                repCard.addView(
                    UiTheme.text(this, "Last 7 Days (Retained Events Only)", 15, BLUE, true));
                for (History.Summary s : report) {
                  repCard.addView(
                      UiTheme.text(
                          this,
                          s.result + ": " + s.count,
                          13,
                          UiTheme.colorForResult(s.result),
                          false));
                }
                root.addView(repCard);

                Map<String, Integer> freq = new HashMap<>();
                for (History.Event e : rows) freq.merge(e.host, 1, Integer::sum);
                List<ChartsView.HorizontalBarChart.Bar> bars = new ArrayList<>();
                freq.entrySet().stream()
                    .sorted(Map.Entry.<String, Integer>comparingByValue().reversed())
                    .limit(10)
                    .forEach(
                        item ->
                            bars.add(
                                new ChartsView.HorizontalBarChart.Bar(
                                    item.getKey(), item.getValue(), BLUE)));
                if (!bars.isEmpty()) {
                  ChartsView.HorizontalBarChart hbc =
                      new ChartsView.HorizontalBarChart(this, bars);
                  root.addView(hbc, -1, dp(bars.size() * 54 + 16));
                }
              });
        });
  }

  private void renderSmartRecovery() {
    RecoveryEngine.expireAllTemporary();
    LinearLayout diagCard = UiTheme.card(this, UiTheme.SURFACE_GRAPHITE, UiTheme.BORDER_SUBTLE);
    ConnectivityManager cm = getSystemService(ConnectivityManager.class);
    Network net = cm.getActiveNetwork();
    NetworkCapabilities caps = cm.getNetworkCapabilities(net);
    LinkProperties links = cm.getLinkProperties(net);
    diagCard.addView(UiTheme.text(this, "Connectivity & Resolver Diagnostics", 15, MINT, true));
    diagCard.addView(
        UiTheme.text(
            this,
            "Link: "
                + Guard.link
                + " • VPN transport: "
                + (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
                + "\nAndroid Private DNS active: "
                + (links != null && links.isPrivateDnsActive())
                + "\nResolver failures: "
                + Guard.errors.get()
                + " • Unsupported packets: "
                + Guard.unsupported.get(),
            12,
            UiTheme.TEXT_SECONDARY,
            false));
    root.addView(diagCard);

    // Live Host Recovery Probe
    LinearLayout probeCard = UiTheme.card(this, UiTheme.SURFACE_GRAPHITE, UiTheme.BORDER_SUBTLE);
    probeCard.addView(UiTheme.text(this, "Live Host Connectivity Test", 15, BLUE, true));
    EditText hostInput = new EditText(this);
    hostInput.setHint("Enter failing hostname (e.g. api.example.org)");
    hostInput.setTextColor(UiTheme.TEXT_PRIMARY);
    hostInput.setHintTextColor(UiTheme.TEXT_MUTED);
    probeCard.addView(hostInput);
    TextView probeOut = UiTheme.text(this, "Compare connectivity with and without exception.", 12, UiTheme.TEXT_SECONDARY, false);
    probeCard.addView(probeOut);
    LinearLayout pBtns = new LinearLayout(this);
    pBtns.setOrientation(LinearLayout.HORIZONTAL);
    pBtns.addView(
        UiTheme.actionButton(
            this,
            "Test Current",
            UiTheme.SURFACE_ELEVATED,
            UiTheme.TEXT_PRIMARY,
            () ->
                io.execute(
                    () -> {
                      RecoveryEngine.ProbeResult r =
                          RecoveryEngine.testHostConnectivity(
                              this, hostInput.getText().toString(), false);
                      runOnUiThread(() -> probeOut.setText(r.policyDetail() + "\n" + r.message()));
                    })),
        new LinearLayout.LayoutParams(0, -2, 1f));
    pBtns.addView(
        UiTheme.actionButton(
            this,
            "Test Bypassed",
            UiTheme.SURFACE_ELEVATED,
            MINT,
            () ->
                io.execute(
                    () -> {
                      RecoveryEngine.ProbeResult r =
                          RecoveryEngine.testHostConnectivity(
                              this, hostInput.getText().toString(), true);
                      runOnUiThread(() -> probeOut.setText("Simulated bypass:\n" + r.message()));
                    })),
        new LinearLayout.LayoutParams(0, -2, 1f));
    probeCard.addView(pBtns);
    root.addView(probeCard);

    changes();
    renderActivityExplorer(true);
    button(
        "Android VPN Settings",
        () -> startActivity(new Intent(android.provider.Settings.ACTION_VPN_SETTINGS)));
  }

  private void renderPrivacyNotices() {
    LinearLayout card = UiTheme.card(this, UiTheme.SURFACE_GRAPHITE, UiTheme.BORDER_SUBTLE);
    card.addView(
        UiTheme.text(
            this,
            "BenX AdShield 3.0 operates 100% locally via Android VpnService. No root, no HTTPS MITM certificates, no telemetry SDKs, and no cloud filtering proxy.\n\n"
                + "Limitations: Encrypted first-party content, server-side injected video ads (e.g., YouTube), and apps pinning private encrypted DNS over raw IPs cannot be cosmetically removed outside BenX's Private Browser.\n\n"
                + "Open-Source & Filter Attributions:\n"
                + "• AdAway default hosts (CC BY 3.0)\n"
                + "• StevenBlack Unified hosts (MIT)\n"
                + "• OISD Small (oisd.nl)\n"
                + "• HaGeZi Multi Light, Multi Pro & TIF Mini (GPLv3)\n"
                + "• EasyList & EasyPrivacy (CC BY-SA 3.0 / GPLv3)\n"
                + "• AndroidX & Material Components (Apache 2.0)",
            13,
            UiTheme.TEXT_SECONDARY,
            false));
    root.addView(card);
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
    if ((code >= 20 && code <= 23) && result == RESULT_OK && data != null && data.getData() != null)
      studio.document(code, data.getData());
  }

  void update(String key, String value, boolean add) {
    Set<String> values = new HashSet<>(prefs.getStringSet(key, Set.of()));
    if (add) values.add(value);
    else values.remove(value);
    prefs.edit().putStringSet(key, values).apply();
  }

  String rule(EditText input) {
    String s = input.getText().toString().trim();
    return s.startsWith("=") ? "=" + Dns.normalize(s.substring(1)) : Dns.normalize(s);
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
    if (radar == null || radar.rows.isEmpty()) return;
    offset = Math.min(n, radar.rows.size() - 1);
    radar.cursor = offset;
    timeline.setProgress(offset);
    clock.setText(
        offset == 0
            ? "Live"
            : DateFormat.getDateTimeInstance().format(new Date(radar.rows.get(offset).timeMs())));
    radar.invalidate();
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
    for (String h : new TreeSet<>(Policy.temporary.keySet())) {
      if (Policy.temporary(h)) {
        button(
            "Revoke temporary exception • " + h,
            () -> {
              Policy.temporary.remove(h);
              show(8);
            });
      }
    }
    String log = prefs.getString("changes", "");
    if (!log.isEmpty()) {
      label("Rule Rollback History", 15, BLUE);
      String[] entries = log.split("\n");
      String[] first = entries[0].split(" ", 4);
      button(
          "Undo latest change (" + first[3] + ")",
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
        if (fields.length == 4) {
          note(
              DateFormat.getDateTimeInstance().format(new Date(Long.parseLong(fields[0])))
                  + " • "
                  + (Boolean.parseBoolean(fields[2]) ? "Added " : "Removed ")
                  + fields[1]
                  + " "
                  + fields[3]);
        }
      }
      button(
          "Forget rule history",
          () -> {
            prefs.edit().remove("changes").apply();
            show(8);
          });
    }
  }

  void recoverLive(TelemetryFeed.LiveEvent e) {
    AlertDialog.Builder box =
        new AlertDialog.Builder(this)
            .setTitle(e.host())
            .setMessage(
                "Result: "
                    + e.result()
                    + " ("
                    + e.layer()
                    + ")\nCategory: "
                    + e.category()
                    + " ("
                    + Math.round(e.confidence() * 100)
                    + "%)\nApp: "
                    + e.appName()
                    + "\nReason: "
                    + e.detail()
                    + "\nCurrent policy: "
                    + Policy.decide(prefs, e.host()).detail())
            .setNegativeButton("Close", null)
            .setPositiveButton("Edit Rule", (d, w) -> review(e.host()));
    if (!"Allowed".equals(e.result()) && !"Failure".equals(e.result()) && !"Threat".equals(e.result())) {
      box.setNeutralButton(
          "Allow 10 min",
          (d, w) ->
              studio.confirm(
                  "Trust only " + e.host() + " for ten minutes?",
                  () -> {
                    RecoveryEngine.grantTemporary(e.host(), 10);
                    show(8);
                  }));
    }
    box.show();
  }

  void review(String h) {
    ruleInitial = "=" + h;
    show(5);
  }

  void clearWeb() {
    if (browserView != null) {
      browserView.clear();
      browserView = null;
    }
  }
}
