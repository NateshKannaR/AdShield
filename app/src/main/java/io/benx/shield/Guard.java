package io.benx.shield;

import android.app.*;
import android.content.*;
import android.content.pm.PackageManager;
import android.net.*;
import android.os.*;
import android.telephony.TelephonyManager;
import java.io.*;
import java.net.InetAddress;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

public class Guard extends VpnService {
  static final String ACTION_STOP = "io.benx.shield.STOP";
  static final String ACTION_PAUSE = "io.benx.shield.PAUSE";
  static final String ACTION_RESUME = "io.benx.shield.RESUME";

  final TcpDns tcp = new TcpDns();
  final DnsIpMap ipMap = new DnsIpMap();
  static volatile String link = "Offline";
  static final AtomicLong[] buckets = new AtomicLong[60];

  static {
    Arrays.setAll(buckets, i -> new AtomicLong());
  }

  static long minute() {
    long stamp = SystemClock.elapsedRealtime() / 1000, n = 0;
    for (AtomicLong bucket : buckets) {
      long v = bucket.get();
      if (stamp - (v >>> 24) < 60) n += v & 0xffffff;
    }
    return n;
  }

  static final AtomicLong unsupported = new AtomicLong();
  static volatile long since, latency = -1, pause;
  static volatile String status = "Off";
  static final AtomicLong total = new AtomicLong(),
      allowed = new AtomicLong(),
      ads = new AtomicLong(),
      track = new AtomicLong(),
      errors = new AtomicLong(),
      blocked = new AtomicLong();
  final ExecutorService reader = Executors.newSingleThreadExecutor();
  final ThreadPoolExecutor pool =
      new ThreadPoolExecutor(6, 6, 0, TimeUnit.SECONDS, new ArrayBlockingQueue<>(96));
  final Resolver resolver = new Resolver(this);
  volatile Network network;
  volatile ParcelFileDescriptor tun;
  volatile TunnelEngine engine;
  volatile boolean closed;
  boolean started;

  final ConnectivityManager.NetworkCallback callback =
      new ConnectivityManager.NetworkCallback() {
        public void onAvailable(Network n) {
          if (closed) return;
          network = n;
          link = "Connecting";
          latency = -1;
          Resolver.last = "No samples";
          resolver.cache.clear();
          if (!closed) setUnderlyingNetworks(new Network[] {n});
        }

        public void onCapabilitiesChanged(Network n, NetworkCapabilities caps) {
          if (!closed && n.equals(network)) {
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)) {
              link = "Portal • sign in";
            } else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
              link = "Wi-Fi";
            } else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
              link = cellularLabel();
            } else {
              link = "Connected";
            }
          }
        }

        public void onLost(Network n) {
          if (!closed && n.equals(network)) {
            network = null;
            link = "Offline";
            resolver.cache.clear();
          }
        }
      };

  private String cellularLabel() {
    try {
      TelephonyManager tm = getSystemService(TelephonyManager.class);
      if (tm != null && Build.VERSION.SDK_INT >= 30) {
        if (checkSelfPermission(android.Manifest.permission.READ_PHONE_STATE)
            == PackageManager.PERMISSION_GRANTED) {
          int type = tm.getDataNetworkType();
          if (type == TelephonyManager.NETWORK_TYPE_NR) return "Mobile • 5G";
          if (type == TelephonyManager.NETWORK_TYPE_LTE) return "Mobile • LTE";
        }
      }
    } catch (Exception ignored) {
    }
    return "Mobile";
  }

  static void stop(Context c) {
    c.startService(new Intent(c, Guard.class).setAction(ACTION_STOP));
  }

  static void refreshNotification(Context c) {
    if (since == 0) {
      ShieldTileService.requestSync(c);
      ShieldWidget.updateAll(c);
      return;
    }
    try {
      NotificationManager nm = c.getSystemService(NotificationManager.class);
      if (nm != null) nm.notify(1, buildNotification(c));
    } catch (Exception ignored) {
    }
    ShieldTileService.requestSync(c);
    ShieldWidget.updateAll(c);
  }

  private static Notification buildNotification(Context c) {
    long now = SystemClock.elapsedRealtime();
    boolean paused = pause > now;
    boolean safePay = SafePayManager.isActive();
    String mode = Policy.canonicalMode(Lists.prefs(c));
    String text =
        safePay
            ? "Safe Pay Mode • Auto-resumes in " + SafePayManager.remainingSeconds() + "s"
            : paused
                ? "Filtering paused • DNS forwarding active"
                : mode
                    + " • "
                    + blocked.get()
                    + " DNS / "
                    + ConnectionPolicy.connBlocked.get()
                    + " conn blocked";
    PendingIntent openApp =
        PendingIntent.getActivity(
            c, 0, new Intent(c, Main.class), PendingIntent.FLAG_IMMUTABLE);
    PendingIntent togglePause =
        PendingIntent.getService(
            c,
            1,
            new Intent(c, Guard.class).setAction(paused ? ACTION_RESUME : ACTION_PAUSE),
            PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    PendingIntent stopIntent =
        PendingIntent.getService(
            c,
            2,
            new Intent(c, Guard.class).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    return new Notification.Builder(c, "vpn")
        .setSmallIcon(R.drawable.ic_shield_brand)
        .setColor(0xFF00E699)
        .setContentTitle("BenX AdShield 3.0")
        .setContentText(text)
        .setContentIntent(openApp)
        .addAction(
            new Notification.Action.Builder(
                    null, paused ? "Resume" : "Pause 5m", togglePause)
                .build())
        .addAction(new Notification.Action.Builder(null, "Stop", stopIntent).build())
        .setOngoing(true)
        .build();
  }

  public int onStartCommand(Intent i, int flags, int id) {
    String act = i != null ? i.getAction() : null;
    if (ACTION_STOP.equals(act)) {
      shutdown();
      stopSelf();
      return START_NOT_STICKY;
    }
    if (ACTION_PAUSE.equals(act)) {
      if (since != 0) {
        pause = SystemClock.elapsedRealtime() + 300_000L;
        refreshNotification(this);
      }
      return START_NOT_STICKY;
    }
    if (ACTION_RESUME.equals(act)) {
      SafePayManager.endSafePay(this);
      pause = 0;
      refreshNotification(this);
      return START_NOT_STICKY;
    }
    if (started) return START_NOT_STICKY;
    started = true;
    status = "Starting";
    NotificationManager nm = getSystemService(NotificationManager.class);
    nm.createNotificationChannel(
        new NotificationChannel("vpn", "AdShield network protection", NotificationManager.IMPORTANCE_LOW));
    startForeground(1, buildNotification(this));
    reader.execute(this::runTunnel);
    return START_NOT_STICKY;
  }

  void runTunnel() {
    try {
      Lists.load(this);
      SharedPreferences prefs = Lists.prefs(this);
      if (prefs.getLong("oisd_smallUpdated", 0) == 0 && prefs.getLong("awayUpdated", 0) == 0) {
        try {
          androidx.work.WorkManager.getInstance(this)
              .enqueueUniqueWork(
                  "initial_sync",
                  androidx.work.ExistingWorkPolicy.KEEP,
                  new androidx.work.OneTimeWorkRequest.Builder(Lists.class).build());
        } catch (Exception ignored) {
        }
      }
      boolean fullTunnel = prefs.getBoolean("full_tunnel", true);
      boolean bypassLan = prefs.getBoolean("bypass_lan", true);
      boolean includeOnly = prefs.getBoolean("include_only", false);

      Builder b =
          new Builder()
              .setSession("BenX AdShield 3.0")
              .setBlocking(true)
              .setMtu(fullTunnel ? 1500 : 8192)
              .addAddress("192.0.2.1", 32)
              .addDnsServer("192.0.2.2")
              .addAddress("fd42:be::1", 128)
              .addDnsServer("fd42:be::2");

      if (fullTunnel) {
        b.addRoute("0.0.0.0", 0).addRoute("::", 0);
        if (bypassLan && Build.VERSION.SDK_INT >= 33) {
          excludeLanPrefixes(b);
        }
      } else {
        b.addRoute("192.0.2.2", 32).addRoute("fd42:be::2", 128);
      }

      if (includeOnly) {
        Set<String> included = prefs.getStringSet("included", Set.of());
        for (String app : included) {
          try {
            b.addAllowedApplication(app);
          } catch (PackageManager.NameNotFoundException ignored) {
          }
        }
      } else {
        for (String app : prefs.getStringSet("excluded", Set.of())) {
          try {
            b.addDisallowedApplication(app);
          } catch (PackageManager.NameNotFoundException ignored) {
          }
        }
      }

      ConnectivityManager cm = getSystemService(ConnectivityManager.class);
      synchronized (this) {
        if (closed) return;
        cm.requestNetwork(
            new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build(),
            callback);
        tun = Objects.requireNonNull(b.establish());
        for (AtomicLong a :
            List.of(
                total,
                allowed,
                ads,
                track,
                errors,
                unsupported,
                blocked,
                ConnectionPolicy.connBlocked,
                ConnectionPolicy.sniBlocked,
                ConnectionPolicy.quicBlocked,
                ConnectionPolicy.firewallBlocked,
                ConnectionPolicy.sharedIpAllowed,
                TunnelEngine.packetsIn,
                TunnelEngine.packetsOut,
                TunnelEngine.bytesTx,
                TunnelEngine.bytesRx,
                TunnelEngine.tcpRetransmits,
                TunnelEngine.fragmentsReassembled)) {
          a.set(0);
        }
        AppAttribution.resetCounters();
        for (AtomicLong counter : buckets) counter.set(0);
        latency = -1;
        since = SystemClock.elapsedRealtime();
        status = fullTunnel ? "Active • Full Tunnel" : "Active • DNS Only";
      }
      refreshNotification(this);

      try (FileInputStream in = new FileInputStream(tun.getFileDescriptor());
          FileOutputStream out = new FileOutputStream(tun.getFileDescriptor())) {
        TunnelEngine eng =
            new TunnelEngine(this, cm, ipMap, pkt -> handleDnsPacket(pkt, out), out);
        engine = eng;
        eng.start();
        byte[] buf = new byte[8192];
        while (!closed) {
          int n = in.read(buf);
          if (n < 0) throw new EOFException();
          if (!eng.receiveRaw(buf, n)) {
            unsupported.incrementAndGet();
          }
        }
      }
    } catch (Exception e) {
      if (!closed) {
        status = "VPN failed • " + e.getClass().getSimpleName();
        shutdown();
        stopSelf();
      }
    }
  }

  private static void excludeLanPrefixes(Builder b) {
    if (Build.VERSION.SDK_INT < 33) return;
    String[][] cidrs = {
      {"10.0.0.0", "8"},
      {"172.16.0.0", "12"},
      {"192.168.0.0", "16"},
      {"169.254.0.0", "16"},
      {"224.0.0.0", "4"},
      {"fe80::", "10"},
      {"ff00::", "8"}
    };
    for (String[] c : cidrs) {
      try {
        b.excludeRoute(new IpPrefix(InetAddress.getByName(c[0]), Integer.parseInt(c[1])));
      } catch (Exception ignored) {
      }
    }
  }

  void handleDnsPacket(IpPacket pkt, FileOutputStream out) {
    TunnelEngine eng = engine;
    if (pkt.protocol == IpPacket.PROTO_UDP) {
      try {
        Dns d = new Dns(pkt.payloadCopy());
        dispatch(
            d,
            data -> {
              byte[] fit = d.fit(data);
              byte[] replyPkt =
                  IpPacket.buildUdp(
                      pkt.version,
                      pkt.dstIp,
                      pkt.dstPort,
                      pkt.srcIp,
                      pkt.srcPort,
                      fit,
                      0,
                      fit.length);
              if (eng != null) eng.writeTun(replyPkt);
              else write(replyPkt, out);
            });
      } catch (IllegalArgumentException e) {
        unsupported.incrementAndGet();
      }
    } else if (pkt.protocol == IpPacket.PROTO_TCP) {
      byte[] raw = Arrays.copyOf(pkt.raw, pkt.totalLen);
      if (!tcp.receive(
          raw,
          SystemClock.elapsedRealtime(),
          r -> {
            if (eng != null) eng.writeTun(r);
            else write(r, out);
          },
          this::dispatch)) {
        unsupported.incrementAndGet();
      }
    }
  }

  void dispatch(Dns d, Consumer<byte[]> send) {
    total.incrementAndGet();
    long stamp = SystemClock.elapsedRealtime() / 1000;
    AtomicLong bucket = buckets[(int) (stamp % 60)];
    long previous = bucket.get();
    bucket.set((previous >>> 24) == stamp ? previous + 1 : (stamp << 24) + 1);
    ClassifierEngine.recordObservation(d.host, System.currentTimeMillis());
    try {
      pool.execute(() -> answer(d, send));
    } catch (RejectedExecutionException full) {
      errors.incrementAndGet();
      send.accept(d.error(2));
    }
  }

  void answer(Dns d, Consumer<byte[]> send) {
    SharedPreferences p = Lists.prefs(this);
    long now = SystemClock.elapsedRealtime();
    Policy decision =
        now < pause
            ? new Policy("Allowed", SafePayManager.isActive() ? "Safe Pay pause" : "Paused", "")
            : Policy.decide(p, d.host);
    String result = decision.result();
    byte[] data = null;
    List<String> cnames = List.of();
    if (decision.permitted()) {
      try {
        Network original = network;
        try {
          data = resolver.resolve(d, original, p.getBoolean("tls", false));
        } catch (IOException failed) {
          if (closed || network == null || network.equals(original)) throw failed;
          data = resolver.resolve(d, network, p.getBoolean("tls", false));
        }
        if (closed) return;
        Wire w = Wire.parse(data, 0);
        cnames = w.chain(d.host);
        decision = Policy.follow(p, decision, d, data);
        result = decision.result();
        ipMap.record(d.host, w.addresses, decision.permitted(), decision.source(), Math.max(60, w.ttl));
        if (decision.permitted()) allowed.incrementAndGet();
      } catch (Exception e) {
        if (closed) return;
        android.util.Log.w("BenX", "DNS resolve failed for " + d.host + " (primary err: " + Resolver.lastError + ")", e);
        result = "Failure";
        errors.incrementAndGet();
        data = d.error(2);
      }
    }
    if (!decision.permitted()) {
      data = d.error(3);
      blocked.incrementAndGet();
      if (result.equals("Ad")) ads.incrementAndGet();
      if (result.equals("Tracker")) track.incrementAndGet();
    }
    send.accept(Objects.requireNonNull(data));

    ClassifierEngine.Classification cls =
        ClassifierEngine.classify(p, d.host, decision, cnames, null, System.currentTimeMillis());
    String detail = result.equals("Failure") ? "Encrypted DNS failed" : decision.detail();
    TelemetryFeed.push(
        this,
        d.host,
        result,
        detail,
        decision.source().startsWith("CNAME") ? "Layer 1 • CNAME" : "Layer 1 • DNS",
        AppAttribution.UNATTRIBUTED,
        cls.category(),
        cls.confidence(),
        data.length);
    if (p.getBoolean("logging", false) && !closed) {
      History.record(this, d.host, result, detail);
    }
  }

  void write(byte[] packet, FileOutputStream out) {
    try {
      synchronized (out) {
        if (!closed) out.write(packet);
      }
    } catch (IOException e) {
      if (!closed) {
        status = "VPN write failed";
        shutdown();
        stopSelf();
      }
    }
  }

  public void onRevoke() {
    status = "Consent withdrawn";
    shutdown();
    stopSelf();
  }

  // Android can keep a VPN bound after stopService. Release the TUN before stopSelf.
  synchronized void shutdown() {
    if (closed) return;
    closed = true;
    pause = 0;
    SafePayManager.endSafePay(null);
    link = "Offline";
    if (!status.contains("failed") && !status.equals("Consent withdrawn")) status = "Off";
    try {
      getSystemService(ConnectivityManager.class).unregisterNetworkCallback(callback);
    } catch (IllegalArgumentException ignored) {
    }
    network = null;
    if (engine != null) {
      engine.stop();
      engine = null;
    }
    reader.shutdownNow();
    pool.shutdownNow();
    resolver.cache.clear();
    ipMap.clear();
    try {
      if (tun != null) tun.close();
    } catch (IOException ignored) {
    }
    stopForeground(STOP_FOREGROUND_REMOVE);
    since = 0;
    ShieldTileService.requestSync(this);
    ShieldWidget.updateAll(this);
  }

  public void onDestroy() {
    shutdown();
    super.onDestroy();
  }
}
