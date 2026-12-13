package io.benx.shield;

import android.app.*;
import android.content.*;
import android.net.*;
import android.os.*;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

public class Guard extends VpnService {
  final TcpDns tcp = new TcpDns();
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
          if (!closed && n.equals(network))
            link =
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
                    ? "Portal • sign in"
                    : caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                        ? "Wi-Fi"
                        : caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
                            ? "Mobile"
                            : "Connected";
        }

        public void onLost(Network n) {
          if (!closed && n.equals(network)) {
            network = null;
            link = "Offline";
            resolver.cache.clear();
          }
        }
      };

  static void stop(Context c) {
    c.startService(new Intent(c, Guard.class).setAction("io.benx.shield.STOP"));
  }

  public int onStartCommand(Intent i, int flags, int id) {
    if (i != null && "io.benx.shield.STOP".equals(i.getAction())) {
      shutdown();
      stopSelf();
      return START_NOT_STICKY;
    }
    if (started) return START_NOT_STICKY;
    started = true;
    status = "Starting";
    NotificationManager nm = getSystemService(NotificationManager.class);
    nm.createNotificationChannel(
        new NotificationChannel("vpn", "DNS protection", NotificationManager.IMPORTANCE_LOW));
    startForeground(
        1,
        new Notification.Builder(this, "vpn")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("BenX AdShield")
            .setContentText("Local DNS VPN • Open for status and controls")
            .setContentIntent(
                PendingIntent.getActivity(
                    this, 0, new Intent(this, Main.class), PendingIntent.FLAG_IMMUTABLE))
            .setOngoing(true)
            .build());
    reader.execute(this::runTunnel);
    return START_NOT_STICKY;
  }

  void runTunnel() {
    try {
      Lists.load(this);
      Builder b =
          new Builder()
              .setSession("BenX DNS")
              .setBlocking(true)
              .setMtu(8192)
              .addAddress("192.0.2.1", 32)
              .addDnsServer("192.0.2.2")
              .addRoute("192.0.2.2", 32)
              .addAddress("fd42:be::1", 128)
              .addDnsServer("fd42:be::2")
              .addRoute("fd42:be::2", 128);
      for (String app : Lists.prefs(this).getStringSet("excluded", Set.of()))
        try {
          b.addDisallowedApplication(app);
        } catch (android.content.pm.PackageManager.NameNotFoundException ignored) {
        }
      synchronized (this) {
        if (closed) return;
        getSystemService(ConnectivityManager.class)
            .requestNetwork(
                new NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build(),
                callback);
        tun = Objects.requireNonNull(b.establish());
        for (AtomicLong a : List.of(total, allowed, ads, track, errors, unsupported, blocked))
          a.set(0);
        for (AtomicLong counter : buckets) counter.set(0);
        latency = -1;
        since = SystemClock.elapsedRealtime();
        status = "Active";
      }
      try (FileInputStream in = new FileInputStream(tun.getFileDescriptor());
          FileOutputStream out = new FileOutputStream(tun.getFileDescriptor())) {
        byte[] buf = new byte[8192];
        while (!closed) {
          int n = in.read(buf);
          if (n < 0) throw new EOFException();
          byte[] packet = Arrays.copyOf(buf, n);
          int h = Dns.header(packet);
          if (h < 0) {
            if (!tcp.receive(
                packet, SystemClock.elapsedRealtime(), r -> write(r, out), this::dispatch))
              unsupported.incrementAndGet();
            continue;
          }
          try {
            Dns d = new Dns(Arrays.copyOfRange(packet, h + 8, n));
            dispatch(d, data -> write(Dns.reply(packet, h, d.fit(data)), out));
          } catch (IllegalArgumentException e) {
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

  void dispatch(Dns d, Consumer<byte[]> send) {
    total.incrementAndGet();
    long stamp = SystemClock.elapsedRealtime() / 1000;
    AtomicLong bucket = buckets[(int) (stamp % 60)];
    long previous = bucket.get();
    bucket.set((previous >>> 24) == stamp ? previous + 1 : (stamp << 24) + 1);
    try {
      pool.execute(() -> answer(d, send));
    } catch (RejectedExecutionException full) {
      errors.incrementAndGet();
      send.accept(d.error(2));
    }
  }

  void answer(Dns d, Consumer<byte[]> send) {
    SharedPreferences p = Lists.prefs(this);
    Policy decision =
        SystemClock.elapsedRealtime() < pause
            ? new Policy("Allowed", "Paused", "")
            : Policy.decide(p, d.host);
    String result = decision.result();
    byte[] data = null;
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
        decision = Policy.follow(p, decision, d, data);
        result = decision.result();
        if (decision.permitted()) allowed.incrementAndGet();
      } catch (Exception e) {
        if (closed) return;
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
    if (p.getBoolean("logging", false) && !closed) {
      History.record(
          this,
          d.host,
          result,
          result.equals("Failure") ? "Encrypted DNS failed" : decision.detail());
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
    link = "Offline";
    if (!status.contains("failed") && !status.equals("Consent withdrawn")) status = "Off";
    try {
      getSystemService(ConnectivityManager.class).unregisterNetworkCallback(callback);
    } catch (IllegalArgumentException ignored) {
    }
    network = null;
    reader.shutdownNow();
    pool.shutdownNow();
    resolver.cache.clear();
    try {
      if (tun != null) tun.close();
    } catch (IOException ignored) {
    }
    stopForeground(STOP_FOREGROUND_REMOVE);
    since = 0;
  }

  public void onDestroy() {
    shutdown();
    super.onDestroy();
  }
}
