package io.benx.shield;

import android.app.*;
import android.content.*;
import android.net.*;
import android.os.*;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;

public class Guard extends VpnService {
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
          network = n;
          resolver.cache.clear();
          if (!closed) setUnderlyingNetworks(new Network[] {n});
        }

        public void onLost(Network n) {
          if (n.equals(network)) network = null;
        }
      };

  public int onStartCommand(Intent i, int flags, int id) {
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
        for (AtomicLong a : List.of(total, allowed, ads, track, errors, blocked)) a.set(0);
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
          if (h < 0) continue;
          Dns d;
          try {
            d = new Dns(Arrays.copyOfRange(packet, h + 8, n));
          } catch (IllegalArgumentException e) {
            continue;
          }
          total.incrementAndGet();
          try {
            pool.execute(() -> answer(packet, h, d, out));
          } catch (RejectedExecutionException e) {
            errors.incrementAndGet();
            send(packet, h, d.error(2), out);
          }
        }
      }
    } catch (Exception e) {
      if (!closed) {
        status = "VPN failed • " + e.getClass().getSimpleName();
        stopSelf();
      }
    }
  }

  void answer(byte[] packet, int h, Dns d, FileOutputStream out) {
    SharedPreferences p = Lists.prefs(this);
    String result = SystemClock.elapsedRealtime() < pause ? "Allowed" : Lists.verdict(p, d.host);
    byte[] data;
    if (result.equals("Allowed")) {
      try {
        data = resolver.resolve(d, network, p.getBoolean("tls", false));
        if (closed) return;
        allowed.incrementAndGet();
      } catch (Exception e) {
        if (closed) return;
        result = "Failure";
        errors.incrementAndGet();
        data = d.error(2);
      }
    } else {
      blocked.incrementAndGet();
      if (result.equals("Ad")) ads.incrementAndGet();
      if (result.equals("Tracker")) track.incrementAndGet();
      data = d.error(3);
    }
    send(packet, h, data.length > 8192 - h - 8 ? d.error(2) : data, out);
    if (p.getBoolean("logging", false) && !closed) {
      History.Event event = new History.Event();
      try {
        event.host = Vault.seal(d.host);
      } catch (Exception unavailable) {
        return;
      }
      event.result = result;
      event.time = System.currentTimeMillis();
      History.get(this).add(event);
      History.clean(this);
    }
  }

  void send(byte[] packet, int h, byte[] data, FileOutputStream out) {
    try {
      synchronized (out) {
        if (!closed) out.write(Dns.reply(packet, h, data));
      }
    } catch (IOException e) {
      if (!closed) {
        status = "VPN write failed";
        stopSelf();
      }
    }
  }

  public void onRevoke() {
    stopSelf();
  }

  public synchronized void onDestroy() {
    closed = true;
    since = pause = 0;
    if (!status.contains("failed")) status = "Off";
    try {
      getSystemService(ConnectivityManager.class).unregisterNetworkCallback(callback);
    } catch (IllegalArgumentException ignored) {
    }
    reader.shutdownNow();
    pool.shutdownNow();
    resolver.cache.clear();
    try {
      if (tun != null) tun.close();
    } catch (IOException ignored) {
    }
    stopForeground(STOP_FOREGROUND_REMOVE);
    super.onDestroy();
  }
}
