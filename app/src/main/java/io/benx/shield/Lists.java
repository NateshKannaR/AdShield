package io.benx.shield;

import android.content.*;
import android.util.AtomicFile;
import androidx.work.*;
import java.io.*;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.*;
import javax.net.ssl.HttpsURLConnection;

public class Lists extends Worker {
  static volatile Set<String> base = Set.of();
  static volatile String version = "Loading";
  static final Set<String> trackers =
      Set.of(
          "google-analytics.com",
          "app-measurement.com",
          "adjust.com",
          "appsflyer.com",
          "mixpanel.com",
          "segment.io",
          "amplitude.com");
  static final Set<String> ads =
      Set.of(
          "doubleclick.net",
          "googlesyndication.com",
          "googleadservices.com",
          "admob.com",
          "applovin.com",
          "applvn.com",
          "ads.unity3d.com",
          "ironsrc.com",
          "vungle.com",
          "inmobi.com",
          "unityads.unity3d.com");

  static SharedPreferences prefs(Context c) {
    return c.getSharedPreferences("settings", 0);
  }

  static String verdict(SharedPreferences p, String h) {
    return Policy.decide(p, h).result();
  }

  static Set<String> parse(byte[] bytes) throws IOException {
    if (bytes.length > 2000000) throw new IOException();
    Set<String> set = new HashSet<>();
    for (String line : new String(bytes, StandardCharsets.UTF_8).split("\n")) {
      String s = line.split("#", 2)[0].trim();
      if (s.isEmpty()) continue;
      String[] parts = s.split("\\s+");
      if (parts.length != 2 || !Set.of("127.0.0.1", "::1", "0.0.0.0").contains(parts[0]))
        throw new IOException();
      if (parts[1].equals("localhost") || !parts[1].contains(".")) continue;
      set.add(Dns.normalize(parts[1]));
    }
    if (set.size() < 3000 || !set.contains("doubleclick.net")) throw new IOException();
    return Collections.unmodifiableSet(set);
  }

  static byte[] read(InputStream in, int limit) throws IOException {
    try (in;
        ByteArrayOutputStream out = new ByteArrayOutputStream()) {
      byte[] b = new byte[8192];
      int n;
      while ((n = in.read(b)) != -1) {
        if (out.size() + n > limit) throw new IOException();
        out.write(b, 0, n);
      }
      return out.toByteArray();
    }
  }

  static AtomicFile file(Context c) {
    return new AtomicFile(new File(c.getFilesDir(), "hosts"));
  }

  static synchronized void load(Context c) throws IOException {
    Threats.load(c);
    SubscriptionManager.loadAll(c);
    if (!base.isEmpty()) return;
    try {
      install(read(file(c).openRead(), 2000000));
    } catch (Exception e) {
      install(read(c.getAssets().open("hosts.txt"), 2000000));
    }
  }

  static void install(byte[] data) throws IOException {
    base = parse(data);
    version = Integer.toHexString(Arrays.hashCode(data)) + " · " + base.size() + " hosts";
  }

  public Lists(Context c, WorkerParameters p) {
    super(c, p);
  }

  void refreshAway() throws IOException {
    HttpsURLConnection conn =
        (HttpsURLConnection) new URL("https://adaway.org/hosts.txt").openConnection();
    conn.setInstanceFollowRedirects(false);
    conn.setConnectTimeout(8000);
    conn.setReadTimeout(15000);
    byte[] data;
    try {
      if (conn.getResponseCode() != 200) throw new IOException();
      data = read(conn.getInputStream(), 2000000);
    } finally {
      conn.disconnect();
    }
    parse(data);
    synchronized (Lists.class) {
      AtomicFile f = file(getApplicationContext());
      FileOutputStream out = f.startWrite();
      try {
        out.write(data);
        f.finishWrite(out);
      } catch (IOException e) {
        f.failWrite(out);
        throw e;
      }
      install(data);
    }
  }

  public Result doWork() {
    Context c = getApplicationContext();
    SharedPreferences p = prefs(c);
    boolean failed = false;
    for (SubscriptionManager.Feed feed : SubscriptionManager.FEEDS) {
      if (!Policy.enabled(p, feed.id())) continue;
      try {
        if (feed.id().equals("away")) refreshAway();
        else if (feed.id().equals("light") || feed.id().equals("threats"))
          Threats.refresh(c, feed.id());
        else SubscriptionManager.refreshFeed(c, feed.id());
        p.edit()
            .putLong(feed.id() + "Updated", System.currentTimeMillis())
            .remove(feed.id() + "Error")
            .apply();
      } catch (Exception e) {
        failed = true;
        p.edit().putString(feed.id() + "Error", e.getClass().getSimpleName()).apply();
      }
    }
    if (Policy.enabled(p, "easylist") || Policy.enabled(p, "easyprivacy")) {
      // Rebuild browser engine cleanly when browser feeds update
    }
    return failed ? Result.failure() : Result.success();
  }
}
