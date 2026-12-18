package io.benx.shield;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.AtomicFile;
import java.io.*;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import javax.net.ssl.HttpsURLConnection;

/**
 * Scalable blocklist subscription and aggregation engine supporting AdAway, OISD, HaGeZi,
 * StevenBlack, EasyList, EasyPrivacy, and validated custom HTTPS subscriptions. Separates DNS
 * domain rules from browser-only cosmetic/URL rules, preserves last-known-good snapshots on
 * interrupted updates, and tracks rule provenance.
 */
final class SubscriptionManager {
  enum Format {
    HOSTS,
    ABP_DOMAIN,
    ABP_FULL
  }

  record Feed(
      String id,
      String name,
      String url,
      String license,
      Format format,
      boolean browserOnly,
      int sourceBit,
      int minEntries) {}

  static final List<Feed> FEEDS =
      List.of(
          new Feed(
              "away",
              "AdAway Default",
              "https://adaway.org/hosts.txt",
              "CC BY 3.0",
              Format.HOSTS,
              false,
              0,
              3000),
          new Feed(
              "oisd_small",
              "OISD Small",
              "https://small.oisd.nl/",
              "MIT / OISD",
              Format.ABP_DOMAIN,
              false,
              1,
              10000),
          new Feed(
              "light",
              "HaGeZi Multi Light",
              "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt",
              "GPLv3",
              Format.ABP_DOMAIN,
              false,
              2,
              20000),
          new Feed(
              "stevenblack",
              "StevenBlack Unified",
              "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
              "MIT",
              Format.HOSTS,
              false,
              3,
              20000),
          new Feed(
              "pro",
              "HaGeZi Multi Pro",
              "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt",
              "GPLv3",
              Format.ABP_DOMAIN,
              false,
              4,
              50000),
          new Feed(
              "threats",
              "HaGeZi TIF Mini",
              "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.mini.txt",
              "GPLv3",
              Format.ABP_DOMAIN,
              false,
              5,
              20000),
          new Feed(
              "easylist",
              "EasyList (Browser)",
              "https://easylist.to/easylist/easylist.txt",
              "CC BY-SA 3.0 / GPLv3",
              Format.ABP_FULL,
              true,
              6,
              1000),
          new Feed(
              "easyprivacy",
              "EasyPrivacy (Browser)",
              "https://easylist.to/easylist/easyprivacy.txt",
              "CC BY-SA 3.0 / GPLv3",
              Format.ABP_FULL,
              true,
              7,
              1000));

  private static final int MAX_FEED_BYTES = 12 * 1024 * 1024;
  private static final int MAX_CUSTOM_FEED_BYTES = 2 * 1024 * 1024;
  private static final Pattern DOMAIN_PATTERN =
      Pattern.compile("[a-z0-9_-]{1,63}(\\.[a-z0-9_-]{1,63})+");

  static final Map<String, DomainTrie> tries = new ConcurrentHashMap<>();
  static final Map<String, Integer> counts = new ConcurrentHashMap<>();
  static volatile AdblockFilterEngine browserEngine = new AdblockFilterEngine();
  static volatile DomainTrie customSubscriptionsTrie = new DomainTrie();
  static volatile int customSubRuleCount;
  static volatile long lastBenchmarkNs;

  static Feed findFeed(String id) {
    for (Feed f : FEEDS) if (f.id.equals(id)) return f;
    return null;
  }

  static AtomicFile feedFile(Context c, String id) {
    return new AtomicFile(new File(c.getFilesDir(), "sub_" + id));
  }

  static File lkgFile(Context c, String id) {
    return new File(c.getFilesDir(), "sub_" + id + ".lkg");
  }

  static synchronized void loadAll(Context c) {
    boolean hasBrowserLoaded = false;
    for (Feed f : FEEDS) {
      if (f.id.equals("away") || f.id.equals("light") || f.id.equals("threats")) continue;
      if (f.browserOnly) {
        if (counts.containsKey(f.id)) hasBrowserLoaded = true;
        continue;
      }
      if (tries.containsKey(f.id)) continue;
      boolean loaded = false;
      try {
        byte[] primary = Lists.read(feedFile(c, f.id).openRead(), MAX_FEED_BYTES);
        applyFeedBytes(f, primary);
        loaded = true;
      } catch (Exception ignored) {
      }
      if (!loaded) {
        File lkg = lkgFile(c, f.id);
        if (lkg.exists()) {
          try (FileInputStream fis = new FileInputStream(lkg)) {
            byte[] backup = Lists.read(fis, MAX_FEED_BYTES);
            applyFeedBytes(f, backup);
          } catch (Exception ignored) {
          }
        }
      }
    }
    if (!hasBrowserLoaded || browserEngine.parsedRuleCount() == 0) {
      rebuildBrowserEngine(c);
    }
    loadCustomSubscriptions(c);
  }

  private static byte[] readSavedOrLkg(Context c, String id) {
    try {
      return Lists.read(feedFile(c, id).openRead(), MAX_FEED_BYTES);
    } catch (Exception primaryFail) {
      File lkg = lkgFile(c, id);
      if (lkg.exists()) {
        try (FileInputStream fis = new FileInputStream(lkg)) {
          return Lists.read(fis, MAX_FEED_BYTES);
        } catch (Exception ignored) {
        }
      }
      return null;
    }
  }

  static void refreshFeed(Context c, String id) throws IOException {
    Feed f = findFeed(id);
    if (f == null) throw new IOException("Unknown feed: " + id);
    byte[] data = downloadHttps(f.url, MAX_FEED_BYTES);
    applyFeedBytes(f, data);
    persistWithLkg(c, f.id, data);
    if (f.browserOnly) {
      rebuildBrowserEngine(c);
    }
  }

  static synchronized void rebuildBrowserEngine(Context c) {
    AdblockFilterEngine next = new AdblockFilterEngine();
    for (Feed f : FEEDS) {
      if (!f.browserOnly) continue;
      byte[] data = readSavedOrLkg(c, f.id);
      if (data == null || data.length == 0) continue;
      try {
        int before = next.parsedRuleCount();
        next.parseStream(new ByteArrayInputStream(data), f.name, 65000);
        int parsed = Math.max(0, next.parsedRuleCount() - before);
        if (parsed > 0) counts.put(f.id, parsed);
      } catch (Exception ignored) {
      }
    }
    browserEngine = next;
  }

  static void applyFeedBytes(Feed f, byte[] data) throws IOException {
    if (f.browserOnly) {
      AdblockFilterEngine probe = new AdblockFilterEngine();
      probe.parseStream(new ByteArrayInputStream(data), f.name, 65000);
      int parsed = probe.parsedRuleCount();
      if (parsed <= 0 && probe.networkRuleCount() < f.minEntries) {
        throw new IOException("Insufficient browser rules");
      }
      counts.put(f.id, Math.max(parsed, probe.networkRuleCount()));
      return;
    }
    DomainTrie trie = parseDnsTrie(new ByteArrayInputStream(data), f);
    if (trie.size() < f.minEntries) {
      throw new IOException("Feed below sanity threshold: " + trie.size());
    }
    tries.put(f.id, trie);
    counts.put(f.id, trie.size());
  }

  static DomainTrie parseDnsTrie(InputStream in, Feed f) throws IOException {
    DomainTrie trie = new DomainTrie();
    trie.registerSource(f.sourceBit, f.name);
    try (BufferedReader reader =
        new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
      String line;
      boolean sawAbpHeader = false;
      int lineNo = 0;
      while ((line = reader.readLine()) != null) {
        lineNo++;
        String s = line.trim();
        if (s.isEmpty()) continue;
        if (f.format == Format.ABP_DOMAIN) {
          if (lineNo == 1 && s.startsWith("[Adblock Plus")) {
            sawAbpHeader = true;
            continue;
          }
          if (s.startsWith("!") || s.startsWith("[")) continue;
          if (s.contains("##") || s.contains("#@#")) continue;
          boolean exception = s.startsWith("@@");
          String body = exception ? s.substring(2) : s;
          if (body.startsWith("||") && body.endsWith("^")) {
            String dom = body.substring(2, body.length() - 1).toLowerCase(Locale.ROOT);
            if (DOMAIN_PATTERN.matcher(dom).matches()) {
              trie.add(dom, false, exception, f.sourceBit, f.name);
            }
          }
        } else if (f.format == Format.HOSTS) {
          String noComment = s.split("#", 2)[0].trim();
          if (noComment.isEmpty()) continue;
          String[] parts = noComment.split("\\s+");
          if (parts.length < 2) continue;
          String ip = parts[0];
          if (!ip.equals("0.0.0.0")
              && !ip.equals("127.0.0.1")
              && !ip.equals("::1")
              && !ip.equals("::")) {
            continue;
          }
          String host = parts[1].toLowerCase(Locale.ROOT);
          if (host.equals("localhost")
              || host.equals("localhost.localdomain")
              || host.equals("local")
              || host.equals("broadcasthost")
              || host.startsWith("ip6-")
              || !host.contains(".")) {
            continue;
          }
          if (DOMAIN_PATTERN.matcher(host).matches()) {
            trie.add(host, false, false, f.sourceBit, f.name);
          }
        }
      }
      if (f.format == Format.ABP_DOMAIN && !sawAbpHeader && trie.size() == 0) {
        throw new IOException("Missing ABP header");
      }
    }
    return trie;
  }

  static byte[] downloadHttps(String urlStr, int maxBytes) throws IOException {
    URI uri = URI.create(urlStr);
    if (!"https".equalsIgnoreCase(uri.getScheme())
        || uri.getHost() == null
        || uri.getUserInfo() != null) {
      throw new IOException("HTTPS URL without credentials required");
    }
    HttpsURLConnection conn = (HttpsURLConnection) new URL(urlStr).openConnection();
    conn.setInstanceFollowRedirects(false);
    conn.setConnectTimeout(10000);
    conn.setReadTimeout(25000);
    conn.setRequestProperty("User-Agent", "BenX-AdShield/3.0");
    try {
      int code = conn.getResponseCode();
      if (code != 200) throw new IOException("HTTP " + code);
      return Lists.read(conn.getInputStream(), maxBytes);
    } finally {
      conn.disconnect();
    }
  }

  static void persistWithLkg(Context c, String id, byte[] data) throws IOException {
    AtomicFile primary = feedFile(c, id);
    File existing = primary.getBaseFile();
    if (existing.exists() && existing.length() > 0) {
      try (FileInputStream in = new FileInputStream(existing);
          FileOutputStream lkgOut = new FileOutputStream(lkgFile(c, id))) {
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) lkgOut.write(buf, 0, n);
      } catch (IOException ignored) {
      }
    }
    FileOutputStream out = primary.startWrite();
    try {
      out.write(data);
      primary.finishWrite(out);
    } catch (IOException e) {
      primary.failWrite(out);
      throw e;
    }
  }

  static boolean addCustomSubscription(Context c, String url) throws IOException {
    URI uri = URI.create(url.trim());
    if (!"https".equalsIgnoreCase(uri.getScheme())
        || uri.getHost() == null
        || uri.getUserInfo() != null) {
      throw new IllegalArgumentException("Valid HTTPS URL required");
    }
    byte[] data = downloadHttps(uri.toString(), MAX_CUSTOM_FEED_BYTES);
    Set<String> parsed = Imports.parse(data);
    SharedPreferences p = Lists.prefs(c);
    Set<String> urls = new TreeSet<>(p.getStringSet("custom_subs", Set.of()));
    if (urls.size() >= 10) throw new IllegalStateException("Max 10 custom subscriptions");
    urls.add(uri.toString());
    p.edit().putStringSet("custom_subs", urls).apply();
    String id = "custom_" + Integer.toHexString(uri.toString().hashCode());
    persistWithLkg(c, id, String.join("\n", parsed).getBytes(StandardCharsets.UTF_8));
    loadCustomSubscriptions(c);
    return true;
  }

  static void removeCustomSubscription(Context c, String url) {
    SharedPreferences p = Lists.prefs(c);
    Set<String> urls = new TreeSet<>(p.getStringSet("custom_subs", Set.of()));
    urls.remove(url);
    p.edit().putStringSet("custom_subs", urls).apply();
    String id = "custom_" + Integer.toHexString(url.hashCode());
    feedFile(c, id).delete();
    lkgFile(c, id).delete();
    loadCustomSubscriptions(c);
  }

  static synchronized void loadCustomSubscriptions(Context c) {
    DomainTrie next = new DomainTrie();
    next.registerSource(8, "Custom subscription");
    int count = 0;
    for (String url : Lists.prefs(c).getStringSet("custom_subs", Set.of())) {
      String id = "custom_" + Integer.toHexString(url.hashCode());
      byte[] data = readSavedOrLkg(c, id);
      if (data == null) continue;
      try {
        for (String rule : Imports.parse(data)) {
          boolean exact = rule.startsWith("=");
          String dom = exact ? rule.substring(1) : rule;
          if (next.add(dom, exact, false, 8, "Custom subscription")) count++;
        }
      } catch (Exception ignored) {
      }
    }
    customSubscriptionsTrie = next;
    customSubRuleCount = count;
  }

  static DomainTrie.Match matchDns(SharedPreferences prefs, String host) {
    for (Feed f : FEEDS) {
      if (f.browserOnly || f.id.equals("away") || f.id.equals("light") || f.id.equals("threats"))
        continue;
      if (!Policy.enabled(prefs, f.id)) continue;
      DomainTrie t = tries.get(f.id);
      if (t != null) {
        DomainTrie.Match m = t.lookup(host);
        if (m != null) return m;
      }
    }
    if (customSubRuleCount > 0) {
      return customSubscriptionsTrie.lookup(host);
    }
    return null;
  }

  static int totalDnsRulesLoaded() {
    int sum = Lists.base.size() + Threats.hosts.size() + Threats.light.size() + customSubRuleCount;
    for (Feed f : FEEDS) {
      if (!f.browserOnly && !f.id.equals("away") && !f.id.equals("light") && !f.id.equals("threats")) {
        sum += counts.getOrDefault(f.id, 0);
      }
    }
    return sum + SdkCatalog.totalDomainCount();
  }

  static long estimateTotalMemoryBytes() {
    long bytes = (long) (Lists.base.size() + Threats.hosts.size() + Threats.light.size()) * 64L;
    for (DomainTrie t : tries.values()) bytes += t.estimateBytes();
    bytes += customSubscriptionsTrie.estimateBytes();
    return bytes;
  }

  static long runLookupBenchmark() {
    List<String> probes =
        List.of(
            "ad.doubleclick.net",
            "app-measurement.com",
            "ads.unity3d.com",
            "www.example.org",
            "cdn.cloudflare.com",
            "api.github.com",
            "pixel.facebook.com",
            "unknown-domain-check.example");
    long start = System.nanoTime();
    for (int i = 0; i < 4000; i++) {
      String h = probes.get(i & 7);
      Policy.match(Lists.base, h);
      for (DomainTrie t : tries.values()) t.lookup(h);
    }
    long avg = Math.max(1L, (System.nanoTime() - start) / 4000L);
    lastBenchmarkNs = avg;
    return avg;
  }
}
