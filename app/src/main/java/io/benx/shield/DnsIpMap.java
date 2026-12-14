package io.benx.shield;

import android.content.SharedPreferences;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Maintains conservative DNS-to-IP associations and user-defined IP/CIDR rules for Layer 3
 * connection filtering. Shared CDN IPs that also serve allowed domains are never blocked by IP
 * alone.
 */
final class DnsIpMap {
  enum Disposition {
    BLOCKED_DEDICATED_AD_IP,
    SHARED_CDN_CONSERVATIVE_ALLOW,
    UNKNOWN
  }

  record IpLookup(Disposition disposition, String host, String detail) {}

  record IpRule(boolean allow, byte[] network, int prefixBits, String raw) {
    boolean matches(byte[] addr) {
      if (addr == null || addr.length != network.length) return false;
      int fullBytes = prefixBits / 8;
      int remBits = prefixBits % 8;
      for (int i = 0; i < fullBytes; i++) {
        if (addr[i] != network[i]) return false;
      }
      if (remBits > 0) {
        int mask = 0xFF << (8 - remBits);
        if ((addr[fullBytes] & mask) != (network[fullBytes] & mask)) return false;
      }
      return true;
    }
  }

  static final class IpRecord {
    final Set<String> allowedHosts = ConcurrentHashMap.newKeySet();
    final Set<String> blockedHosts = ConcurrentHashMap.newKeySet();
    volatile String lastBlockedSource = "";
    volatile long expiresAt;
  }

  private static final int MAX_ENTRIES = 4096;
  private final Map<String, IpRecord> byIp =
      Collections.synchronizedMap(
          new LinkedHashMap<>(256, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, IpRecord> eldest) {
              return size() > MAX_ENTRIES;
            }
          });

  void record(String host, List<String> ips, boolean permitted, String source, int ttlSeconds) {
    if (host == null || ips == null || ips.isEmpty()) return;
    long exp = System.currentTimeMillis() + Math.max(60, Math.min(3600, ttlSeconds)) * 1000L;
    for (String ip : ips) {
      IpRecord rec = byIp.get(ip);
      if (rec == null) {
        rec = new IpRecord();
        byIp.put(ip, rec);
      }
      rec.expiresAt = Math.max(rec.expiresAt, exp);
      if (permitted) {
        rec.allowedHosts.add(host);
      } else {
        rec.blockedHosts.add(host);
        rec.lastBlockedSource = source == null ? "DNS policy" : source;
      }
    }
  }

  IpLookup lookup(String ip, long nowMs) {
    IpRecord rec = byIp.get(ip);
    if (rec == null || rec.expiresAt < nowMs) {
      return new IpLookup(Disposition.UNKNOWN, "", "No active DNS association");
    }
    if (!rec.allowedHosts.isEmpty()) {
      String sampleAllowed = rec.allowedHosts.iterator().next();
      return new IpLookup(
          Disposition.SHARED_CDN_CONSERVATIVE_ALLOW,
          sampleAllowed,
          rec.blockedHosts.isEmpty()
              ? "DNS mapped to allowed host (" + sampleAllowed + ")"
              : "Shared IP (" + sampleAllowed + " + " + rec.blockedHosts.size() + " blocked) — allowed conservatively");
    }
    if (!rec.blockedHosts.isEmpty()) {
      String blockedHost = rec.blockedHosts.iterator().next();
      return new IpLookup(
          Disposition.BLOCKED_DEDICATED_AD_IP,
          blockedHost,
          "Dedicated ad/tracker IP via DNS (" + blockedHost + " • " + rec.lastBlockedSource + ")");
    }
    return new IpLookup(Disposition.UNKNOWN, "", "Unknown destination");
  }

  void clear() {
    byIp.clear();
  }

  int size() {
    return byIp.size();
  }

  static IpRule parseRule(String spec, boolean allow) {
    if (spec == null) throw new IllegalArgumentException("Empty IP rule");
    String s = spec.trim();
    String[] parts = s.split("/", 2);
    InetAddress addr;
    try {
      addr = InetAddress.getByName(parts[0]);
    } catch (UnknownHostException e) {
      throw new IllegalArgumentException("Invalid IP: " + spec);
    }
    // Reject hostnames by ensuring input looks numeric IPv4 or IPv6
    if (!parts[0].contains(":") && !parts[0].matches("[0-9.]+")) {
      throw new IllegalArgumentException("Numeric IP required");
    }
    byte[] bytes = addr.getAddress();
    int maxPrefix = bytes.length * 8;
    int prefix = parts.length == 2 ? Integer.parseInt(parts[1]) : maxPrefix;
    if (prefix < 0 || prefix > maxPrefix) {
      throw new IllegalArgumentException("Invalid prefix");
    }
    return new IpRule(allow, bytes, prefix, s);
  }

  static List<IpRule> loadRules(SharedPreferences prefs) {
    List<IpRule> out = new ArrayList<>();
    for (String s : prefs.getStringSet("ip_allow", Set.of())) {
      try {
        out.add(parseRule(s, true));
      } catch (IllegalArgumentException ignored) {
      }
    }
    for (String s : prefs.getStringSet("ip_deny", Set.of())) {
      try {
        out.add(parseRule(s, false));
      } catch (IllegalArgumentException ignored) {
      }
    }
    return out;
  }
}
