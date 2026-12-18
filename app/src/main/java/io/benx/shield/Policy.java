package io.benx.shield;

import android.content.SharedPreferences;
import android.os.SystemClock;
import java.util.*;

record Policy(String result, String source, String rule) {
  boolean permitted() {
    return result.equals("Allowed");
  }

  String detail() {
    return source + (rule.isEmpty() ? "" : " • " + rule);
  }

  static final Map<String, Long> temporary = new java.util.concurrent.ConcurrentHashMap<>();

  static final List<String> MODES =
      List.of("Balanced", "Aggressive", "Maximum Protection", "Custom");

  static boolean temporary(String h) {
    Long end = temporary.get(h);
    if (end == null) return false;
    if (end > SystemClock.elapsedRealtime()) return true;
    temporary.remove(h, end);
    return false;
  }

  static String match(Set<String> rules, String h) {
    if (rules.contains("=" + h)) return "=" + h;
    while (true) {
      if (rules.contains(h)) return h;
      int i = h.indexOf('.');
      if (i < 0) return null;
      h = h.substring(i + 1);
    }
  }

  static String canonicalMode(SharedPreferences p) {
    String mode = p == null ? "Balanced" : p.getString("mode", "Balanced");
    if ("Strict".equals(mode)) return "Aggressive";
    return mode;
  }

  static void snapshotPrevious(SharedPreferences p) {
    if (p == null) return;
    SharedPreferences.Editor e = p.edit();
    e.putString("prev_mode", p.getString("mode", "Balanced"));
    for (String k :
        List.of(
            "away",
            "oisd_small",
            "light",
            "stevenblack",
            "pro",
            "threats",
            "ads",
            "trackers",
            "telemetry",
            "cname",
            "sni_inspect",
            "block_quic",
            "block_bypass_dns",
            "easylist",
            "easyprivacy",
            "strict_http_path")) {
      if (p.contains(k)) e.putBoolean("prev_" + k, p.getBoolean(k, false));
    }
    e.apply();
  }

  static boolean hasPreviousSnapshot(SharedPreferences p) {
    return p != null && p.contains("prev_mode");
  }

  static void restorePrevious(SharedPreferences p) {
    if (!hasPreviousSnapshot(p)) return;
    SharedPreferences.Editor e = p.edit();
    e.putString("mode", p.getString("prev_mode", "Balanced"));
    for (String k :
        List.of(
            "away",
            "oisd_small",
            "light",
            "stevenblack",
            "pro",
            "threats",
            "ads",
            "trackers",
            "telemetry",
            "cname",
            "sni_inspect",
            "block_quic",
            "block_bypass_dns",
            "easylist",
            "easyprivacy",
            "strict_http_path")) {
      if (p.contains("prev_" + k)) e.putBoolean(k, p.getBoolean("prev_" + k, false));
    }
    e.apply();
  }

  static boolean enabled(SharedPreferences p, String key) {
    if (p == null) return defaultForBalanced(key);
    String mode = p.getString("mode", "Balanced");
    if (mode.equals("Custom")) {
      return p.getBoolean(key, defaultForBalanced(key));
    }
    if (mode.equals("Maximum Protection") || mode.equals("Maximum")) {
      return true;
    }
    if (mode.equals("Aggressive") || mode.equals("Strict")) {
      return !key.equals("telemetry") && !key.equals("strict_http_path");
    }
    // Balanced
    if (key.equals("threats")) return p.getBoolean("threats", false);
    return defaultForBalanced(key);
  }

  private static boolean defaultForBalanced(String key) {
    return switch (key) {
      case "away",
          "oisd_small",
          "ads",
          "trackers",
          "sni_inspect",
          "browser_filter",
          "easylist",
          "easyprivacy" -> true;
      default -> false;
    };
  }

  static Policy decide(SharedPreferences p, String h) {
    if (temporary(h)) return new Policy("Allowed", "Temporary exception", h);
    Set<String> allow = p == null ? Set.of() : p.getStringSet("allow", Set.of());
    String r = match(allow, h);
    if (r != null) return new Policy("Allowed", "Allowlist", r);
    Set<String> deny = p == null ? Set.of() : p.getStringSet("deny", Set.of());
    r = match(deny, h);
    if (r != null) return new Policy("Custom", "User block", r);
    if (enabled(p, "threats") && (r = match(Threats.hosts, h)) != null)
      return new Policy("Threat", "HaGeZi TIF Mini", r);

    SdkCatalog.SdkMatch sdk = SdkCatalog.match(p, h);
    if (sdk != null) {
      String res =
          switch (sdk.vendor().kind()) {
            case AD -> "Ad";
            case TRACKER, TELEMETRY -> "Tracker";
          };
      return new Policy(res, sdk.vendor().name(), sdk.domain());
    }

    if (enabled(p, "trackers") && (r = match(Lists.trackers, h)) != null)
      return new Policy("Tracker", "Tracking services", r);
    if (enabled(p, "ads") && (r = match(Lists.ads, h)) != null)
      return new Policy("Ad", "Advertising SDKs", r);
    if (enabled(p, "away") && (r = match(Lists.base, h)) != null)
      return new Policy("Hosts", "AdAway", r);
    if (enabled(p, "light") && (r = match(Threats.light, h)) != null)
      return new Policy("Hosts", "HaGeZi Light", r);

    DomainTrie.Match subMatch = SubscriptionManager.matchDns(p, h);
    if (subMatch != null) {
      if (subMatch.exception()) {
        return new Policy("Allowed", subMatch.primarySource() + " exception", subMatch.rule());
      }
      return new Policy("Hosts", subMatch.primarySource(), subMatch.rule());
    }

    return new Policy("Allowed", "No matching block", "");
  }

  static Policy follow(SharedPreferences p, Policy first, Dns d, byte[] answer) {
    if (!first.source.equals("No matching block") || !enabled(p, "cname")) return first;
    for (String host : Wire.parse(answer, 0).chain(d.host)) {
      Policy target = decide(p, host);
      if (!target.permitted())
        return new Policy(target.result, "CNAME → " + target.source, target.rule);
    }
    return first;
  }
}
