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

  static boolean enabled(SharedPreferences p, String key) {
    String mode = p.getString("mode", "Balanced");
    if (mode.equals("Custom"))
      return p.getBoolean(
          key, !key.equals("light") && !key.equals("threats") && !key.equals("cname"));
    return mode.equals("Strict")
        || (!key.equals("light")
            && !key.equals("cname")
            && (!key.equals("threats") || p.getBoolean("threats", false)));
  }

  static Policy decide(SharedPreferences p, String h) {
    if (temporary(h)) return new Policy("Allowed", "Temporary exception", h);
    String r = match(p.getStringSet("allow", Set.of()), h);
    if (r != null) return new Policy("Allowed", "Allowlist", r);
    r = match(p.getStringSet("deny", Set.of()), h);
    if (r != null) return new Policy("Custom", "User block", r);
    if (enabled(p, "threats") && (r = match(Threats.hosts, h)) != null)
      return new Policy("Threat", "HaGeZi TIF Mini", r);
    if (enabled(p, "trackers") && (r = match(Lists.trackers, h)) != null)
      return new Policy("Tracker", "Tracking services", r);
    if (enabled(p, "ads") && (r = match(Lists.ads, h)) != null)
      return new Policy("Ad", "Advertising SDKs", r);
    if (enabled(p, "away") && (r = match(Lists.base, h)) != null)
      return new Policy("Hosts", "AdAway", r);
    if (enabled(p, "light") && (r = match(Threats.light, h)) != null)
      return new Policy("Hosts", "HaGeZi Light", r);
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
