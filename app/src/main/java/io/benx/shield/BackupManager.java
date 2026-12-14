package io.benx.shield;

import android.content.Context;
import android.content.SharedPreferences;
import java.nio.charset.StandardCharsets;
import java.util.*;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Validated JSON Backup and Restore for BenX AdShield 3.0 settings, custom rules, IP rules, app
 * firewall policies, and custom subscriptions. Excludes sensitive history and validates schema
 * strictly before applying.
 */
final class BackupManager {
  private static final int MAX_BACKUP_BYTES = 512 * 1024;
  private static final int SCHEMA_VERSION = 3;

  static byte[] exportJson(Context c) throws Exception {
    SharedPreferences p = Lists.prefs(c);
    JSONObject root = new JSONObject();
    root.put("schema", SCHEMA_VERSION);
    root.put("app", "BenX AdShield 3.0");
    root.put("exportedAt", System.currentTimeMillis());
    root.put("mode", p.getString("mode", "Balanced"));
    root.put("provider", p.getString("provider", "Cloudflare"));
    root.put("fallback_provider", p.getString("fallback_provider", "None"));
    root.put("tls", p.getBoolean("tls", false));
    root.put("full_tunnel", p.getBoolean("full_tunnel", true));
    root.put("bypass_lan", p.getBoolean("bypass_lan", true));
    root.put("intercept_dns_53", p.getBoolean("intercept_dns_53", true));
    root.put("hours", p.getInt("hours", 24));
    root.put("eco", p.getBoolean("eco", false));

    for (String setKey :
        List.of(
            "allow",
            "deny",
            "ip_allow",
            "ip_deny",
            "excluded",
            "fw_block_all",
            "fw_block_wifi",
            "fw_block_mobile",
            "custom_subs")) {
      JSONArray arr = new JSONArray();
      for (String v : new TreeSet<>(p.getStringSet(setKey, Set.of()))) arr.put(v);
      root.put(setKey, arr);
    }

    JSONObject toggles = new JSONObject();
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
      if (p.contains(k)) toggles.put(k, p.getBoolean(k, false));
    }
    for (SdkCatalog.Vendor v : SdkCatalog.VENDORS) {
      if (p.contains(v.id())) toggles.put(v.id(), p.getBoolean(v.id(), v.defaultOn()));
    }
    root.put("toggles", toggles);
    return root.toString(2).getBytes(StandardCharsets.UTF_8);
  }

  static String importJson(Context c, byte[] bytes) throws Exception {
    if (bytes == null || bytes.length == 0 || bytes.length > MAX_BACKUP_BYTES) {
      throw new IllegalArgumentException("Backup file empty or exceeds 512 KiB");
    }
    JSONObject root = new JSONObject(new String(bytes, StandardCharsets.UTF_8));
    int schema = root.optInt("schema", -1);
    if (schema < 1 || schema > SCHEMA_VERSION) {
      throw new IllegalArgumentException("Unsupported backup schema: " + schema);
    }
    String mode = root.optString("mode", "Balanced");
    if (!Policy.MODES.contains(mode) && !mode.equals("Strict")) {
      throw new IllegalArgumentException("Invalid profile mode");
    }
    String provider = root.optString("provider", "Cloudflare");
    if (Provider.byName(provider) == null) Provider.custom(provider);

    SharedPreferences p = Lists.prefs(c);
    Policy.snapshotPrevious(p);
    SharedPreferences.Editor ed = p.edit();
    ed.putString("mode", mode);
    ed.putString("provider", provider);
    ed.putString("fallback_provider", root.optString("fallback_provider", "None"));
    ed.putBoolean("tls", root.optBoolean("tls", false));
    ed.putBoolean("full_tunnel", root.optBoolean("full_tunnel", true));
    ed.putBoolean("bypass_lan", root.optBoolean("bypass_lan", true));
    ed.putBoolean("intercept_dns_53", root.optBoolean("intercept_dns_53", true));
    int hours = root.optInt("hours", 24);
    if (hours == 1 || hours == 24 || hours == 168) ed.putInt("hours", hours);
    ed.putBoolean("eco", root.optBoolean("eco", false));

    int ruleCount = 0;
    for (String domainKey : List.of("allow", "deny")) {
      Set<String> set = new TreeSet<>();
      JSONArray arr = root.optJSONArray(domainKey);
      if (arr != null) {
        for (int i = 0; i < Math.min(arr.length(), 5000); i++) {
          String raw = arr.getString(i).trim();
          boolean exact = raw.startsWith("=");
          String norm = Dns.normalize(exact ? raw.substring(1) : raw);
          set.add((exact ? "=" : "") + norm);
          ruleCount++;
        }
      }
      ed.putStringSet(domainKey, set);
    }

    for (String ipKey : List.of("ip_allow", "ip_deny")) {
      Set<String> set = new TreeSet<>();
      JSONArray arr = root.optJSONArray(ipKey);
      if (arr != null) {
        for (int i = 0; i < Math.min(arr.length(), 500); i++) {
          String raw = arr.getString(i).trim();
          DnsIpMap.parseRule(raw, ipKey.equals("ip_allow"));
          set.add(raw);
        }
      }
      ed.putStringSet(ipKey, set);
    }

    for (String pkgKey : List.of("excluded", "fw_block_all", "fw_block_wifi", "fw_block_mobile")) {
      Set<String> set = new TreeSet<>();
      JSONArray arr = root.optJSONArray(pkgKey);
      if (arr != null) {
        for (int i = 0; i < Math.min(arr.length(), 1000); i++) {
          String pkg = arr.getString(i).trim();
          if (pkg.matches("[a-zA-Z0-9_.]+")) set.add(pkg);
        }
      }
      ed.putStringSet(pkgKey, set);
    }

    JSONObject toggles = root.optJSONObject("toggles");
    if (toggles != null) {
      Iterator<String> keys = toggles.keys();
      while (keys.hasNext()) {
        String k = keys.next();
        ed.putBoolean(k, toggles.getBoolean(k));
      }
    }
    ed.apply();
    return "Restored " + mode + " profile & " + ruleCount + " domain rules";
  }
}
