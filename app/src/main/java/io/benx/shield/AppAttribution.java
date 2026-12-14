package io.benx.shield;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.os.Build;
import android.os.Process;
import java.net.InetSocketAddress;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Honest per-application attribution using Android ConnectivityManager.getConnectionOwnerUid (API
 * 29+). Never invents attribution when the OS returns INVALID_UID; unattributed connections are
 * tracked separately and displayed honestly.
 */
final class AppAttribution {
  enum AppPolicy {
    PROTECTED("Protected"),
    EXCLUDED("Excluded (Bypass VPN)"),
    BLOCK_ALL("Block Internet"),
    BLOCK_WIFI("Block Wi-Fi"),
    BLOCK_MOBILE("Block Mobile");

    final String label;

    AppPolicy(String label) {
      this.label = label;
    }
  }

  static final class AppStats {
    final int uid;
    final String packageName;
    final String label;
    final boolean attributed;
    final AtomicLong observedRequests = new AtomicLong();
    final AtomicLong blockedRequests = new AtomicLong();
    final AtomicLong adsBlocked = new AtomicLong();
    final AtomicLong trackersBlocked = new AtomicLong();
    final AtomicLong bytesTx = new AtomicLong();
    final AtomicLong bytesRx = new AtomicLong();

    AppStats(int uid, String packageName, String label, boolean attributed) {
      this.uid = uid;
      this.packageName = packageName;
      this.label = label;
      this.attributed = attributed;
    }
  }

  static final String UNATTRIBUTED_PKG = "system.unattributed";
  static final AppStats UNATTRIBUTED =
      new AppStats(-1, UNATTRIBUTED_PKG, "Unattributed / System", false);

  private static final Map<Integer, AppStats> byUid = new ConcurrentHashMap<>();
  private static final Map<String, AppStats> byPackage = new ConcurrentHashMap<>();

  static {
    byUid.put(-1, UNATTRIBUTED);
    byPackage.put(UNATTRIBUTED_PKG, UNATTRIBUTED);
  }

  static AppStats resolve(
      Context context,
      ConnectivityManager cm,
      int ipProto,
      InetSocketAddress local,
      InetSocketAddress remote) {
    if (cm == null || local == null || remote == null || Build.VERSION.SDK_INT < 29) {
      return UNATTRIBUTED;
    }
    int uid = Process.INVALID_UID;
    try {
      uid = cm.getConnectionOwnerUid(ipProto, local, remote);
    } catch (SecurityException | IllegalArgumentException ignored) {
      return UNATTRIBUTED;
    }
    if (uid == Process.INVALID_UID || uid < 0) {
      return UNATTRIBUTED;
    }
    return forUid(context, uid);
  }

  static AppStats forUid(Context context, int uid) {
    if (uid < 0) return UNATTRIBUTED;
    AppStats cached = byUid.get(uid);
    if (cached != null) return cached;
    String pkg = "uid." + uid;
    String label = "UID " + uid;
    if (context != null) {
      try {
        PackageManager pm = context.getPackageManager();
        String[] pkgs = pm.getPackagesForUid(uid);
        if (pkgs != null && pkgs.length > 0) {
          pkg = pkgs[0];
          ApplicationInfo ai = pm.getApplicationInfo(pkg, 0);
          CharSequence cs = pm.getApplicationLabel(ai);
          label = cs != null ? cs.toString() : pkg;
          if (pkgs.length > 1) label += " (shared UID)";
        } else {
          String name = pm.getNameForUid(uid);
          if (name != null) pkg = name;
        }
      } catch (Exception ignored) {
      }
    }
    AppStats created = new AppStats(uid, pkg, label, true);
    AppStats prev = byUid.putIfAbsent(uid, created);
    if (prev != null) return prev;
    byPackage.put(pkg, created);
    return created;
  }

  static AppStats forPackage(String pkg, String label) {
    if (pkg == null || pkg.equals(UNATTRIBUTED_PKG)) return UNATTRIBUTED;
    return byPackage.computeIfAbsent(
        pkg, k -> new AppStats(0, k, label == null ? k : label, true));
  }

  static AppPolicy policyFor(SharedPreferences prefs, String pkg) {
    if (prefs == null || pkg == null || pkg.equals(UNATTRIBUTED_PKG)) return AppPolicy.PROTECTED;
    if (prefs.getStringSet("excluded", Set.of()).contains(pkg)) return AppPolicy.EXCLUDED;
    if (prefs.getStringSet("fw_block_all", Set.of()).contains(pkg)) return AppPolicy.BLOCK_ALL;
    if (prefs.getStringSet("fw_block_wifi", Set.of()).contains(pkg)) return AppPolicy.BLOCK_WIFI;
    if (prefs.getStringSet("fw_block_mobile", Set.of()).contains(pkg)) return AppPolicy.BLOCK_MOBILE;
    return AppPolicy.PROTECTED;
  }

  static void setPolicy(SharedPreferences prefs, String pkg, AppPolicy policy) {
    if (prefs == null || pkg == null || pkg.equals(UNATTRIBUTED_PKG)) return;
    Set<String> excluded = new HashSet<>(prefs.getStringSet("excluded", Set.of()));
    Set<String> blockAll = new HashSet<>(prefs.getStringSet("fw_block_all", Set.of()));
    Set<String> blockWifi = new HashSet<>(prefs.getStringSet("fw_block_wifi", Set.of()));
    Set<String> blockMobile = new HashSet<>(prefs.getStringSet("fw_block_mobile", Set.of()));
    excluded.remove(pkg);
    blockAll.remove(pkg);
    blockWifi.remove(pkg);
    blockMobile.remove(pkg);
    switch (policy) {
      case EXCLUDED -> excluded.add(pkg);
      case BLOCK_ALL -> blockAll.add(pkg);
      case BLOCK_WIFI -> blockWifi.add(pkg);
      case BLOCK_MOBILE -> blockMobile.add(pkg);
      case PROTECTED -> {}
    }
    prefs
        .edit()
        .putStringSet("excluded", excluded)
        .putStringSet("fw_block_all", blockAll)
        .putStringSet("fw_block_wifi", blockWifi)
        .putStringSet("fw_block_mobile", blockMobile)
        .apply();
  }

  static boolean shouldBlockConnection(SharedPreferences prefs, AppStats app, String linkState) {
    if (app == null || !app.attributed) return false;
    AppPolicy p = policyFor(prefs, app.packageName);
    if (p == AppPolicy.BLOCK_ALL) return true;
    if (p == AppPolicy.BLOCK_WIFI && linkState != null && linkState.startsWith("Wi-Fi")) return true;
    if (p == AppPolicy.BLOCK_MOBILE && linkState != null && linkState.startsWith("Mobile")) return true;
    return false;
  }

  static List<AppStats> snapshot() {
    List<AppStats> list = new ArrayList<>(byPackage.values());
    list.sort(
        (a, b) ->
            Long.compare(
                b.bytesTx.get() + b.bytesRx.get() + b.blockedRequests.get() * 1024L,
                a.bytesTx.get() + a.bytesRx.get() + a.blockedRequests.get() * 1024L));
    return list;
  }

  static void resetCounters() {
    for (AppStats s : byPackage.values()) {
      s.observedRequests.set(0);
      s.blockedRequests.set(0);
      s.adsBlocked.set(0);
      s.trackersBlocked.set(0);
      s.bytesTx.set(0);
      s.bytesRx.set(0);
    }
  }
}
