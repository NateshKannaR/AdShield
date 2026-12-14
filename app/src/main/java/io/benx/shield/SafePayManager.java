package io.benx.shield;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import java.util.*;

/**
 * BenX Safe Pay Mode: user-controlled banking/payment app exclusions, timed VPN suspension with
 * automatic restoration, compatibility diagnostics, and one-tap profile restoration. Never
 * modifies banking apps, Play Integrity, or device security controls.
 */
final class SafePayManager {
  record PaymentApp(String packageName, String displayName, boolean installed, boolean excluded) {}

  private static final List<String[]> KNOWN_PAYMENT_APPS =
      List.of(
          new String[] {"com.google.android.apps.nbu.paisa.user", "Google Pay"},
          new String[] {"com.phonepe.app", "PhonePe"},
          new String[] {"net.one97.paytm", "Paytm"},
          new String[] {"in.org.npci.upiapp", "BHIM UPI"},
          new String[] {"in.amazon.mShop.android.shopping", "Amazon Pay / Shopping"},
          new String[] {"com.sbi.lotusintouch", "YONO SBI"},
          new String[] {"com.snapwork.hdfc", "HDFC Bank"},
          new String[] {"com.csam.icici.bank.imobile", "iMobile Pay (ICICI)"},
          new String[] {"com.axis.mobile", "Axis Mobile"},
          new String[] {"com.msf.kbank.mobile", "Kotak811 / Mobile Banking"},
          new String[] {"com.paypal.android.p2pmobile", "PayPal"});

  static volatile long safePayUntilElapsed;
  static volatile int safePayMinutes;
  private static final Handler handler = new Handler(Looper.getMainLooper());
  private static Runnable restoreTask;

  static List<PaymentApp> detectInstalled(Context c) {
    PackageManager pm = c.getPackageManager();
    Set<String> excluded = Lists.prefs(c).getStringSet("excluded", Set.of());
    List<PaymentApp> out = new ArrayList<>();
    for (String[] entry : KNOWN_PAYMENT_APPS) {
      String pkg = entry[0];
      String label = entry[1];
      boolean installed = false;
      try {
        label = pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString();
        installed = true;
      } catch (PackageManager.NameNotFoundException ignored) {
      }
      if (installed) {
        out.add(new PaymentApp(pkg, label, true, excluded.contains(pkg)));
      }
    }
    return out;
  }

  static void excludeAllDetected(Context c) {
    SharedPreferences p = Lists.prefs(c);
    Set<String> excluded = new HashSet<>(p.getStringSet("excluded", Set.of()));
    for (PaymentApp app : detectInstalled(c)) {
      excluded.add(app.packageName);
    }
    p.edit().putStringSet("excluded", excluded).apply();
  }

  static synchronized void startTimedSafePay(Context c, int minutes) {
    int clamped = Math.max(1, Math.min(60, minutes));
    long now = SystemClock.elapsedRealtime();
    safePayMinutes = clamped;
    safePayUntilElapsed = now + clamped * 60_000L;
    Guard.pause = safePayUntilElapsed;
    if (restoreTask != null) handler.removeCallbacks(restoreTask);
    Context appCtx = c.getApplicationContext();
    restoreTask =
        () -> {
          endSafePay(appCtx);
        };
    handler.postDelayed(restoreTask, clamped * 60_000L);
    Guard.refreshNotification(appCtx);
  }

  static synchronized void endSafePay(Context c) {
    if (restoreTask != null) {
      handler.removeCallbacks(restoreTask);
      restoreTask = null;
    }
    safePayUntilElapsed = 0;
    safePayMinutes = 0;
    Guard.pause = 0;
    if (c != null) Guard.refreshNotification(c.getApplicationContext());
  }

  static boolean isActive() {
    long now = SystemClock.elapsedRealtime();
    if (safePayUntilElapsed > now) return true;
    safePayUntilElapsed = 0;
    return false;
  }

  static long remainingSeconds() {
    long rem = safePayUntilElapsed - SystemClock.elapsedRealtime();
    return rem > 0 ? rem / 1000L : 0L;
  }

  static String diagnosticsSummary(Context c) {
    List<PaymentApp> apps = detectInstalled(c);
    int excludedCount = 0;
    for (PaymentApp a : apps) if (a.excluded) excludedCount++;
    return "Detected payment apps: "
        + apps.size()
        + " ("
        + excludedCount
        + " excluded from VPN)\nSafe Pay pause: "
        + (isActive() ? remainingSeconds() + "s remaining" : "Inactive")
        + "\nIntegrity policy: Play Protect & device security untouched; no banking hooks.";
  }
}
