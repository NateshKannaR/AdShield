package io.benx.shield;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;

/**
 * Handles boot-completed startup within modern Android restrictions: if user opted in and VPN
 * consent is intact, attempts startForegroundService or posts a one-tap resume notification.
 */
public class BootReceiver extends BroadcastReceiver {
  @Override
  public void onReceive(Context c, Intent intent) {
    if (!Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) return;
    if (!Lists.prefs(c).getBoolean("auto_start", false)) return;
    if (VpnService.prepare(c) == null) {
      try {
        c.startForegroundService(new Intent(c, Guard.class));
        return;
      } catch (Exception ignored) {
      }
    }
    NotificationManager nm = c.getSystemService(NotificationManager.class);
    if (nm == null) return;
    nm.createNotificationChannel(
        new NotificationChannel("alerts", "AdShield status", NotificationManager.IMPORTANCE_DEFAULT));
    PendingIntent pi =
        PendingIntent.getActivity(c, 20, new Intent(c, Main.class), PendingIntent.FLAG_IMMUTABLE);
    nm.notify(
        2,
        new Notification.Builder(c, "alerts")
            .setSmallIcon(R.drawable.ic_shield_brand)
            .setColor(0xFF00E699)
            .setContentTitle("Resume BenX AdShield")
            .setContentText("Tap to restore network protection after reboot")
            .setContentIntent(pi)
            .setAutoCancel(true)
            .build());
  }
}
