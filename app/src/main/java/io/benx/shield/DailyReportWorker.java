package io.benx.shield;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import androidx.work.Worker;
import androidx.work.WorkerParameters;

/** Optional local daily privacy summary notification. Never transmits any telemetry externally. */
public class DailyReportWorker extends Worker {
  public DailyReportWorker(Context c, WorkerParameters p) {
    super(c, p);
  }

  @Override
  public Result doWork() {
    Context c = getApplicationContext();
    if (!Lists.prefs(c).getBoolean("daily_report", false)) return Result.success();
    NotificationManager nm = c.getSystemService(NotificationManager.class);
    if (nm == null) return Result.success();
    nm.createNotificationChannel(
        new NotificationChannel("reports", "Privacy reports", NotificationManager.IMPORTANCE_LOW));
    long dnsBlk = Guard.blocked.get();
    long connBlk = ConnectionPolicy.connBlocked.get();
    String body =
        "Session blocks: "
            + dnsBlk
            + " DNS, "
            + connBlk
            + " connections ("
            + Guard.ads.get()
            + " ads, "
            + Guard.track.get()
            + " trackers).";
    PendingIntent pi =
        PendingIntent.getActivity(c, 30, new Intent(c, Main.class), PendingIntent.FLAG_IMMUTABLE);
    nm.notify(
        3,
        new Notification.Builder(c, "reports")
            .setSmallIcon(R.drawable.ic_shield_brand)
            .setColor(0xFF00E699)
            .setContentTitle("BenX Daily Privacy Summary")
            .setContentText(body)
            .setContentIntent(pi)
            .setAutoCancel(true)
            .build());
    return Result.success();
  }
}
