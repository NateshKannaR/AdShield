package io.benx.shield;

import android.app.PendingIntent;
import android.appwidget.AppWidgetManager;
import android.appwidget.AppWidgetProvider;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.widget.RemoteViews;

/** Home-screen protection widget showing live VPN status, mode, and blocked counters. */
public class ShieldWidget extends AppWidgetProvider {
  static final String ACTION_TOGGLE = "io.benx.shield.WIDGET_TOGGLE";

  static void updateAll(Context c) {
    try {
      AppWidgetManager mgr = AppWidgetManager.getInstance(c);
      int[] ids = mgr.getAppWidgetIds(new ComponentName(c, ShieldWidget.class));
      if (ids != null && ids.length > 0) {
        for (int id : ids) updateOne(c, mgr, id);
      }
    } catch (Exception ignored) {
    }
  }

  private static void updateOne(Context c, AppWidgetManager mgr, int id) {
    RemoteViews views = new RemoteViews(c.getPackageName(), R.layout.widget_shield);
    boolean active = Guard.since != 0;
    String mode = Policy.canonicalMode(Lists.prefs(c));
    views.setTextViewText(R.id.widget_status, active ? "PROTECTED • " + mode : "SHIELD OFF");
    views.setTextViewText(
        R.id.widget_counts,
        active
            ? (Guard.blocked.get() + ConnectionPolicy.connBlocked.get())
                + " blocked  •  "
                + Guard.link
            : "Tap to start protection");
    views.setTextViewText(R.id.widget_btn, active ? "Stop" : "Start");

    Intent openIntent = new Intent(c, Main.class);
    PendingIntent openPi =
        PendingIntent.getActivity(c, 10, openIntent, PendingIntent.FLAG_IMMUTABLE);
    views.setOnClickPendingIntent(R.id.widget_root, openPi);

    Intent toggleIntent = new Intent(c, ShieldWidget.class).setAction(ACTION_TOGGLE);
    PendingIntent togglePi =
        PendingIntent.getBroadcast(
            c, 11, toggleIntent, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    views.setOnClickPendingIntent(R.id.widget_btn, togglePi);
    mgr.updateAppWidget(id, views);
  }

  @Override
  public void onUpdate(Context c, AppWidgetManager mgr, int[] ids) {
    for (int id : ids) updateOne(c, mgr, id);
  }

  @Override
  public void onReceive(Context c, Intent intent) {
    super.onReceive(c, intent);
    if (ACTION_TOGGLE.equals(intent.getAction())) {
      if (Guard.since != 0) {
        Guard.stop(c);
      } else if (VpnService.prepare(c) == null) {
        c.startForegroundService(new Intent(c, Guard.class));
      } else {
        c.startActivity(new Intent(c, Main.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
      }
      updateAll(c);
    }
  }
}
