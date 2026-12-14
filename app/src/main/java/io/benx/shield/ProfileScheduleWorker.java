package io.benx.shield;

import android.content.Context;
import android.content.SharedPreferences;
import androidx.work.Worker;
import androidx.work.WorkerParameters;
import java.util.Calendar;

/** Scheduled filtering profile switcher (e.g. Aggressive at night, Balanced during day). */
public class ProfileScheduleWorker extends Worker {
  public ProfileScheduleWorker(Context c, WorkerParameters p) {
    super(c, p);
  }

  @Override
  public Result doWork() {
    SharedPreferences p = Lists.prefs(getApplicationContext());
    if (!p.getBoolean("schedule_enabled", false)) return Result.success();
    int hour = Calendar.getInstance().get(Calendar.HOUR_OF_DAY);
    String target =
        (hour >= 22 || hour < 7)
            ? p.getString("schedule_night_mode", "Aggressive")
            : p.getString("schedule_day_mode", "Balanced");
    if (!target.equals(p.getString("mode", "Balanced"))) {
      Policy.snapshotPrevious(p);
      p.edit().putString("mode", target).apply();
      Guard.refreshNotification(getApplicationContext());
    }
    return Result.success();
  }
}
