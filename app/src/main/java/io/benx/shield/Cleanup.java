package io.benx.shield;

import android.content.Context;
import androidx.work.*;

public class Cleanup extends Worker {
  public Cleanup(Context c, WorkerParameters p) {
    super(c, p);
  }

  public Result doWork() {
    History.clean(getApplicationContext());
    return Result.success();
  }
}
