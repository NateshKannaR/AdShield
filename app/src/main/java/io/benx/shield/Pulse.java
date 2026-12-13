package io.benx.shield;

import android.graphics.*;
import android.os.SystemClock;
import android.view.View;

final class Pulse extends View {
  final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
  final Main main;

  Pulse(Main m) {
    super(m);
    main = m;
    setFocusable(true);
    setContentDescription("Toggle DNS protection");
    setOnClickListener(
        v -> {
          if (Guard.since == 0) m.start();
          else Guard.stop(m);
        });
  }

  protected void onDraw(Canvas c) {
    float unit = getResources().getDisplayMetrics().density;
    float x = getWidth() / 2f, y = getHeight() / 2f, r = Math.min(x, y) - 13 * unit;
    boolean active = Guard.since != 0, paused = Guard.pause > SystemClock.elapsedRealtime();
    int color = paused ? 0xffffbc70 : active ? Main.MINT : Main.BLUE;
    paint.setStyle(Paint.Style.FILL);
    paint.setColor(0xff0e1820);
    c.drawCircle(x, y, r - 7 * unit, paint);
    paint.setStyle(Paint.Style.STROKE);
    paint.setStrokeCap(Paint.Cap.ROUND);
    paint.setStrokeWidth(3 * unit);
    paint.setColor(0xff223143);
    c.drawCircle(x, y, r, paint);
    paint.setColor(color);
    boolean animate =
        active
            && !paused
            && !main.prefs.getBoolean("eco", false)
            && android.animation.ValueAnimator.areAnimatorsEnabled()
            && getWindowVisibility() == VISIBLE;
    float a = animate ? (SystemClock.uptimeMillis() % 12000) * .03f : -90;
    c.drawArc(x - r, y - r, x + r, y + r, a, active ? 320 : 90, false, paint);
    float k = 16 * unit;
    c.drawArc(x - k, y - 2 * k, x + k, y, -55, 290, false, paint);
    c.drawLine(x, y - 2.3f * k, x, y - k, paint);
    paint.setStyle(Paint.Style.FILL);
    paint.setTextAlign(Paint.Align.CENTER);
    paint.setTextSize(14 * getResources().getDisplayMetrics().scaledDensity);
    paint.setFakeBoldText(true);
    c.drawText(active ? "Stop VPN" : "Start VPN", x, y + 28 * unit, paint);
    if (animate) postInvalidateDelayed(66);
  }
}
