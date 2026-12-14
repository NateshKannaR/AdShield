package io.benx.shield;

import android.graphics.*;
import android.os.SystemClock;
import android.view.View;

/** Animated OLED-black protection orb on the Unified Dashboard. */
final class Pulse extends View {
  final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
  final Main main;

  Pulse(Main m) {
    super(m);
    main = m;
    setFocusable(true);
    setContentDescription("Toggle BenX AdShield 3.0 network protection");
    setOnClickListener(
        v -> {
          if (Guard.since == 0) m.start();
          else Guard.stop(m);
        });
  }

  @Override
  protected void onDraw(Canvas c) {
    float unit = getResources().getDisplayMetrics().density;
    float x = getWidth() / 2f;
    float y = getHeight() / 2f;
    float r = Math.min(x, y) - 12 * unit;
    long now = SystemClock.elapsedRealtime();
    boolean active = Guard.since != 0;
    boolean safePay = SafePayManager.isActive();
    boolean paused = Guard.pause > now;
    int accent =
        safePay || paused
            ? UiTheme.TRACKER_ORANGE
            : active ? UiTheme.EMERALD : UiTheme.BLUE_ACCENT;

    // Outer subtle track ring
    paint.setStyle(Paint.Style.STROKE);
    paint.setStrokeWidth(2 * unit);
    paint.setColor(0xFF14202C);
    c.drawCircle(x, y, r + 4 * unit, paint);

    // Core dark graphite circle
    paint.setStyle(Paint.Style.FILL);
    paint.setColor(0xFF0A1017);
    c.drawCircle(x, y, r - 6 * unit, paint);

    paint.setStyle(Paint.Style.STROKE);
    paint.setStrokeCap(Paint.Cap.ROUND);
    paint.setStrokeWidth(3.5f * unit);
    paint.setColor(0xFF1A2838);
    c.drawCircle(x, y, r, paint);

    paint.setColor(accent);
    boolean animate =
        active
            && !paused
            && !main.prefs.getBoolean("eco", false)
            && android.animation.ValueAnimator.areAnimatorsEnabled()
            && getWindowVisibility() == VISIBLE;
    float a = animate ? (SystemClock.uptimeMillis() % 9000) * .04f : -90;
    c.drawArc(x - r, y - r, x + r, y + r, a, active ? 305 : 105, false, paint);

    // Minimalist geometric shield mark
    float k = 15 * unit;
    paint.setStrokeWidth(2.6f * unit);
    Path shield = new Path();
    shield.moveTo(x, y - 2.3f * k);
    shield.lineTo(x + k, y - 1.5f * k);
    shield.lineTo(x + k, y - 0.3f * k);
    shield.quadTo(x + k, y + 0.7f * k, x, y + 1.15f * k);
    shield.quadTo(x - k, y + 0.7f * k, x - k, y - 0.3f * k);
    shield.lineTo(x - k, y - 1.5f * k);
    shield.close();
    c.drawPath(shield, paint);

    paint.setStyle(Paint.Style.FILL);
    paint.setTextAlign(Paint.Align.CENTER);
    paint.setTextSize(13 * getResources().getDisplayMetrics().scaledDensity);
    paint.setFakeBoldText(true);
    String label =
        safePay
            ? "SAFE PAY (" + SafePayManager.remainingSeconds() + "s)"
            : paused ? "PAUSED • TAP TO STOP" : active ? "SHIELD ACTIVE" : "START SHIELD 3.0";
    c.drawText(label, x, y + 32 * unit, paint);

    if (animate) postInvalidateDelayed(50);
  }
}
