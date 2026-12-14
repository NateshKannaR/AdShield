package io.benx.shield;

import android.graphics.*;
import android.os.SystemClock;
import android.view.View;

/** Animated OLED-black protection orb with radial glow, sweeping radar ring, and crisp shield mark. */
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
    float r = Math.min(x, y) - 14 * unit;
    long now = SystemClock.elapsedRealtime();
    boolean active = Guard.since != 0;
    boolean safePay = SafePayManager.isActive();
    boolean paused = Guard.pause > now;
    int accent =
        safePay || paused
            ? UiTheme.TRACKER_ORANGE
            : active ? UiTheme.EMERALD : UiTheme.BLUE_ACCENT;

    // Subtle radial halo glow
    paint.setStyle(Paint.Style.FILL);
    paint.setShader(
        new RadialGradient(
            x,
            y,
            r + 12 * unit,
            new int[] {(accent & 0x00FFFFFF) | 0x30000000, 0x00000000},
            null,
            Shader.TileMode.CLAMP));
    c.drawCircle(x, y, r + 12 * unit, paint);
    paint.setShader(null);

    // Outer orbital ring
    paint.setStyle(Paint.Style.STROKE);
    paint.setStrokeWidth(1.2f * unit);
    paint.setColor(0xFF1A2838);
    c.drawCircle(x, y, r + 7 * unit, paint);

    // Inner dark glass disk
    paint.setStyle(Paint.Style.FILL);
    paint.setColor(0xFF0A1018);
    c.drawCircle(x, y, r - 4 * unit, paint);

    // Track arc
    paint.setStyle(Paint.Style.STROKE);
    paint.setStrokeCap(Paint.Cap.ROUND);
    paint.setStrokeWidth(4 * unit);
    paint.setColor(0xFF172433);
    c.drawCircle(x, y, r, paint);

    // Active sweeping gradient/accent arc
    paint.setColor(accent);
    boolean animate =
        active
            && !paused
            && !main.prefs.getBoolean("eco", false)
            && android.animation.ValueAnimator.areAnimatorsEnabled()
            && getWindowVisibility() == VISIBLE;
    float a = animate ? (SystemClock.uptimeMillis() % 7500) * .048f : -90;
    c.drawArc(x - r, y - r, x + r, y + r, a, active ? 295 : 95, false, paint);
    if (active && !paused) {
      paint.setAlpha(90);
      paint.setStrokeWidth(2 * unit);
      c.drawArc(x - r, y - r, x + r, y + r, a - 45, 35, false, paint);
      paint.setAlpha(255);
    }

    // Minimalist geometric shield + check
    float k = 15 * unit;
    paint.setStyle(Paint.Style.STROKE);
    paint.setStrokeWidth(2.6f * unit);
    Path shield = new Path();
    shield.moveTo(x, y - 2.35f * k);
    shield.lineTo(x + k, y - 1.5f * k);
    shield.lineTo(x + k, y - 0.35f * k);
    shield.quadTo(x + k, y + 0.65f * k, x, y + 1.15f * k);
    shield.quadTo(x - k, y + 0.65f * k, x - k, y - 0.35f * k);
    shield.lineTo(x - k, y - 1.5f * k);
    shield.close();
    c.drawPath(shield, paint);

    if (active && !paused) {
      Path check = new Path();
      check.moveTo(x - 0.42f * k, y - 0.55f * k);
      check.lineTo(x - 0.08f * k, y - 0.22f * k);
      check.lineTo(x + 0.48f * k, y - 0.92f * k);
      c.drawPath(check, paint);
    }

    paint.setStyle(Paint.Style.FILL);
    paint.setTextAlign(Paint.Align.CENTER);
    paint.setTextSize(12.5f * getResources().getDisplayMetrics().scaledDensity);
    paint.setFakeBoldText(true);
    String label =
        safePay
            ? "SAFE PAY (" + SafePayManager.remainingSeconds() + "s)"
            : paused ? "PAUSED • TAP TO STOP" : active ? "SHIELD ACTIVE" : "TAP TO PROTECT";
    c.drawText(label, x, y + 31 * unit, paint);

    if (animate) postInvalidateDelayed(45);
  }
}
