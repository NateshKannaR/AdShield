package io.benx.shield;

import android.content.Context;
import android.graphics.*;
import android.view.*;
import java.util.*;

class Orbit extends View {
  List<History.Event> rows = List.of();
  int cursor;
  java.util.function.Consumer<History.Event> inspect;
  String filter = "";
  final boolean flat;
  float angle, zoom = 1, last;
  final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
  final Map<PointF, History.Event> nodes = new HashMap<>();
  final ScaleGestureDetector scale;

  Orbit(Context c, boolean eco) {
    super(c);
    flat = eco || !android.animation.ValueAnimator.areAnimatorsEnabled();
    scale =
        new ScaleGestureDetector(
            c,
            new ScaleGestureDetector.SimpleOnScaleGestureListener() {
              public boolean onScale(ScaleGestureDetector d) {
                zoom = Math.max(.5f, Math.min(2, zoom * d.getScaleFactor()));
                invalidate();
                return true;
              }
            });
    setContentDescription("Recent DNS connections. See timeline for accessible details.");
  }

  protected void onDraw(Canvas c) {
    nodes.clear();
    float x = getWidth() / 2f, y = getHeight() / 2f, r = Math.min(x, y) * .81f * zoom;
    float time = flat ? 0 : android.os.SystemClock.uptimeMillis() % 60000 / 60000f;
    Set<String> seen = new HashSet<>();
    for (int index = cursor; index < rows.size(); index++) {
      History.Event e = rows.get(index);
      if (!e.host.contains(filter) || !seen.add(e.host)) continue;
      int i = seen.size();
      double a = i * 2.4 + angle + time * Math.PI * 2;
      float height = flat ? 0 : 1 - 2 * ((i * 13) % 31) / 31f;
      float ring = (float) Math.sqrt(1 - height * height),
          depth = flat ? 0 : ring * (float) Math.sin(a);
      float size = 1 / (1 - .28f * depth);
      float dx = r * ring * (float) Math.cos(a) * size,
          dy = r * (flat ? (float) Math.sin(a) : height) * size;
      int color =
          switch (e.result) {
            case "Threat", "Ad" -> 0xffff5469;
            case "Tracker" -> 0xffffab46;
            case "Allowed" -> Main.MINT;
            default -> Main.BLUE;
          };
      paint.setColor(color);
      paint.setAlpha(80);
      paint.setStrokeWidth(2);
      c.drawLine(x, y, x + dx, y + dy, paint);
      paint.setAlpha(255);
      c.drawCircle(x + dx, y + dy, 10 * size, paint);
      nodes.put(new PointF(x + dx, y + dy), e);
      float t = (time * 30 + i * .23f) % 1;
      if (!flat) c.drawCircle(x + t * dx, y + t * dy, 4, paint);
      if (i >= 30) break;
    }
    paint.setColor(Main.BLUE);
    c.drawRoundRect(x - 23, y - 42, x + 23, y + 42, 9, 9, paint);
    paint.setColor(0xff061321);
    c.drawRoundRect(x - 19, y - 38, x + 19, y + 38, 6, 6, paint);
    if (nodes.isEmpty()) {
      paint.setTextSize(32);
      paint.setTextAlign(Paint.Align.CENTER);
      paint.setColor(Main.MINT);
      c.drawText("No matching events", x, y + 95, paint);
    }
    if (!flat && !nodes.isEmpty() && getWindowVisibility() == VISIBLE && isShown())
      postInvalidateDelayed(50);
  }

  public boolean onTouchEvent(MotionEvent e) {
    scale.onTouchEvent(e);
    getParent().requestDisallowInterceptTouchEvent(true);
    if (e.getAction() == MotionEvent.ACTION_MOVE) {
      angle += (e.getX() - last) / 160;
      invalidate();
    }
    last = e.getX();
    if (e.getAction() == MotionEvent.ACTION_UP)
      for (var n : nodes.entrySet()) {
        if (Math.hypot(last - n.getKey().x, e.getY() - n.getKey().y) < 55) {
          if (inspect != null) inspect.accept(n.getValue());
          break;
        }
      }
    return true;
  }
}
