package io.benx.shield;

import android.content.Context;
import android.graphics.*;
import android.os.SystemClock;
import android.view.MotionEvent;
import android.view.ScaleGestureDetector;
import android.view.View;
import java.util.*;

/**
 * Interactive 3D Network Digital Twin ("Live 3D Advertisement Battlefield"). Renders the smartphone
 * as the central protected node inside a protection boundary sphere, surrounded by observed
 * destinations (red=ads, orange=trackers, magenta=threats, emerald=allowed, slate=unknown).
 * Blocked events stop/deflect at the protection boundary; allowed events continue into the core.
 * Supports 3D yaw/pitch rotation, zoom, node inspection, app/status/domain filters, timeline
 * playback, reduced-motion accessibility mode, and battery-saving 2D mode.
 */
final class BattlefieldView extends View {
  List<TelemetryFeed.LiveEvent> rows = List.of();
  int cursor;
  java.util.function.Consumer<TelemetryFeed.LiveEvent> inspect;
  String domainFilter = "";
  String statusFilter = "All"; // All, Blocked, Ads, Trackers, Allowed, Unknown
  String appFilter = "All";
  boolean demoMode;

  final boolean reducedMotion;
  boolean force2D;
  float yaw = 0.35f;
  float pitch = 0.25f;
  float zoom = 1.0f;
  private float lastX, lastY;
  private boolean moved;

  private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
  private final Map<PointF, TelemetryFeed.LiveEvent> hitTargets = new LinkedHashMap<>();
  private final ScaleGestureDetector scaleDetector;

  BattlefieldView(Context c, boolean eco) {
    super(c);
    this.force2D = eco;
    this.reducedMotion = eco || !android.animation.ValueAnimator.areAnimatorsEnabled();
    this.scaleDetector =
        new ScaleGestureDetector(
            c,
            new ScaleGestureDetector.SimpleOnScaleGestureListener() {
              @Override
              public boolean onScale(ScaleGestureDetector d) {
                zoom = Math.max(0.55f, Math.min(2.4f, zoom * d.getScaleFactor()));
                invalidate();
                return true;
              }
            });
    setContentDescription(
        "Interactive 3D network radar showing smartphone core, protection boundary, and observed destinations.");
  }

  private boolean matchesFilters(TelemetryFeed.LiveEvent e) {
    if (!domainFilter.isEmpty()
        && !e.host().toLowerCase(Locale.ROOT).contains(domainFilter.toLowerCase(Locale.ROOT))) {
      return false;
    }
    if (!"All".equals(appFilter) && !appFilter.equals(e.appPackage())) {
      return false;
    }
    boolean isBlocked = !"Allowed".equals(e.result()) && !"Failure".equals(e.result());
    return switch (statusFilter) {
      case "Blocked" -> isBlocked;
      case "Ads" -> "Ad".equals(e.result()) || "Hosts".equals(e.result()) || "Custom".equals(e.result());
      case "Trackers" -> "Tracker".equals(e.result());
      case "Allowed" -> "Allowed".equals(e.result());
      case "Unknown" -> ClassifierEngine.Category.UNKNOWN.label.equals(e.category());
      default -> true;
    };
  }

  @Override
  protected void onDraw(Canvas c) {
    super.onDraw(c);
    c.drawColor(UiTheme.BG_OLED);
    hitTargets.clear();

    float cx = getWidth() / 2f;
    float cy = getHeight() / 2f;
    float radius = Math.min(cx, cy) * 0.78f * zoom;
    float boundaryR = radius * 0.42f;
    boolean flat = force2D || reducedMotion;
    float tNorm = flat ? 0f : (SystemClock.uptimeMillis() % 40000L) / 40000f;

    // Protection boundary rings
    paint.setStyle(Paint.Style.STROKE);
    paint.setStrokeWidth(1.5f);
    paint.setColor(0xFF152433);
    c.drawCircle(cx, cy, radius * 0.92f, paint);

    paint.setColor(UiTheme.EMERALD);
    paint.setAlpha(110);
    paint.setStrokeWidth(2.5f);
    c.drawCircle(cx, cy, boundaryR, paint);
    if (!flat) {
      paint.setAlpha(45);
      c.drawOval(
          cx - boundaryR,
          cy - boundaryR * (float) Math.abs(Math.cos(pitch)),
          cx + boundaryR,
          cy + boundaryR * (float) Math.abs(Math.cos(pitch)),
          paint);
    }

    // Collect up to 36 distinct destinations starting at timeline cursor
    List<TelemetryFeed.LiveEvent> visible = new ArrayList<>();
    Set<String> seen = new HashSet<>();
    for (int idx = cursor; idx < rows.size() && visible.size() < 36; idx++) {
      TelemetryFeed.LiveEvent e = rows.get(idx);
      if (matchesFilters(e) && seen.add(e.host())) {
        visible.add(e);
      }
    }

    double cosY = Math.cos(yaw + (flat ? 0 : tNorm * Math.PI * 0.35));
    double sinY = Math.sin(yaw + (flat ? 0 : tNorm * Math.PI * 0.35));
    double cosP = flat ? 1.0 : Math.cos(pitch);
    double sinP = flat ? 0.0 : Math.sin(pitch);

    record Projected(TelemetryFeed.LiveEvent event, float px, float py, float depth, float scale) {}
    List<Projected> projected = new ArrayList<>(visible.size());
    for (int i = 0; i < visible.size(); i++) {
      TelemetryFeed.LiveEvent e = visible.get(i);
      // Fibonacci sphere distribution in 3D (or flat ring in 2D battery-saver mode)
      double phi = Math.acos(1 - 2.0 * (i + 0.5) / Math.max(1, visible.size()));
      double theta = Math.PI * (1 + Math.sqrt(5)) * i;
      double sx = flat ? Math.cos(theta) : Math.sin(phi) * Math.cos(theta);
      double sy = flat ? Math.sin(theta) : Math.cos(phi);
      double sz = flat ? 0.0 : Math.sin(phi) * Math.sin(theta);

      // Rotate yaw around Y, then pitch around X
      double rx = sx * cosY - sz * sinY;
      double rz1 = sx * sinY + sz * cosY;
      double ry = sy * cosP - rz1 * sinP;
      double rz = sy * sinP + rz1 * cosP;

      float persp = flat ? 1.0f : (float) (1.0 / (1.0 - 0.32 * rz));
      float px = cx + (float) (rx * radius * persp);
      float py = cy + (float) (ry * radius * persp);
      projected.add(new Projected(e, px, py, (float) rz, persp));
    }

    // Painter's algorithm sort back-to-front
    projected.sort((a, b) -> Float.compare(a.depth, b.depth));

    for (int i = 0; i < projected.size(); i++) {
      Projected pr = projected.get(i);
      TelemetryFeed.LiveEvent e = pr.event;
      boolean blocked = !"Allowed".equals(e.result()) && !"Failure".equals(e.result());
      int nodeColor =
          ClassifierEngine.Category.UNKNOWN.label.equals(e.category()) && "Allowed".equals(e.result())
              ? UiTheme.UNKNOWN_SLATE
              : UiTheme.colorForResult(e.result());

      float dx = pr.px - cx;
      float dy = pr.py - cy;
      float dist = (float) Math.hypot(dx, dy);
      float ux = dist > 1 ? dx / dist : 0;
      float uy = dist > 1 ? dy / dist : 0;

      // Connection vector line
      paint.setStyle(Paint.Style.STROKE);
      paint.setStrokeWidth(1.5f);
      paint.setColor(nodeColor);
      paint.setAlpha(blocked ? 95 : 70);
      c.drawLine(cx + ux * boundaryR, cy + uy * boundaryR, pr.px, pr.py, paint);
      if (!blocked) {
        paint.setAlpha(45);
        c.drawLine(cx, cy, cx + ux * boundaryR, cy + uy * boundaryR, paint);
      }

      // Animated traffic packet: blocked stops at shield boundary, allowed continues to smartphone
      if (!flat) {
        float phase = ((tNorm * 22f) + i * 0.19f) % 1.0f;
        float startX = pr.px;
        float startY = pr.py;
        float endX = blocked ? (cx + ux * boundaryR) : cx;
        float endY = blocked ? (cy + uy * boundaryR) : cy;
        float ptX = startX + (endX - startX) * phase;
        float ptY = startY + (endY - startY) * phase;
        paint.setStyle(Paint.Style.FILL);
        paint.setColor(nodeColor);
        paint.setAlpha(230);
        c.drawCircle(ptX, ptY, 3.8f * pr.scale, paint);
        if (blocked && phase > 0.85f) {
          paint.setStyle(Paint.Style.STROKE);
          paint.setStrokeWidth(2f);
          c.drawCircle(endX, endY, (phase - 0.85f) * 60f, paint);
        }
      }

      // Destination node sphere
      paint.setStyle(Paint.Style.FILL);
      paint.setColor(nodeColor);
      paint.setAlpha(245);
      float nodeR = 8.5f * pr.scale;
      c.drawCircle(pr.px, pr.py, nodeR, paint);
      hitTargets.put(new PointF(pr.px, pr.py), e);
    }

    // Central smartphone protected node
    paint.setStyle(Paint.Style.FILL);
    paint.setColor(UiTheme.BLUE_ACCENT);
    c.drawRoundRect(cx - 18, cy - 31, cx + 18, cy + 31, 8, 8, paint);
    paint.setColor(0xFF040A10);
    c.drawRoundRect(cx - 14, cy - 26, cx + 14, cy + 26, 5, 5, paint);
    paint.setColor(UiTheme.EMERALD);
    c.drawCircle(cx, cy, 4.5f, paint);

    // Top-left honest status badge
    paint.setTextSize(24);
    paint.setTextAlign(Paint.Align.LEFT);
    paint.setColor(demoMode ? UiTheme.TRACKER_ORANGE : UiTheme.EMERALD);
    c.drawText(
        (demoMode ? "DEMO SIMULATION" : "LIVE OBSERVED")
            + (flat ? " • 2D ECO" : " • 3D DIGITAL TWIN"),
        20,
        34,
        paint);

    if (visible.isEmpty()) {
      paint.setTextSize(30);
      paint.setTextAlign(Paint.Align.CENTER);
      paint.setColor(UiTheme.TEXT_SECONDARY);
      c.drawText("No matching network events", cx, cy + 88, paint);
    }

    if (!flat && !visible.isEmpty() && getWindowVisibility() == VISIBLE && isShown()) {
      postInvalidateDelayed(45);
    }
  }

  @Override
  public boolean onTouchEvent(MotionEvent e) {
    scaleDetector.onTouchEvent(e);
    getParent().requestDisallowInterceptTouchEvent(true);
    switch (e.getActionMasked()) {
      case MotionEvent.ACTION_DOWN -> {
        lastX = e.getX();
        lastY = e.getY();
        moved = false;
      }
      case MotionEvent.ACTION_MOVE -> {
        float dx = e.getX() - lastX;
        float dy = e.getY() - lastY;
        if (Math.hypot(dx, dy) > 6) moved = true;
        yaw += dx / 150f;
        pitch = Math.max(-1.2f, Math.min(1.2f, pitch + dy / 180f));
        lastX = e.getX();
        lastY = e.getY();
        invalidate();
      }
      case MotionEvent.ACTION_UP -> {
        if (!moved) {
          TelemetryFeed.LiveEvent best = null;
          double bestDist = 56;
          for (Map.Entry<PointF, TelemetryFeed.LiveEvent> entry : hitTargets.entrySet()) {
            double d = Math.hypot(e.getX() - entry.getKey().x, e.getY() - entry.getKey().y);
            if (d < bestDist) {
              bestDist = d;
              best = entry.getValue();
            }
          }
          if (best != null && inspect != null) inspect.accept(best);
        }
      }
    }
    return true;
  }
}
