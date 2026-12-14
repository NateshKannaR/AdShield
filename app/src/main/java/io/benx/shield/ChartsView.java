package io.benx.shield;

import android.content.Context;
import android.graphics.*;
import android.os.SystemClock;
import android.view.View;
import java.util.List;

/** Native Canvas OLED-black interactive charts for Dashboard & Privacy Intelligence. */
final class ChartsView {
  private ChartsView() {}

  static final class ThroughputSparkline extends View {
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Path line = new Path();
    private final Path fill = new Path();

    ThroughputSparkline(Context c) {
      super(c);
      setContentDescription("Live 60-second DNS and connection observation sparkline");
    }

    @Override
    protected void onDraw(Canvas c) {
      super.onDraw(c);
      float w = getWidth(), h = getHeight();
      if (w <= 0 || h <= 0) return;
      long nowSec = SystemClock.elapsedRealtime() / 1000;
      long[] vals = new long[30];
      long max = 4;
      for (int i = 0; i < 30; i++) {
        long targetSec = nowSec - (29 - i);
        long raw = Guard.buckets[(int) ((targetSec % 60 + 60) % 60)].get();
        long v = (raw >>> 24) == targetSec ? (raw & 0xffffff) : 0;
        vals[i] = v;
        if (v > max) max = v;
      }
      line.reset();
      fill.reset();
      float step = w / 29f;
      for (int i = 0; i < 30; i++) {
        float x = i * step;
        float y = h - 8 - (vals[i] / (float) max) * (h - 20);
        if (i == 0) {
          line.moveTo(x, y);
          fill.moveTo(x, h);
          fill.lineTo(x, y);
        } else {
          line.lineTo(x, y);
          fill.lineTo(x, y);
        }
      }
      fill.lineTo(w, h);
      fill.close();

      paint.setStyle(Paint.Style.FILL);
      paint.setShader(
          new LinearGradient(
              0, 0, 0, h, 0x4400E699, 0x0000E699, Shader.TileMode.CLAMP));
      c.drawPath(fill, paint);
      paint.setShader(null);

      paint.setStyle(Paint.Style.STROKE);
      paint.setStrokeWidth(3f);
      paint.setColor(UiTheme.EMERALD);
      c.drawPath(line, paint);
    }
  }

  static final class CategoryDonut extends View {
    final long ads, trackers, threats, allowed;
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);

    CategoryDonut(Context c, long ads, long trackers, long threats, long allowed) {
      super(c);
      this.ads = ads;
      this.trackers = trackers;
      this.threats = threats;
      this.allowed = allowed;
      setContentDescription("Category breakdown chart of ads, trackers, threats, and allowed requests");
    }

    @Override
    protected void onDraw(Canvas c) {
      super.onDraw(c);
      float cx = getHeight() / 2f;
      float cy = getHeight() / 2f;
      float r = Math.min(cx, cy) - 14;
      long sum = Math.max(1, ads + trackers + threats + allowed);
      RectF oval = new RectF(cx - r, cy - r, cx + r, cy + r);
      paint.setStyle(Paint.Style.STROKE);
      paint.setStrokeWidth(22);
      paint.setStrokeCap(Paint.Cap.BUTT);

      long[] counts = {ads, trackers, threats, allowed};
      int[] colors = {
        UiTheme.AD_RED, UiTheme.TRACKER_ORANGE, UiTheme.THREAT_MAGENTA, UiTheme.EMERALD
      };
      String[] labels = {"Ads", "Trackers", "Threats", "Allowed"};

      float angle = -90;
      for (int i = 0; i < 4; i++) {
        float sweep = 360f * counts[i] / sum;
        if (sweep > 0) {
          paint.setColor(colors[i]);
          c.drawArc(oval, angle, sweep, false, paint);
          angle += sweep;
        }
      }
      paint.setStyle(Paint.Style.FILL);
      paint.setTextSize(26);
      paint.setTextAlign(Paint.Align.LEFT);
      float lx = getHeight() + 24;
      for (int i = 0; i < 4; i++) {
        float ly = 36 + i * 40;
        paint.setColor(colors[i]);
        c.drawCircle(lx, ly - 8, 8, paint);
        paint.setColor(UiTheme.TEXT_PRIMARY);
        c.drawText(labels[i] + ": " + counts[i], lx + 20, ly, paint);
      }
    }
  }

  static final class HorizontalBarChart extends View {
    record Bar(String label, long value, int color) {}

    private final List<Bar> bars;
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);

    HorizontalBarChart(Context c, List<Bar> bars) {
      super(c);
      this.bars = bars;
      setContentDescription("Top blocked advertising and tracking endpoints chart");
    }

    @Override
    protected void onDraw(Canvas c) {
      super.onDraw(c);
      if (bars.isEmpty()) return;
      long max = 1;
      for (Bar b : bars) if (b.value > max) max = b.value;
      float w = getWidth();
      float rowH = Math.max(46, (float) getHeight() / bars.size());
      paint.setTextSize(26);
      for (int i = 0; i < bars.size(); i++) {
        Bar b = bars.get(i);
        float y = i * rowH;
        paint.setColor(UiTheme.TEXT_SECONDARY);
        c.drawText(b.label + " (" + b.value + ")", 8, y + 26, paint);
        paint.setColor(0xFF15202B);
        c.drawRoundRect(8, y + 34, w - 8, y + 46, 6, 6, paint);
        float fillW = Math.max(16, (w - 16) * (b.value / (float) max));
        paint.setColor(b.color);
        c.drawRoundRect(8, y + 34, 8 + fillW, y + 46, 6, 6, paint);
      }
    }
  }
}
