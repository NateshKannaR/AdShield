package io.benx.shield;

import android.content.Context;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * In-memory bounded ring buffer of rich Layer 1–5 live events (app attribution, classification
 * confidence, layer, reason, bytes) for Radar 3D, Activity Explorer, Tracker Explorer, and Smart
 * Recovery, respecting user logging preferences (never persists cleartext if history is disabled).
 */
final class TelemetryFeed {
  record LiveEvent(
      long id,
      long timeMs,
      String host,
      String result,
      String detail,
      String layer,
      String appPackage,
      String appName,
      String category,
      float confidence,
      long bytes) {}

  private static final int MAX_LIVE = 400;
  private static final ArrayDeque<LiveEvent> ring = new ArrayDeque<>(MAX_LIVE);
  private static long nextId = 1;

  static synchronized void push(
      Context c,
      String host,
      String result,
      String detail,
      String layer,
      AppAttribution.AppStats app,
      ClassifierEngine.Category cat,
      float confidence,
      long bytes) {
    if (c != null && !Lists.prefs(c).getBoolean("logging", false)) return;
    if (ring.size() >= MAX_LIVE) ring.pollFirst();
    ring.addLast(
        new LiveEvent(
            nextId++,
            System.currentTimeMillis(),
            host == null ? "" : host,
            result == null ? "Unknown" : result,
            detail == null ? "" : detail,
            layer == null ? "Layer 1 • DNS" : layer,
            app == null ? AppAttribution.UNATTRIBUTED_PKG : app.packageName,
            app == null ? AppAttribution.UNATTRIBUTED.label : app.label,
            cat == null ? ClassifierEngine.Category.UNKNOWN.label : cat.label,
            confidence,
            bytes));
  }

  static synchronized List<LiveEvent> recent(int limit) {
    List<LiveEvent> out = new ArrayList<>(Math.min(limit, ring.size()));
    Iterator<LiveEvent> it = ring.descendingIterator();
    while (it.hasNext() && out.size() < limit) out.add(it.next());
    return out;
  }

  static synchronized void clear() {
    ring.clear();
  }
}
