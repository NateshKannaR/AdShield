package io.benx.shield;

import android.content.SharedPreferences;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Explainable local advertisement and tracker classification engine. Uses list provenance, SDK
 * catalog, CNAME relationships, DNS-to-IP shared-hosting signals, request frequency patterns,
 * threat intelligence, and explicit user labels. Never automatically blocks Unknown domains.
 */
final class ClassifierEngine {
  enum Category {
    ADVERTISING("Advertising"),
    TRACKING("Tracking"),
    ANALYTICS("Analytics"),
    KNOWN_THREAT("Known threat"),
    LEGITIMATE("Legitimate service"),
    UNKNOWN("Unknown");

    final String label;

    Category(String label) {
      this.label = label;
    }
  }

  record Classification(
      Category category,
      float confidence,
      List<String> reasons,
      boolean suggestedForReview,
      String matchedRule,
      String source) {
    String summary() {
      return category.label
          + " ("
          + Math.round(confidence * 100)
          + "%) • "
          + (reasons.isEmpty() ? source : reasons.get(0));
    }
  }

  static final class RateEntry {
    long windowStartMs;
    int count;
    int minuteCount;
  }

  private static final int MAX_TRACKED_HOSTS = 2048;
  private static final Map<String, RateEntry> frequency =
      Collections.synchronizedMap(
          new LinkedHashMap<>(256, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, RateEntry> eldest) {
              return size() > MAX_TRACKED_HOSTS;
            }
          });

  static int recordObservation(String host, long nowMs) {
    if (host == null || host.isEmpty()) return 0;
    synchronized (frequency) {
      RateEntry e = frequency.get(host);
      if (e == null) {
        e = new RateEntry();
        e.windowStartMs = nowMs;
        frequency.put(host, e);
      }
      if (nowMs - e.windowStartMs >= 60_000L) {
        e.windowStartMs = nowMs;
        e.minuteCount = e.count;
        e.count = 0;
      }
      e.count++;
      return e.count;
    }
  }

  static int requestsPerMinute(String host, long nowMs) {
    if (host == null) return 0;
    synchronized (frequency) {
      RateEntry e = frequency.get(host);
      if (e == null) return 0;
      if (nowMs - e.windowStartMs >= 60_000L) return e.minuteCount;
      return Math.max(e.count, e.minuteCount);
    }
  }

  static Classification classify(
      SharedPreferences prefs,
      String host,
      Policy decision,
      List<String> cnames,
      DnsIpMap.IpLookup ipLookup,
      long nowMs) {
    List<String> reasons = new ArrayList<>();
    int rpm = requestsPerMinute(host, nowMs);
    String res = decision == null ? "Allowed" : decision.result();
    String src = decision == null ? "" : decision.source();
    String rule = decision == null ? "" : decision.rule();

    if ("Temporary exception".equals(src) || "Allowlist".equals(src)) {
      reasons.add("Explicit user exception (" + src + ")");
      return new Classification(Category.LEGITIMATE, 0.99f, reasons, false, rule, src);
    }
    if ("Threat".equals(res)) {
      reasons.add("Matched threat intelligence feed (" + src + ")");
      if (rpm >= 10) reasons.add("Elevated request rate (" + rpm + "/min)");
      return new Classification(Category.KNOWN_THREAT, 0.98f, reasons, false, rule, src);
    }
    if ("Ad".equals(res)) {
      reasons.add("Matched advertising endpoint (" + src + ")");
      if (cnames != null && !cnames.isEmpty()) reasons.add("CNAME chain: " + String.join(" → ", cnames));
      return new Classification(Category.ADVERTISING, 0.96f, reasons, false, rule, src);
    }
    if ("Tracker".equals(res)) {
      boolean analytics =
          host != null && (host.contains("analytics") || host.contains("metrics") || host.contains("telemetry"));
      reasons.add("Matched tracking/attribution catalog (" + src + ")");
      if (rpm >= 10) reasons.add("Frequent beacon cadence (" + rpm + "/min)");
      return new Classification(
          analytics ? Category.ANALYTICS : Category.TRACKING,
          0.95f,
          reasons,
          false,
          rule,
          src);
    }
    if ("Hosts".equals(res) || "Custom".equals(res)) {
      reasons.add("Matched blocklist subscription (" + src + ")");
      if (cnames != null && !cnames.isEmpty()) reasons.add("CNAME cloaking detected: " + String.join(" → ", cnames));
      return new Classification(Category.ADVERTISING, 0.92f, reasons, false, rule, src);
    }
    if (src.startsWith("CNAME")) {
      reasons.add("Alias resolves to blocked endpoint (" + src + ")");
      return new Classification(Category.ADVERTISING, 0.93f, reasons, false, rule, src);
    }

    // Check SDK catalog even when policy allowed (e.g. paused or disabled category)
    SdkCatalog.SdkMatch sdk = prefs == null ? null : SdkCatalog.match(prefs, host);
    if (sdk != null) {
      reasons.add("Known SDK endpoint (" + sdk.vendor().name() + ") — currently permitted");
      Category c =
          sdk.vendor().kind() == SdkCatalog.Kind.AD
              ? Category.ADVERTISING
              : sdk.vendor().kind() == SdkCatalog.Kind.TELEMETRY
                  ? Category.ANALYTICS
                  : Category.TRACKING;
      return new Classification(c, 0.90f, reasons, false, sdk.domain(), sdk.vendor().name());
    }

    // Conservative evaluation of unknown / allowed destinations
    if (ipLookup != null && ipLookup.disposition() == DnsIpMap.Disposition.SHARED_CDN_CONSERVATIVE_ALLOW) {
      reasons.add(ipLookup.detail());
      return new Classification(Category.LEGITIMATE, 0.80f, reasons, false, "", "Shared CDN");
    }

    // Local heuristic advisory ONLY (never auto-blocks)
    boolean suspiciousSubdomain =
        host != null
            && (host.startsWith("ads.")
                || host.startsWith("ad.")
                || host.startsWith("track.")
                || host.startsWith("pixel.")
                || host.startsWith("telemetry.")
                || host.startsWith("metrics."));
    if (suspiciousSubdomain || rpm >= 15) {
      if (suspiciousSubdomain) reasons.add("Hostname prefix matches ad/beacon convention (unverified)");
      if (rpm >= 15) reasons.add("High periodic frequency (" + rpm + " req/min)");
      reasons.add("Not in active blocklists — requires explicit user review");
      return new Classification(Category.UNKNOWN, 0.45f, reasons, true, "", "Local advisory");
    }

    reasons.add("No blocklist match; treated conservatively as Unknown");
    return new Classification(Category.UNKNOWN, 0.50f, reasons, false, "", "No matching block");
  }

  static void clear() {
    frequency.clear();
  }
}
