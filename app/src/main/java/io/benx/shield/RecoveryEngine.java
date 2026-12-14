package io.benx.shield;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.Network;
import android.os.SystemClock;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Smart Automatic Recovery engine: diagnoses resolver failures, correlates recent blocked hosts,
 * surfaces exact rule provenance, tests live connectivity with and without temporary exceptions, and
 * maintains rollback history without leaking private details.
 */
final class RecoveryEngine {
  record ProbeResult(
      String host,
      boolean currentlyPermitted,
      String policyDetail,
      boolean dnsReachable,
      boolean tcp443Reachable,
      long latencyMs,
      String message) {}

  static byte[] buildDnsQuery(String host) {
    String clean = Dns.normalize(host);
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.write(0x2A);
    out.write(0x11);
    out.write(1);
    out.write(0);
    out.write(0);
    out.write(1);
    out.write(0);
    out.write(0);
    out.write(0);
    out.write(0);
    out.write(0);
    out.write(0);
    for (String label : clean.split("\\.")) {
      byte[] b = label.getBytes(StandardCharsets.US_ASCII);
      out.write(b.length);
      out.write(b, 0, b.length);
    }
    out.write(0);
    out.write(0);
    out.write(1);
    out.write(0);
    out.write(1);
    return out.toByteArray();
  }

  /**
   * Tests live DNS resolution and TCP/443 reachability to a host so users can compare connectivity
   * before and after adding a narrow exception.
   */
  static ProbeResult testHostConnectivity(Context c, String rawHost, boolean simulateAllowed) {
    String host;
    try {
      host = Dns.normalize(rawHost);
    } catch (Exception e) {
      return new ProbeResult(rawHost, false, "Invalid hostname", false, false, -1, "Invalid host");
    }
    SharedPreferences prefs = Lists.prefs(c);
    Policy policy = Policy.decide(prefs, host);
    boolean permitted = simulateAllowed || policy.permitted();
    if (!permitted) {
      return new ProbeResult(
          host,
          false,
          policy.detail(),
          false,
          false,
          -1,
          "Blocked locally by " + policy.detail() + ". Run test with temporary exception to verify upstream.");
    }
    long start = SystemClock.elapsedRealtime();
    boolean dnsOk = false;
    boolean tcpOk = false;
    String resolvedIp = null;
    try {
      ConnectivityManager cm = c.getSystemService(ConnectivityManager.class);
      Network net = cm != null ? cm.getActiveNetwork() : null;
      if (net != null) {
        Dns dns = new Dns(buildDnsQuery(host));
        byte[] reply =
            new Resolver(null).request(Provider.selected(prefs), net, dns, prefs.getBoolean("tls", false));
        Wire w = Wire.parse(reply, 0);
        dnsOk = (reply[3] & 15) == 0;
        if (!w.addresses.isEmpty()) resolvedIp = w.addresses.get(0);
      }
    } catch (Exception ignored) {
    }
    if (resolvedIp != null) {
      try (Socket s = new Socket()) {
        s.connect(new InetSocketAddress(resolvedIp, 443), 2500);
        tcpOk = true;
      } catch (IOException ignored) {
      }
    }
    long ms = SystemClock.elapsedRealtime() - start;
    String msg =
        dnsOk
            ? (tcpOk
                ? "Reachable via " + resolvedIp + " (" + ms + " ms)"
                : "DNS resolved (" + resolvedIp + ") • TCP/443 unreachable")
            : "Encrypted DNS probe failed — check network or provider";
    return new ProbeResult(host, policy.permitted(), policy.detail(), dnsOk, tcpOk, ms, msg);
  }

  static void grantTemporary(String host, int minutes) {
    String clean = Dns.normalize(host);
    Policy.temporary.put(clean, SystemClock.elapsedRealtime() + Math.max(1, minutes) * 60_000L);
  }

  static void expireAllTemporary() {
    long now = SystemClock.elapsedRealtime();
    Policy.temporary.entrySet().removeIf(e -> e.getValue() <= now);
  }

  static List<TelemetryFeed.LiveEvent> recentBlocks(int limit) {
    List<TelemetryFeed.LiveEvent> out = new ArrayList<>();
    for (TelemetryFeed.LiveEvent e : TelemetryFeed.recent(250)) {
      if (!"Allowed".equals(e.result()) && !"Failure".equals(e.result())) {
        out.add(e);
        if (out.size() >= limit) break;
      }
    }
    return out;
  }
}
