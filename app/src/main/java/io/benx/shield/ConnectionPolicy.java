package io.benx.shield;

import android.content.SharedPreferences;
import java.net.InetAddress;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Layer 3 Connection-Level Policy Evaluator. Evaluates per-app firewall policies, user IP/CIDR
 * rules, encrypted DNS bypass attempts, conservative DNS-to-IP mapping, and passive TLS SNI / HTTP
 * Host metadata. Never blocks Unknown destinations.
 */
final class ConnectionPolicy {
  record Decision(
      boolean permitted,
      String result,
      String layer,
      String reason,
      String matchedHostOrRule,
      ClassifierEngine.Category category) {}

  static final AtomicLong connBlocked = new AtomicLong();
  static final AtomicLong sniBlocked = new AtomicLong();
  static final AtomicLong quicBlocked = new AtomicLong();
  static final AtomicLong firewallBlocked = new AtomicLong();
  static final AtomicLong sharedIpAllowed = new AtomicLong();
  static volatile long pauseUntilOverrideForTest = 0;

  static boolean isFilteringPaused() {
    if (pauseUntilOverrideForTest > 0) return true;
    long until = Guard.pause;
    if (until <= 0) return false;
    try {
      return android.os.SystemClock.elapsedRealtime() < until;
    } catch (Throwable ignored) {
      return false;
    }
  }

  private static final java.util.Set<String> PUBLIC_DOH_IPS =
      java.util.Set.of(
          "8.8.8.8",
          "8.8.4.4",
          "1.1.1.1",
          "1.0.0.1",
          "9.9.9.9",
          "149.112.112.112",
          "94.140.14.14",
          "94.140.15.15",
          "2001:4860:4860::8888",
          "2001:4860:4860::8844",
          "2606:4700:4700::1111",
          "2606:4700:4700::1001");

  static Decision evaluateFlowStart(
      SharedPreferences prefs,
      AppAttribution.AppStats app,
      String linkState,
      byte[] dstIpBytes,
      String dstIpStr,
      int dstPort,
      int ipProto,
      DnsIpMap ipMap,
      List<DnsIpMap.IpRule> ipRules) {
    // 1. Per-App Firewall (Wi-Fi / Mobile / Block All)
    if (AppAttribution.shouldBlockConnection(prefs, app, linkState)) {
      firewallBlocked.incrementAndGet();
      connBlocked.incrementAndGet();
      return new Decision(
          false,
          "Firewall",
          "Layer 3 • Firewall",
          "Blocked by per-app policy (" + AppAttribution.policyFor(prefs, app.packageName).label + ")",
          app.packageName,
          ClassifierEngine.Category.LEGITIMATE);
    }

    // 2. User-defined IP / CIDR rules (Allow takes precedence over Deny)
    if (ipRules != null) {
      for (DnsIpMap.IpRule r : ipRules) {
        if (r.allow() && r.matches(dstIpBytes)) {
          return new Decision(
              true,
              "Allowed",
              "Layer 3 • IP Rule",
              "Allowed by user IP rule (" + r.raw() + ")",
              r.raw(),
              ClassifierEngine.Category.LEGITIMATE);
        }
      }
      for (DnsIpMap.IpRule r : ipRules) {
        if (!r.allow() && r.matches(dstIpBytes)) {
          connBlocked.incrementAndGet();
          return new Decision(
              false,
              "IP Block",
              "Layer 3 • IP Rule",
              "Blocked by user IP/CIDR rule (" + r.raw() + ")",
              r.raw(),
              ClassifierEngine.Category.ADVERTISING);
        }
      }
    }

    if (isFilteringPaused()) {
      return new Decision(
          true,
          "Allowed",
          "Layer 3 • Paused",
          "Filtering temporarily paused — flow permitted",
          dstIpStr + ":" + dstPort,
          ClassifierEngine.Category.LEGITIMATE);
    }

    // 3. Optional DoT (853) / public DoH IP bypass prevention & QUIC (UDP/443) fallback to TCP SNI
    if (prefs != null && Policy.enabled(prefs, "block_bypass_dns")) {
      boolean isDot = dstPort == 853 && ipProto == IpPacket.PROTO_TCP;
      boolean isPublicDoh = dstPort == 443 && PUBLIC_DOH_IPS.contains(dstIpStr);
      if (isDot || isPublicDoh) {
        connBlocked.incrementAndGet();
        return new Decision(
            false,
            "Bypass DNS",
            "Layer 3 • DoH/DoT Guard",
            "Blocked direct " + (isDot ? "DoT :853" : "DoH :443") + " bypass to " + dstIpStr,
            dstIpStr + ":" + dstPort,
            ClassifierEngine.Category.TRACKING);
      }
    }

    if (dstPort == 443
        && ipProto == IpPacket.PROTO_UDP
        && prefs != null
        && Policy.enabled(prefs, "block_quic")) {
      quicBlocked.incrementAndGet();
      connBlocked.incrementAndGet();
      return new Decision(
          false,
          "QUIC Fallback",
          "Layer 3 • QUIC Guard",
          "Blocked UDP/443 QUIC so app falls back to TCP/443 TLS SNI inspection",
          dstIpStr + ":443",
          ClassifierEngine.Category.TRACKING);
    }

    // 4. Conservative DNS-to-IP association check
    if (ipMap != null) {
      DnsIpMap.IpLookup lookup = ipMap.lookup(dstIpStr, System.currentTimeMillis());
      if (lookup.disposition() == DnsIpMap.Disposition.SHARED_CDN_CONSERVATIVE_ALLOW) {
        sharedIpAllowed.incrementAndGet();
        return new Decision(
            true,
            "Allowed",
            "Layer 3 • DNS-IP",
            lookup.detail(),
            lookup.host(),
            ClassifierEngine.Category.LEGITIMATE);
      }
      if (lookup.disposition() == DnsIpMap.Disposition.BLOCKED_DEDICATED_AD_IP) {
        connBlocked.incrementAndGet();
        return new Decision(
            false,
            "Ad",
            "Layer 3 • DNS-IP",
            lookup.detail(),
            lookup.host(),
            ClassifierEngine.Category.ADVERTISING);
      }
    }

    return new Decision(
        true,
        "Allowed",
        "Layer 3 • Flow",
        "Unknown destination — permitted conservatively",
        dstIpStr + ":" + dstPort,
        ClassifierEngine.Category.UNKNOWN);
  }

  /**
   * Evaluates passive TLS ClientHello SNI or cleartext HTTP Host extracted from the opening bytes of
   * a TCP flow. Never blocks Unknown hostnames.
   */
  static Decision evaluatePayloadMetadata(
      SharedPreferences prefs, byte[] payload, int off, int len, int dstPort) {
    if (isFilteringPaused()) return null;
    if (!Policy.enabled(prefs, "sni_inspect")) return null;
    String sni = ProtocolInspect.extractTlsSni(payload, off, len);
    if (sni != null) {
      Policy p = Policy.decide(prefs, sni);
      if (!p.permitted()) {
        sniBlocked.incrementAndGet();
        connBlocked.incrementAndGet();
        ClassifierEngine.Category cat =
            switch (p.result()) {
              case "Tracker" -> ClassifierEngine.Category.TRACKING;
              case "Threat" -> ClassifierEngine.Category.KNOWN_THREAT;
              default -> ClassifierEngine.Category.ADVERTISING;
            };
        return new Decision(
            false,
            p.result(),
            "Layer 3 • TLS SNI",
            "Blocked TLS SNI " + sni + " (" + p.detail() + ")",
            sni,
            cat);
      }
      return new Decision(
          true,
          "Allowed",
          "Layer 3 • TLS SNI",
          "TLS SNI " + sni + " permitted",
          sni,
          ClassifierEngine.Category.LEGITIMATE);
    }

    if (dstPort == 80 || dstPort == 8080) {
      ProtocolInspect.HttpMetadata http = ProtocolInspect.extractHttpMetadata(payload, off, len);
      if (http != null) {
        Policy p = Policy.decide(prefs, http.host());
        if (!p.permitted()) {
          connBlocked.incrementAndGet();
          return new Decision(
              false,
              p.result(),
              "Layer 3 • HTTP Host",
              "Blocked HTTP Host " + http.host() + " (" + p.detail() + ")",
              http.host(),
              ClassifierEngine.Category.ADVERTISING);
        }
        if (Policy.enabled(prefs, "strict_http_path") && ProtocolInspect.looksLikeAdPath(http.path())) {
          connBlocked.incrementAndGet();
          return new Decision(
              false,
              "Ad",
              "Layer 3 • HTTP Path",
              "Blocked cleartext ad endpoint path " + http.host() + http.path(),
              http.host(),
              ClassifierEngine.Category.ADVERTISING);
        }
      }
    }
    return null;
  }

  static boolean isLocalOrPrivate(byte[] ip) {
    if (ip == null) return false;
    try {
      InetAddress addr = InetAddress.getByAddress(ip);
      return addr.isLoopbackAddress() || addr.isLinkLocalAddress() || addr.isMulticastAddress();
    } catch (Exception e) {
      return false;
    }
  }
}
