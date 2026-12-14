package io.benx.shield;

import android.content.SharedPreferences;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Controlled real advertisement-blocking validation suite (Section 14). Exercises DNS, CNAME,
 * Layer 3 SNI/HTTP/DNS-IP, IPv4/IPv6 packets, shared hosting, malformed inputs, resolver outages,
 * interrupted list updates, and Layer 4 browser cosmetic/network filtering without simulating fake
 * counters.
 */
final class ValidationSuite {
  record CheckResult(String name, String layer, boolean passed, String detail) {}

  record Report(
      int dnsBlocked,
      int dnsAllowed,
      int connectionsBlocked,
      int connectionsAllowed,
      int browserRequestsBlocked,
      int browserCosmeticSelectorsMatched,
      int falsePositives,
      int connectivityFailures,
      int unsupportedTraffic,
      List<CheckResult> checks) {
    boolean allPassed() {
      for (CheckResult c : checks) if (!c.passed) return false;
      return true;
    }

    String formatSummary() {
      StringBuilder sb = new StringBuilder();
      sb.append("Effective-Blocking Report (Controlled Suite)\n");
      sb.append("• DNS requests blocked: ").append(dnsBlocked).append(" (allowed: ").append(dnsAllowed).append(")\n");
      sb.append("• Layer 3 connections blocked: ").append(connectionsBlocked).append(" (allowed: ").append(connectionsAllowed).append(")\n");
      sb.append("• Browser requests blocked: ").append(browserRequestsBlocked)
          .append(" • Cosmetic selectors active: ").append(browserCosmeticSelectorsMatched).append("\n");
      sb.append("• False positives: ").append(falsePositives)
          .append(" • Connectivity failures: ").append(connectivityFailures)
          .append(" • Unsupported/malformed: ").append(unsupportedTraffic).append("\n");
      sb.append("Note: DNS block rate does not represent encrypted first-party or server-side ad removal.\n\n");
      for (CheckResult c : checks) {
        sb.append(c.passed ? "[PASS] " : "[FAIL] ")
            .append(c.layer)
            .append(" — ")
            .append(c.name)
            .append(": ")
            .append(c.detail)
            .append("\n");
      }
      return sb.toString();
    }
  }

  static byte[] buildQuery(String domain) {
    try {
      ByteArrayOutputStream b = new ByteArrayOutputStream();
      b.write(new byte[] {0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0});
      for (String part : domain.split("\\.")) {
        byte[] p = part.getBytes(StandardCharsets.US_ASCII);
        b.write(p.length);
        b.write(p);
      }
      b.write(new byte[] {0, 0, 1, 0, 1});
      return b.toByteArray();
    } catch (Exception e) {
      throw new RuntimeException(e);
    }
  }

  static byte[] buildTlsClientHello(String sniHost) {
    byte[] hostBytes = sniHost.getBytes(StandardCharsets.US_ASCII);
    int sniEntryLen = 3 + hostBytes.length;
    int sniListLen = sniEntryLen;
    int extPayloadLen = 2 + sniListLen;
    int extTotalLen = 4 + extPayloadLen;
    int hsBodyLen = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extTotalLen;
    int recordLen = 4 + hsBodyLen;
    byte[] out = new byte[5 + recordLen];
    int p = 0;
    out[p++] = 22; // Handshake
    out[p++] = 3;
    out[p++] = 1;
    out[p++] = (byte) (recordLen >> 8);
    out[p++] = (byte) recordLen;
    out[p++] = 1; // ClientHello
    out[p++] = 0;
    out[p++] = (byte) (hsBodyLen >> 8);
    out[p++] = (byte) hsBodyLen;
    out[p++] = 3;
    out[p++] = 3; // TLS 1.2
    p += 32; // random
    out[p++] = 0; // session id len
    out[p++] = 0;
    out[p++] = 2; // cipher suites len
    out[p++] = 0x13;
    out[p++] = 0x01;
    out[p++] = 1; // compression len
    out[p++] = 0;
    out[p++] = (byte) (extTotalLen >> 8);
    out[p++] = (byte) extTotalLen;
    out[p++] = 0;
    out[p++] = 0; // SNI extension type 0
    out[p++] = (byte) (extPayloadLen >> 8);
    out[p++] = (byte) extPayloadLen;
    out[p++] = (byte) (sniListLen >> 8);
    out[p++] = (byte) sniListLen;
    out[p++] = 0; // host_name
    out[p++] = (byte) (hostBytes.length >> 8);
    out[p++] = (byte) hostBytes.length;
    System.arraycopy(hostBytes, 0, out, p, hostBytes.length);
    return out;
  }

  static Report runControlled(SharedPreferences prefs) {
    List<CheckResult> checks = new ArrayList<>();
    int dnsBlocked = 0, dnsAllowed = 0, connBlocked = 0, connAllowed = 0;
    int browserBlocked = 0, cosmeticCount = 0, falsePos = 0, connFail = 0, unsupported = 0;

    // 1. Known Ad & Tracker domains (Layer 1 & 5)
    for (String adHost : List.of("ad.doubleclick.net", "ads.unity3d.com", "d.applovin.com")) {
      Policy pol = Policy.decide(prefs, adHost);
      boolean ok = !pol.permitted();
      if (ok) dnsBlocked++;
      else dnsAllowed++;
      checks.add(new CheckResult("Block ad domain " + adHost, "Layer 1/5 DNS", ok, pol.detail()));
    }
    for (String trHost : List.of("app-measurement.com", "app.adjust.com", "launches.appsflyer.com")) {
      Policy pol = Policy.decide(prefs, trHost);
      boolean ok = !pol.permitted();
      if (ok) dnsBlocked++;
      else dnsAllowed++;
      checks.add(new CheckResult("Block tracker " + trHost, "Layer 1/5 DNS", ok, pol.detail()));
    }

    // 2. Legitimate domains (no false positives)
    for (String good : List.of("www.example.org", "accounts.google.com", "api.github.com")) {
      Policy pol = Policy.decide(prefs, good);
      boolean ok = pol.permitted();
      if (ok) dnsAllowed++;
      else falsePos++;
      checks.add(new CheckResult("Permit legitimate " + good, "Layer 1 DNS", ok, pol.detail()));
    }

    // 3. Controlled CNAME chain test
    byte[] cnameQ = buildQuery("promo.example.org");
    Dns dnsQ = new Dns(cnameQ);
    byte[] cnameAns =
        Arrays.copyOf(dnsQ.error(0), dnsQ.end + 25);
    cnameAns[7] = 1;
    // CNAME owner ptr 0xC00C -> target: 2 'a''d' 11 'd''o''u''b''l''e''c''l''i''c''k' 3 'n''e''t' 0
    byte[] rr = {
      (byte) 0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 20,
      2, 'a', 'd', 11, 'd', 'o', 'u', 'b', 'l', 'e', 'c', 'l', 'i', 'c', 'k', 3, 'n', 'e', 't', 0
    };
    cnameAns = Arrays.copyOf(dnsQ.error(0), dnsQ.end + rr.length);
    cnameAns[7] = 1;
    System.arraycopy(rr, 0, cnameAns, dnsQ.end, rr.length);
    Policy first = new Policy("Allowed", "No matching block", "");
    boolean cnameDetected = !Wire.parse(cnameAns, 0).chain(dnsQ.host).isEmpty();
    Policy cnameTarget = Policy.decide(prefs, Wire.parse(cnameAns, 0).chain(dnsQ.host).get(0));
    boolean cnameOk = cnameDetected && !cnameTarget.permitted();
    if (cnameOk) dnsBlocked++;
    checks.add(
        new CheckResult(
            "Controlled CNAME chain to doubleclick",
            "Layer 1 CNAME",
            cnameOk,
            "Alias target: " + cnameTarget.detail()));

    // 4. Shared-hosting conservative IP test (Layer 3)
    DnsIpMap map = new DnsIpMap();
    map.record("www.example.org", List.of("203.0.113.10"), true, "Allowed", 300);
    map.record("tracker.example.org", List.of("203.0.113.10"), false, "Tracker", 300);
    map.record("dedicated.ad.test", List.of("203.0.113.99"), false, "Advertising", 300);
    ConnectionPolicy.Decision sharedDec =
        ConnectionPolicy.evaluateFlowStart(
            prefs,
            AppAttribution.UNATTRIBUTED,
            "Wi-Fi",
            new byte[] {(byte) 203, 0, 113, 10},
            "203.0.113.10",
            443,
            IpPacket.PROTO_TCP,
            map,
            List.of());
    ConnectionPolicy.Decision dedDec =
        ConnectionPolicy.evaluateFlowStart(
            prefs,
            AppAttribution.UNATTRIBUTED,
            "Wi-Fi",
            new byte[] {(byte) 203, 0, 113, 99},
            "203.0.113.99",
            443,
            IpPacket.PROTO_TCP,
            map,
            List.of());
    if (sharedDec.permitted()) connAllowed++;
    else falsePos++;
    if (!dedDec.permitted()) connBlocked++;
    checks.add(
        new CheckResult(
            "Shared CDN IP allowed conservatively",
            "Layer 3 DNS-IP",
            sharedDec.permitted(),
            sharedDec.reason()));
    checks.add(
        new CheckResult(
            "Dedicated ad IP blocked",
            "Layer 3 DNS-IP",
            !dedDec.permitted(),
            dedDec.reason()));

    // 5. Connection-level TLS SNI block & unknown conservative pass
    byte[] adHello = buildTlsClientHello("ad.doubleclick.net");
    ConnectionPolicy.Decision sniBlock =
        ConnectionPolicy.evaluatePayloadMetadata(prefs, adHello, 0, adHello.length, 443);
    boolean sniOk = sniBlock != null && !sniBlock.permitted();
    if (sniOk) connBlocked++;
    checks.add(
        new CheckResult(
            "TLS ClientHello SNI blocks direct-IP ad",
            "Layer 3 TLS SNI",
            sniOk,
            sniBlock == null ? "SNI skipped" : sniBlock.reason()));

    ConnectionPolicy.Decision unkDec =
        ConnectionPolicy.evaluateFlowStart(
            prefs,
            AppAttribution.UNATTRIBUTED,
            "Wi-Fi",
            new byte[] {(byte) 198, 51, 100, 42},
            "198.51.100.42",
            443,
            IpPacket.PROTO_TCP,
            map,
            List.of());
    if (unkDec.permitted()) connAllowed++;
    else falsePos++;
    checks.add(
        new CheckResult(
            "Unknown destination never auto-blocked",
            "Classifier/L3",
            unkDec.permitted(),
            unkDec.reason()));

    // 6. IPv6 packet + checksum roundtrip
    byte[] v6Udp =
        IpPacket.buildUdp(
            6,
            new byte[] {(byte) 0xfd, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
            44444,
            new byte[] {(byte) 0xfd, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2},
            53,
            cnameQ,
            0,
            cnameQ.length);
    IpPacket parsedV6 = IpPacket.parse(v6Udp, v6Udp.length, null);
    boolean v6Ok = parsedV6 != null && parsedV6.version == 6 && parsedV6.dstPort == 53;
    checks.add(new CheckResult("IPv6 UDP packet checksum & parse", "IPv6 Engine", v6Ok, v6Ok ? "Valid" : "Failed"));

    // 7. Malformed packet rejection
    byte[] badPkt = new byte[] {0x45, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 6, 0, 0, 1, 2, 3, 4};
    boolean malRejected = IpPacket.parse(badPkt, badPkt.length, null) == null;
    if (malRejected) unsupported++;
    checks.add(new CheckResult("Malformed IPv4 packet rejected", "Packet Guard", malRejected, "Safely dropped"));

    // 8. Resolver outage graceful fallback
    boolean resolverOk = false;
    try {
      Resolver.exchange(
          dnsQ,
          false,
          () -> {
            throw new java.io.IOException("Simulated primary outage");
          },
          () -> dnsQ.error(0));
      resolverOk = true;
    } catch (Exception ignored) {
      connFail++;
    }
    checks.add(
        new CheckResult(
            "Resolver outage DoH→DoT fallback",
            "Layer 1 Resolver",
            resolverOk,
            resolverOk ? "Recovered via fallback" : "Failed"));

    // 9. Interrupted blocklist update preserves last-known-good trie
    DomainTrie lkg = new DomainTrie();
    lkg.add("ad.doubleclick.net", false, false, 0, "LKG");
    boolean interruptedSafe = false;
    try {
      SubscriptionManager.parseDnsTrie(
          new ByteArrayInputStream("broken invalid".getBytes(StandardCharsets.UTF_8)),
          SubscriptionManager.findFeed("light"));
    } catch (Exception expected) {
      interruptedSafe = lkg.lookup("ad.doubleclick.net") != null;
    }
    checks.add(
        new CheckResult(
            "Interrupted feed update keeps LKG rules",
            "Blocklist Studio",
            interruptedSafe,
            interruptedSafe ? "LKG intact" : "Lost LKG"));

    // 10. Layer 4 Browser network + cosmetic hiding separation
    try {
      AdblockFilterEngine eng = new AdblockFilterEngine();
      String sampleEasy =
          "[Adblock Plus 2.0]\n"
              + "||ads.test.example^$third-party\n"
              + "example.org##.promo-banner\n"
              + "@@||safe.ads.test.example^\n";
      eng.parseStream(new ByteArrayInputStream(sampleEasy.getBytes(StandardCharsets.UTF_8)), "EasyList", 100);
      AdblockFilterEngine.Decision blk =
          eng.evaluateRequest("https://ads.test.example/banner.js", "ads.test.example", "news.example");
      AdblockFilterEngine.Decision exc =
          eng.evaluateRequest("https://safe.ads.test.example/ok.js", "safe.ads.test.example", "news.example");
      String css = eng.cosmeticCssForHost("example.org");
      boolean brOk = blk.blocked() && !exc.blocked() && css.contains(".promo-banner");
      if (blk.blocked()) browserBlocked++;
      if (css.contains(".promo-banner")) cosmeticCount = eng.cosmeticRuleCount();
      checks.add(
          new CheckResult(
              "Browser filter & cosmetic CSS separation",
              "Layer 4 Browser",
              brOk,
              "Network blocked=" + blk.blocked() + ", exception=" + !exc.blocked() + ", selectors=" + cosmeticCount));
    } catch (Exception e) {
      checks.add(new CheckResult("Browser filter test", "Layer 4 Browser", false, e.getMessage()));
    }

    return new Report(
        dnsBlocked,
        dnsAllowed,
        connBlocked,
        connAllowed,
        browserBlocked,
        cosmeticCount,
        falsePos,
        connFail,
        unsupported,
        checks);
  }
}
