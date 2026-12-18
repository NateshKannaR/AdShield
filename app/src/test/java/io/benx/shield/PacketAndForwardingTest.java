package io.benx.shield;

import static org.junit.Assert.*;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import org.junit.Test;

public class PacketAndForwardingTest {
  @Test
  public void ipv4AndIpv6BuildParseChecksums() {
    byte[] src4 = {10, 0, 0, 2};
    byte[] dst4 = {93, (byte) 184, (byte) 216, 34};
    byte[] payload = "HELLO".getBytes(StandardCharsets.US_ASCII);

    byte[] tcp4 =
        IpPacket.buildTcp(4, src4, 51234, dst4, 443, 1000, 2000, 0x02, 32768, 1360, payload, 0, payload.length);
    IpPacket p4 = IpPacket.parse(tcp4, tcp4.length, null);
    assertNotNull(p4);
    assertEquals(4, p4.version);
    assertEquals(IpPacket.PROTO_TCP, p4.protocol);
    assertEquals(51234, p4.srcPort);
    assertEquals(443, p4.dstPort);
    assertEquals(1360, p4.tcpMss);
    assertArrayEquals(payload, p4.payloadCopy());

    // Corrupting checksum causes rejection
    tcp4[tcp4.length - 1] ^= 1;
    assertNull(IpPacket.parse(tcp4, tcp4.length, null));

    byte[] src6 = {(byte) 0xfd, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    byte[] dst6 = {(byte) 0xfd, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    byte[] udp6 = IpPacket.buildUdp(6, src6, 40000, dst6, 53, payload, 0, payload.length);
    IpPacket p6 = IpPacket.parse(udp6, udp6.length, null);
    assertNotNull(p6);
    assertEquals(6, p6.version);
    assertEquals(IpPacket.PROTO_UDP, p6.protocol);
    assertArrayEquals(payload, p6.payloadCopy());
  }

  @Test
  public void ipv4FragmentReassemblyOutOfOrder() {
    byte[] src4 = {(byte) 192, 0, 2, 1};
    byte[] dst4 = {93, (byte) 184, (byte) 216, 34};
    byte[] data = new byte[32];
    Arrays.fill(data, (byte) 0x41);
    byte[] full = IpPacket.buildUdp(4, src4, 12345, dst4, 8080, data, 0, data.length);
    int payloadLen = full.length - 20; // 40 bytes (8 UDP + 32 data)

    // Split into 2 IPv4 fragments: [0..16) with MF=1, and [16..40) with MF=0, delivered out of order
    byte[] frag1 = new byte[20 + 16];
    System.arraycopy(full, 0, frag1, 0, 20);
    System.arraycopy(full, 20, frag1, 20, 16);
    IpPacket.put16(frag1, 2, frag1.length);
    IpPacket.put16(frag1, 4, 0x7788);
    IpPacket.put16(frag1, 6, 0x2000); // MF=1, off=0
    IpPacket.put16(frag1, 10, 0);
    IpPacket.put16(frag1, 10, 0xFFFF - IpPacket.sum(frag1, 0, 20, 0));

    byte[] frag2 = new byte[20 + (payloadLen - 16)];
    System.arraycopy(full, 0, frag2, 0, 20);
    System.arraycopy(full, 36, frag2, 20, payloadLen - 16);
    IpPacket.put16(frag2, 2, frag2.length);
    IpPacket.put16(frag2, 4, 0x7788);
    IpPacket.put16(frag2, 6, 2); // MF=0, off = 2 * 8 = 16
    IpPacket.put16(frag2, 10, 0);
    IpPacket.put16(frag2, 10, 0xFFFF - IpPacket.sum(frag2, 0, 20, 0));

    IpPacket.FragmentAssembler asm = new IpPacket.FragmentAssembler();
    assertNull(IpPacket.parse(frag2, frag2.length, asm));
    assertEquals(1, asm.pendingCount());
    IpPacket reassembled = IpPacket.parse(frag1, frag1.length, asm);
    assertNotNull(reassembled);
    assertEquals(0, asm.pendingCount());
    assertArrayEquals(data, reassembled.payloadCopy());
  }

  @Test
  public void tlsSniAndHttpExtraction() {
    byte[] hello = ValidationSuite.buildTlsClientHello("ads.unity3d.com");
    assertEquals("ads.unity3d.com", ProtocolInspect.extractTlsSni(hello, 0, hello.length));

    byte[] http =
        "GET /pagead/ads?id=1 HTTP/1.1\r\nHost: pagead2.googlesyndication.com\r\nUser-Agent: x\r\n\r\n"
            .getBytes(StandardCharsets.US_ASCII);
    ProtocolInspect.HttpMetadata meta = ProtocolInspect.extractHttpMetadata(http, 0, http.length);
    assertNotNull(meta);
    assertEquals("pagead2.googlesyndication.com", meta.host());
    assertTrue(ProtocolInspect.looksLikeAdPath(meta.path()));
  }

  @Test
  public void ipRulesAndSharedHostingConservatism() {
    DnsIpMap.IpRule allow = DnsIpMap.parseRule("198.51.100.0/24", true);
    assertTrue(allow.matches(new byte[] {(byte) 198, 51, 100, 77}));
    assertFalse(allow.matches(new byte[] {(byte) 198, 51, 101, 77}));

    DnsIpMap map = new DnsIpMap();
    map.record("cdn.example.org", List.of("203.0.113.5"), true, "Allowed", 300);
    map.record("ads.example.org", List.of("203.0.113.5"), false, "Ad", 300);
    assertEquals(
        DnsIpMap.Disposition.SHARED_CDN_CONSERVATIVE_ALLOW,
        map.lookup("203.0.113.5", System.currentTimeMillis()).disposition());
    assertEquals(
        DnsIpMap.Disposition.UNKNOWN,
        map.lookup("203.0.113.99", System.currentTimeMillis()).disposition());
  }

  @Test
  public void layer3FilteringRespectsPauseAndSafePayWindow() {
    DnsIpMap map = new DnsIpMap();
    map.record("ads.unity3d.com", List.of("198.51.100.44"), false, "Ad", 300);
    byte[] adIp = {(byte) 198, 51, 100, 44};
    byte[] hello = ValidationSuite.buildTlsClientHello("pagead2.googlesyndication.com");

    ConnectionPolicy.pauseUntilOverrideForTest = 0;
    try {
      // Active: dedicated ad IP and ad TLS SNI are blocked
      assertFalse(
          ConnectionPolicy.evaluateFlowStart(
                  null, null, "wifi", adIp, "198.51.100.44", 443, IpPacket.PROTO_TCP, map, List.of())
              .permitted());
      ConnectionPolicy.Decision sniDecision =
          ConnectionPolicy.evaluatePayloadMetadata(null, hello, 0, hello.length, 443);
      assertNotNull(sniDecision);
      assertFalse(sniDecision.permitted());

      // Paused / Safe Pay window: Layer 3 ad/SNI blocks are bypassed safely
      ConnectionPolicy.pauseUntilOverrideForTest = 1;
      ConnectionPolicy.Decision pausedFlow =
          ConnectionPolicy.evaluateFlowStart(
                  null, null, "wifi", adIp, "198.51.100.44", 443, IpPacket.PROTO_TCP, map, List.of());
      assertTrue(pausedFlow.permitted());
      assertEquals("Layer 3 • Paused", pausedFlow.layer());
      assertNull(ConnectionPolicy.evaluatePayloadMetadata(null, hello, 0, hello.length, 443));
    } finally {
      ConnectionPolicy.pauseUntilOverrideForTest = 0;
    }
  }
}
