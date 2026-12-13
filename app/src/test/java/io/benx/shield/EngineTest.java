package io.benx.shield;

import static io.benx.shield.Dns.*;
import static org.junit.Assert.*;

import java.io.*;
import java.util.*;
import org.junit.Test;

public class EngineTest {
  static byte[] join(byte[] a, byte... b) {
    byte[] r = Arrays.copyOf(a, a.length + b.length);
    System.arraycopy(b, 0, r, a.length, b.length);
    return r;
  }

  @Test
  public void edns() throws Exception {
    byte[] q =
        join(DnsTest.query("test.example"), new byte[] {0, 0, 41, 4, -48, 0, 0, -128, 0, 0, 0});
    q[11] = 1;
    Dns d = new Dns(q);
    assertEquals(1232, d.udp);
    assertEquals(2, d.fit(new byte[1233])[2] & 2);
    q[q.length - 1] = 4;
    assertThrows(IllegalArgumentException.class, () -> new Dns(q));
  }

  @Test
  public void compression() throws Exception {
    Dns d = new Dns(DnsTest.query("www.example"));
    byte[] a =
        join(
            d.error(0),
            new byte[] {-64, 12, 0, 5, 0, 1, 0, 0, 0, 40, 0, 6, 3, 97, 100, 115, -64, 16});
    a[7] = 1;
    assertTrue(d.valid(a));
    assertEquals(List.of("ads.example"), Wire.parse(a, 0).chain(d.host));
    a[a.length - 1] = (byte) (a.length - 2);
    assertFalse(d.valid(a));
  }

  @Test
  public void negative() throws Exception {
    Dns d = new Dns(DnsTest.query("missing.test"));
    byte[] a =
        join(d.error(3), new byte[] {-64, 12, 0, 6, 0, 1, 0, 0, 0, 120, 0, 24, -64, 12, -64, 12});
    a = join(a, new byte[20]);
    a[9] = 1;
    a[a.length - 1] = 30;
    assertTrue(d.valid(a));
    assertEquals(10, Dns.age(a, 20));
    assertEquals(0, Dns.age(a, 10));
  }

  static byte[] client(int h, int seq, int ack, int flags, byte[] data) {
    byte[] seed = new byte[h + 8];
    seed[h + 1] = 53;
    return TcpDns.segment(seed, h, seq, ack, flags, data);
  }

  @Test
  public void splitTcpBothFamilies() throws Exception {
    for (int h : new int[] {20, 40}) {
      TcpDns tcp = new TcpDns();
      List<byte[]> sent = new ArrayList<>();
      TcpDns.Dispatch run = (d, respond) -> respond.accept(d.error(3));
      assertTrue(tcp.receive(client(h, 10, 0, 2, new byte[0]), 1, sent::add, run));
      int ack = TcpDns.number(sent.get(0), h + 4) + 1;
      byte[] frame = join(new byte[2], DnsTest.query("ads.example"));
      put(frame, 0, frame.length - 2);
      assertTrue(tcp.receive(client(h, 11, ack, 16, Arrays.copyOf(frame, 5)), 2, sent::add, run));
      byte[] part = client(h, 16, ack, 24, Arrays.copyOfRange(frame, 5, frame.length));
      assertTrue(tcp.receive(part, 3, sent::add, run));
      byte[] r = sent.get(sent.size() - 1);
      assertEquals(3, r[h + 25] & 15);
      assertEquals(65535, sum(r, h == 20 ? 12 : 8, r.length, r.length - h + 6));
      assertTrue(tcp.flows.isEmpty());
      int finAck = TcpDns.number(r, h + 4) + r.length - h - 20 + 1;
      assertTrue(
          tcp.receive(client(h, 11 + frame.length, finAck, 17, new byte[0]), 4, sent::add, run));
      assertEquals(16, sent.get(sent.size() - 1)[h + 13]);
      part[h + 16]++;
      assertFalse(tcp.receive(part, 4, sent::add, run));
    }
  }

  @Test
  public void rejectUntrustedEndpoint() {
    for (String s : List.of("http://dns.test/query", "https://x@y/path", "https://x/path?token=1"))
      assertThrows(IllegalArgumentException.class, () -> Provider.custom(s));
  }

  @Test
  public void malformedCorpus() {
    Random random = new Random(3);
    TcpDns tcp = new TcpDns();
    for (int n = 0; n < 5000; n++) {
      byte[] b = new byte[80];
      random.nextBytes(b);
      put(b, 4, 1);
      b[12] = 0;
      age(b, 0);
      assertFalse(tcp.receive(b, n, r -> fail(), (q, send) -> fail()));
    }
  }

  @Test
  public void imports() {
    assertEquals(
        Set.of("ads.test", "other.test"),
        Imports.parse("||ads.test^\n0.0.0.0 ads.test\nother.test".getBytes()));
    for (String s :
        List.of(
            "||ads.test^$script",
            "@@||test.net^",
            "https://example.org",
            "0.0.0.0 bad..test",
            "*.com",
            "! only comment"))
      assertThrows(IllegalArgumentException.class, () -> Imports.parse(s.getBytes()));
    assertThrows(IllegalArgumentException.class, () -> Imports.parse(new byte[262145]));
  }

  @Test
  public void tlsErrorsFailClosed() throws Exception {
    Dns d = new Dns(DnsTest.query("example.org"));
    Resolver.Transport tls =
        () -> {
          throw new javax.net.ssl.SSLHandshakeException("test");
        };
    assertThrows(
        javax.net.ssl.SSLHandshakeException.class, () -> Resolver.exchange(d, false, tls, tls));
  }

  @Test
  public void udpIntegrity() throws Exception {
    for (int h : new int[] {20, 40}) {
      byte[] raw = new byte[h + 8];
      raw[h + 1] = 53;
      byte[] packet = reply(raw, h, DnsTest.query("www.example.org"));
      assertEquals(h, header(packet));
      packet[packet.length - 1] ^= 1;
      assertEquals(-1, header(packet));
    }
  }

  @Test
  public void capacityAndExpiry() {
    TcpDns tcp = new TcpDns();
    for (int i = 0; i <= 65; i++) {
      byte[] seed = new byte[28];
      put(seed, 20, 53);
      put(seed, 14, i);
      byte[] syn = TcpDns.segment(seed, 20, 10, 0, 2, new byte[0]);
      assertEquals(
          i != 64,
          tcp.receive(syn, i == 65 ? 16000 : 0, r -> assertEquals(18, r[33]), (d, s) -> fail()));
    }
    assertEquals(1, tcp.flows.size());
  }
}
