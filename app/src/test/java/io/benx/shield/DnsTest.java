package io.benx.shield;

import static org.junit.Assert.*;

import java.io.*;
import java.nio.file.*;
import java.util.*;
import org.junit.Test;

public class DnsTest {
  static byte[] query(String domain) throws IOException {
    ByteArrayOutputStream b = new ByteArrayOutputStream();
    b.write(new byte[] {1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0});
    for (String part : domain.split("\\.")) {
      b.write(part.length());
      b.write(part.getBytes());
    }
    b.write(new byte[] {0, 0, 1, 0, 1});
    return b.toByteArray();
  }

  @Test
  public void normalize() {
    assertEquals("xn--bcher-kva.example", Dns.normalize("Bücher.Example."));
    assertThrows(IllegalArgumentException.class, () -> Dns.normalize("bad..test"));
  }

  @Test
  public void bounds() throws Exception {
    byte[] q = query("ads.test");
    for (int i = 0; i < q.length; i++) {
      byte[] part = Arrays.copyOf(q, i);
      assertThrows(IllegalArgumentException.class, () -> new Dns(part));
    }
    q[12] = (byte) 192;
    assertThrows(IllegalArgumentException.class, () -> new Dns(q));
  }

  @Test
  public void fuzz() {
    Random random = new Random(8);
    for (int n = 0; n < 20000; n++) {
      byte[] b = new byte[n % 256];
      random.nextBytes(b);
      Dns.header(b);
      Dns.age(b, 12);
      try {
        new Dns(b);
      } catch (IllegalArgumentException expected) {
      }
    }
  }

  @Test
  public void boundary() {
    assertTrue(Dns.matches(Set.of("ad.test"), "cdn.ad.test"));
    assertFalse(Dns.matches(Set.of("ad.test"), "bad.test"));
    assertTrue(Dns.matches(Set.of("=ad.test"), "ad.test"));
    assertFalse(Dns.matches(Set.of("=ad.test"), "cdn.ad.test"));
  }

  @Test
  public void realList() throws Exception {
    byte[] data = Files.readAllBytes(Path.of("src/main/assets/hosts.txt"));
    Lists.install(data);
    Set<String> old = Lists.base;
    assertTrue(Dns.matches(old, new Dns(query("Ad.Doubleclick.net")).host));
    assertFalse(Dns.matches(old, new Dns(query("www.example.org")).host));
    assertThrows(IOException.class, () -> Lists.install("broken".getBytes()));
    assertSame(old, Lists.base);
  }

  @Test
  public void response() throws Exception {
    Dns d = new Dns(query("ads.test"));
    byte[] r = d.error(3);
    assertTrue(d.valid(r));
    assertEquals(0x8183, Dns.u(r, 2));
    assertEquals(2, d.error(2)[3] & 15);
    r[0]++;
    assertFalse(d.valid(r));
  }

  @Test
  public void threatFormat() throws Exception {
    StringBuilder b = new StringBuilder("[Adblock Plus]\n");
    for (int i = 0; i < 20000; i++) b.append("||d" + i + ".test^\n");
    assertEquals(20000, Threats.parse(b.toString().getBytes()).size());
    assertThrows(
        IOException.class, () -> Threats.parse(b.append("@@||allow.test^").toString().getBytes()));
  }

  @Test
  public void ttl() throws Exception {
    Dns d = new Dns(query("safe.test"));
    ByteArrayOutputStream b = new ByteArrayOutputStream();
    b.write(d.error(0));
    b.write(new byte[] {-64, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4});
    byte[] r = b.toByteArray();
    r[7] = 1;
    assertEquals(40, Dns.age(r, 20));
    assertEquals(0, Dns.age(r, 40));
  }

  @Test
  public void bothFamilies() throws Exception {
    for (int h : new int[] {20, 40}) {
      byte[] raw = new byte[h + 8];
      raw[h + 1] = 53;
      raw[h - 1] = 1;
      raw[h == 20 ? 15 : 23] = 2;
      byte[] p = Dns.reply(raw, h, query("good.test"));
      assertEquals(h, Dns.header(p));
      assertEquals(2, p[h - 1]);
      assertEquals(65535, Dns.sum(p, h == 20 ? 12 : 8, p.length, 17 + p.length - h));
      if (h == 20) assertEquals(65535, Dns.sum(p, 0, h, 0));
      p[h + 5]++;
      assertEquals(-1, Dns.header(p));
    }
  }

  @Test
  public void truncatedRetriesOnTlsTcp() throws Exception {
    Dns d = new Dns(query("safe.test"));
    byte[] partial = d.error(0);
    partial[2] |= 2;
    byte[] complete = d.error(0);
    assertSame(complete, Resolver.exchange(d, false, () -> partial, () -> complete));
    assertThrows(
        IOException.class, () -> Resolver.exchange(d, false, () -> partial, () -> partial));
  }

  @Test
  public void unavailableResolver() throws Exception {
    Dns d = new Dns(query("safe.test"));
    Resolver.Transport fail =
        () -> {
          throw new IOException();
        };
    assertThrows(IOException.class, () -> Resolver.exchange(d, true, fail, fail));
    assertArrayEquals(d.error(3), Resolver.exchange(d, false, fail, () -> d.error(3)));
  }
}
