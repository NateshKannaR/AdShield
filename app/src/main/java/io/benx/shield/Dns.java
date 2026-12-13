package io.benx.shield;

import java.net.IDN;
import java.nio.charset.StandardCharsets;
import java.util.*;

final class Dns {
  static int u(byte[] b, int p) {
    return (b[p] & 255) * 256 + (b[p + 1] & 255);
  }

  static void put(byte[] b, int p, int n) {
    b[p] = (byte) (n >> 8);
    b[p + 1] = (byte) n;
  }

  static String normalize(String s) {
    s = s.trim().toLowerCase(Locale.ROOT);
    if (s.endsWith(".")) s = s.substring(0, s.length() - 1);
    if (!s.contains("_")) s = IDN.toASCII(s, IDN.USE_STD3_ASCII_RULES);
    if (s.length() > 253 || s.isEmpty()) throw new IllegalArgumentException();
    for (String l : s.split("\\.", -1))
      if (!l.matches("[a-z0-9_][a-z0-9_-]{0,62}") || l.endsWith("-"))
        throw new IllegalArgumentException();
    return s;
  }

  static boolean matches(Set<String> rules, String host) {
    if (rules.contains("=" + host)) return true;
    while (true) {
      if (rules.contains(host)) return true;
      int i = host.indexOf('.');
      if (i < 0) return false;
      host = host.substring(i + 1);
    }
  }

  final byte[] q;
  final String host;
  final int end;

  Dns(byte[] query) {
    q = query;
    if (q.length < 17
        || q.length > 4096
        || (u(q, 2) & 0xf800) != 0
        || u(q, 4) != 1
        || u(q, 6) != 0
        || u(q, 8) != 0) throw new IllegalArgumentException();
    int p = 12;
    StringJoiner name = new StringJoiner(".");
    while (p < q.length && q[p] != 0) {
      int n = q[p++] & 255;
      if (n > 63 || p + n > q.length) throw new IllegalArgumentException();
      String label = new String(q, p, n, StandardCharsets.US_ASCII);
      if (!label.matches("[a-zA-Z0-9_-]+")) throw new IllegalArgumentException();
      name.add(label);
      p += n;
    }
    end = p + 5;
    if (end > q.length || u(q, p + 3) != 1) throw new IllegalArgumentException();
    host = normalize(name.toString());
  }

  byte[] error(int code) {
    byte[] r = Arrays.copyOf(q, end);
    put(r, 2, 0x8080 | (u(q, 2) & 0x110) | code);
    put(r, 10, 0);
    return r;
  }

  boolean sameQuestion(byte[] r) {
    for (int i = 12; i < end; i++) if (q[i] != r[i]) return false;
    return true;
  }

  boolean valid(byte[] r) {
    return r.length >= end
        && u(q, 0) == u(r, 0)
        && (r[2] & 128) != 0
        && u(r, 4) == 1
        && sameQuestion(r);
  }

  // Cache only simple positive answers. Age every RR before reuse.
  static int age(byte[] r, int seconds) {
    try {
      if ((u(r, 2) & 0x20f) != 0 || u(r, 6) == 0 || u(r, 8) + u(r, 10) != 0) return 0;
      int p = 12, min = 300;
      for (int i = 0; i <= u(r, 6); i++) {
        while (true) {
          int n = r[p++] & 255;
          if (n == 0) break;
          if (n >= 192) {
            p++;
            break;
          }
          if (n > 63) return 0;
          p += n;
        }
        p += 4;
        if (i == 0) continue;
        if (u(r, p) != 0) return 0;
        int ttl = u(r, p + 2) - seconds;
        if (ttl <= 0) return 0;
        min = Math.min(min, ttl);
        put(r, p + 2, ttl);
        p += 6 + u(r, p + 4);
      }
      return p == r.length ? min : 0;
    } catch (IndexOutOfBoundsException e) {
      return 0;
    }
  }

  static int sum(byte[] b, int start, int end, int s) {
    for (int i = start; i < end; i += 2)
      s += ((b[i] & 255) << 8) + (i + 1 < end ? b[i + 1] & 255 : 0);
    while (s > 65535) s = (s & 65535) + (s >>> 16);
    return s;
  }

  static int header(byte[] b) {
    if (b.length < 28) return -1;
    int h;
    if (b[0] == 0x45 && b[9] == 17 && (u(b, 6) & 0x3fff) == 0 && u(b, 2) == b.length) h = 20;
    else if ((b[0] & 240) == 96 && b.length >= 48 && b[6] == 17 && u(b, 4) == b.length - 40) h = 40;
    else return -1;
    return u(b, h + 2) == 53 && u(b, h + 4) == b.length - h ? h : -1;
  }

  static byte[] reply(byte[] b, int h, byte[] data) {
    int len = 8 + data.length, a = h == 20 ? 4 : 16, start = h - 2 * a;
    byte[] r = new byte[h + len];
    r[0] = (byte) (h == 20 ? 0x45 : 0x60);
    System.arraycopy(b, start + a, r, start, a);
    System.arraycopy(b, start, r, start + a, a);
    if (h == 20) {
      put(r, 2, r.length);
      r[8] = 64;
      r[9] = 17;
      put(r, 10, 65535 - sum(r, 0, h, 0));
    } else {
      put(r, 4, len);
      r[6] = 17;
      r[7] = 64;
    }
    put(r, h, 53);
    put(r, h + 2, u(b, h));
    put(r, h + 4, len);
    System.arraycopy(data, 0, r, h + 8, data.length);
    int c = 65535 - sum(r, start, r.length, len + 17);
    put(r, h + 6, c == 0 ? 65535 : c);
    return r;
  }
}
