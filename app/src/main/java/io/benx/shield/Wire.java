package io.benx.shield;

import static io.benx.shield.Dns.*;

import java.util.*;

/** Bounded RFC 1035 reader. Pointers must point backward within the message. */
final class Wire {
  final byte[] b;
  int pos = 12, ttl = 300, udp = 512;
  boolean opt, soa;
  final Map<String, String> aliases = new HashMap<>();
  final List<String> addresses = new ArrayList<>();

  Wire(byte[] data) {
    b = data;
  }

  static void check(boolean ok) {
    if (!ok) throw new IllegalArgumentException("DNS format");
  }

  int word() {
    check(pos + 2 <= b.length);
    int v = u(b, pos);
    pos += 2;
    return v;
  }

  String name() {
    int p = pos, resume = -1;
    StringBuilder s = new StringBuilder();
    for (int steps = 0; steps < 160; steps++) {
      check(p < b.length);
      int n = b[p++] & 255;
      if (n == 0) {
        pos = resume < 0 ? p : resume;
        return s.toString().toLowerCase(Locale.ROOT);
      }
      if (n >= 192) {
        check(p < b.length);
        int offset = (n & 63) * 256 + (b[p] & 255);
        check(offset >= 12 && offset < p - 1);
        if (resume < 0) resume = p + 1;
        p = offset;
        continue;
      }
      check(n <= 63 && p + n <= b.length);
      if (s.length() > 0) s.append('.');
      for (int i = 0; i < n; i++) {
        int ch = b[p++] & 255;
        check(ch > 32 && ch < 127 && ch != '.');
        s.append((char) ch);
      }
      check(s.length() <= 253);
    }
    throw new IllegalArgumentException();
  }

  void records(int seconds) {
    int an = u(b, 6), ns = u(b, 8), count = an + ns + u(b, 10);
    check(count <= 1024);
    int code = b[3] & 15;
    if ((code != 0 && code != 3) || (b[2] & 2) != 0) ttl = 0;
    for (int i = 0; i < count; i++) {
      String owner = name();
      int type = word(),
          cl = word(),
          at = pos,
          hi = word(),
          lo = word(),
          len = word(),
          end = pos + len;
      check(end <= b.length);
      if (type == 41) {
        check(!opt && i >= an + ns && owner.isEmpty() && (hi & 255) == 0);
        opt = true;
        udp = Math.min(4096, Math.max(512, cl));
        if (hi != 0 || len > 0) ttl = 0;
        while (pos < end) {
          word();
          int size = word();
          pos += size;
          check(pos <= end);
        }
        continue;
      }
      check(cl == 1);
      int life = hi == 0 ? lo : 0;
      if (type == 1 || type == 28) {
        check(len == (type == 1 ? 4 : 16));
        if (i < an) {
          try {
            addresses.add(
                java.net.InetAddress.getByAddress(Arrays.copyOfRange(b, pos, end))
                    .getHostAddress());
          } catch (java.net.UnknownHostException ignored) {
          }
        }
      }
      if (type == 5 || type == 2 || type == 12) {
        String target = name();
        check(pos == end);
        if (type == 5 && i < an) check(aliases.put(owner, normalize(target)) == null);
      }
      if (type == 6) {
        name();
        name();
        check(pos + 20 == end);
        if (i >= an && i < an + ns) {
          soa = true;
          if (u(b, end - 4) == 0) life = Math.min(life, u(b, end - 2));
        }
      }
      ttl = Math.min(ttl, life - seconds);
      if (life > seconds) put(b, at + 2, life - seconds);
      pos = end;
    }
    check(pos == b.length);
    if ((an == 0 || code == 3) && !soa) ttl = 0;
    ttl = Math.max(0, ttl);
  }

  static Wire parse(byte[] b, int seconds) {
    check(b.length >= 17 && u(b, 4) == 1);
    Wire w = new Wire(b);
    w.name();
    w.word();
    check(w.word() == 1);
    w.records(seconds);
    return w;
  }

  List<String> chain(String h) {
    List<String> list = new ArrayList<>();
    while (aliases.containsKey(h)) {
      h = aliases.get(h);
      check(!list.contains(h) && list.size() < 16);
      list.add(h);
    }
    return list;
  }
}
