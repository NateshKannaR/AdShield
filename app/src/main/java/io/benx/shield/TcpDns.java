package io.benx.shield;

import static io.benx.shield.Dns.*;

import java.io.ByteArrayOutputStream;
import java.security.SecureRandom;
import java.util.*;
import java.util.function.Consumer;

/** Short-lived, one-query DNS connections on the local TUN only. */
final class TcpDns {
  interface Dispatch {
    void query(Dns query, Consumer<byte[]> respond);
  }

  static final class Flow {
    int next, seq;
    long seen;
    boolean dispatched;
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
  }

  // Keep only sequence numbers after the server FIN so client closes are acknowledged.
  record Closing(int sequence, int expected, long time) {}

  final LinkedHashMap<String, Closing> closing = new LinkedHashMap<>();
  final Map<String, Flow> flows = new HashMap<>();
  final SecureRandom random = new SecureRandom();

  static int number(byte[] b, int p) {
    return u(b, p) << 16 | u(b, p + 2);
  }

  static void number(byte[] b, int p, int v) {
    put(b, p, v >>> 16);
    put(b, p + 2, v);
  }

  static byte[] segment(byte[] b, int h, int seq, int ack, int flags, byte[] data) {
    int len = 20 + data.length;
    byte[] r = reply(b, h, new byte[len - 8]);
    Arrays.fill(r, h + 4, r.length, (byte) 0);
    if (h == 20) {
      r[9] = 6;
      put(r, 10, 0);
      put(r, 10, 65535 - sum(r, 0, h, 0));
    } else r[6] = 6;
    number(r, h + 4, seq);
    number(r, h + 8, ack);
    r[h + 12] = 80;
    r[h + 13] = (byte) flags;
    put(r, h + 14, 8192);
    System.arraycopy(data, 0, r, h + 20, data.length);
    put(r, h + 16, 65535 - sum(r, h == 20 ? 12 : 8, r.length, len + 6));
    return r;
  }

  synchronized boolean receive(byte[] b, long now, Consumer<byte[]> send, Dispatch dispatch) {
    if (b.length < 40) return false;
    int h = b[0] == 69 ? 20 : 40;
    if (h == 20
        ? (b[9] != 6 || u(b, 2) != b.length || (u(b, 6) & 16383) != 0 || sum(b, 0, 20, 0) != 65535)
        : ((b[0] & 240) != 96 || b.length < 60 || b[6] != 6 || u(b, 4) != b.length - 40))
      return false;
    int start = h == 20 ? 12 : 8, p = h + ((b[h + 12] & 240) >> 2);
    if (u(b, h + 2) != 53
        || p < h + 20
        || p > b.length
        || sum(b, start, b.length, b.length - h + 6) != 65535) return false;
    String key = Base64.getEncoder().encodeToString(Arrays.copyOfRange(b, start, h + 2));
    int flags = b[h + 13] & 255, seq = number(b, h + 4);
    closing.values().removeIf(c -> now - c.time() > 30000);
    flows.values().removeIf(f -> now - f.seen > 15000);
    if ((flags & 4) != 0) {
      closing.remove(key);
      flows.remove(key);
      return true;
    }
    if ((flags & 2) != 0) {
      if (flows.size() >= 64 || (flags & 16) != 0) return false;
      closing.remove(key);
      Flow f = new Flow();
      flows.put(key, f);
      f.next = seq + 1;
      f.seq = random.nextInt();
      f.seen = now;
      send.accept(segment(b, h, f.seq++, f.next, 18, new byte[0]));
      return true;
    }
    Flow f = flows.get(key);
    Closing finished = closing.get(key);
    if (f == null
        && finished != null
        && p == b.length
        && (flags & 16) != 0
        && number(b, h + 8) == finished.sequence()
        && seq == finished.expected()) {
      if ((flags & 1) != 0)
        send.accept(segment(b, h, finished.sequence(), seq + 1, 16, new byte[0]));
      return true;
    }
    if (f == null || number(b, h + 8) != f.seq || (flags & 16) == 0) return false;
    f.seen = now;
    if (seq != f.next) {
      send.accept(segment(b, h, f.seq, f.next, 16, new byte[0]));
      return true;
    }
    if (p == b.length && (flags & 1) == 0) return true;
    if (f.dispatched && p < b.length || f.bytes.size() + b.length - p > 4098) {
      send.accept(segment(b, h, f.seq, f.next, 20, new byte[0]));
      flows.remove(key);
      return false;
    }
    f.bytes.write(b, p, b.length - p);
    f.next += b.length - p + (flags & 1);
    byte[] frame = f.bytes.toByteArray();
    if (frame.length < 2 || frame.length < u(frame, 0) + 2 || f.dispatched) {
      boolean finish = (flags & 1) != 0 && !f.dispatched;
      send.accept(segment(b, h, f.seq, f.next, finish ? 17 : 16, new byte[0]));
      if (finish) flows.remove(key);
      return true;
    }
    try {
      Wire.check(frame.length == u(frame, 0) + 2);
      Dns d = new Dns(Arrays.copyOfRange(frame, 2, frame.length));
      f.dispatched = true;
      send.accept(segment(b, h, f.seq, f.next, 16, new byte[0]));
      dispatch.query(
          d,
          answer -> {
            synchronized (this) {
              if (!flows.remove(key, f)) return;
              byte[] data = new byte[answer.length + 2];
              if (closing.size() >= 128) closing.remove(closing.keySet().iterator().next());
              closing.put(key, new Closing(f.seq + data.length + 1, f.next, now));
              put(data, 0, answer.length);
              System.arraycopy(answer, 0, data, 2, answer.length);
              for (int off = 0; off < data.length; off += 512) {
                int last = Math.min(off + 512, data.length);
                send.accept(
                    segment(
                        b,
                        h,
                        f.seq + off,
                        f.next,
                        last == data.length ? 25 : 16,
                        Arrays.copyOfRange(data, off, last)));
              }
            }
          });
      return true;
    } catch (IllegalArgumentException bad) {
      flows.remove(key);
      send.accept(segment(b, h, f.seq, f.next, 20, new byte[0]));
      return false;
    }
  }
}
