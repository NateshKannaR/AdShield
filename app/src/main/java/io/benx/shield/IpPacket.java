package io.benx.shield;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.*;

/**
 * IPv4 and IPv6 packet parser, builder, checksum engine, and bounded IPv4 fragment reassembler.
 */
final class IpPacket {
  static final int PROTO_ICMP = 1;
  static final int PROTO_TCP = 6;
  static final int PROTO_UDP = 17;
  static final int PROTO_ICMPV6 = 58;

  final int version; // 4 or 6
  final int protocol; // 6=TCP, 17=UDP, etc.
  final int l3Len; // IP header (+ options/extensions) length
  final int totalLen; // Total IP packet length
  final int l4Offset; // Offset to TCP/UDP header
  final int payloadOffset; // Offset to L4 payload
  final int payloadLen; // L4 payload length
  final byte[] srcIp;
  final byte[] dstIp;
  final int srcPort;
  final int dstPort;
  final int tcpSeq;
  final int tcpAck;
  final int tcpFlags;
  final int tcpWindow;
  final int tcpMss;
  final byte[] raw;

  private IpPacket(
      int version,
      int protocol,
      int l3Len,
      int totalLen,
      int l4Offset,
      int payloadOffset,
      int payloadLen,
      byte[] srcIp,
      byte[] dstIp,
      int srcPort,
      int dstPort,
      int tcpSeq,
      int tcpAck,
      int tcpFlags,
      int tcpWindow,
      int tcpMss,
      byte[] raw) {
    this.version = version;
    this.protocol = protocol;
    this.l3Len = l3Len;
    this.totalLen = totalLen;
    this.l4Offset = l4Offset;
    this.payloadOffset = payloadOffset;
    this.payloadLen = payloadLen;
    this.srcIp = srcIp;
    this.dstIp = dstIp;
    this.srcPort = srcPort;
    this.dstPort = dstPort;
    this.tcpSeq = tcpSeq;
    this.tcpAck = tcpAck;
    this.tcpFlags = tcpFlags;
    this.tcpWindow = tcpWindow;
    this.tcpMss = tcpMss;
    this.raw = raw;
  }

  static int u16(byte[] b, int p) {
    return ((b[p] & 0xFF) << 8) | (b[p + 1] & 0xFF);
  }

  static int u32(byte[] b, int p) {
    return ((b[p] & 0xFF) << 24)
        | ((b[p + 1] & 0xFF) << 16)
        | ((b[p + 2] & 0xFF) << 8)
        | (b[p + 3] & 0xFF);
  }

  static void put16(byte[] b, int p, int v) {
    b[p] = (byte) (v >>> 8);
    b[p + 1] = (byte) v;
  }

  static void put32(byte[] b, int p, int v) {
    b[p] = (byte) (v >>> 24);
    b[p + 1] = (byte) (v >>> 16);
    b[p + 2] = (byte) (v >>> 8);
    b[p + 3] = (byte) v;
  }

  static int sum(byte[] b, int start, int end, int initial) {
    int s = initial;
    for (int i = start; i < end; i += 2) {
      s += ((b[i] & 0xFF) << 8) + (i + 1 < end ? (b[i + 1] & 0xFF) : 0);
    }
    while (s > 0xFFFF) s = (s & 0xFFFF) + (s >>> 16);
    return s;
  }

  static int pseudoSum(byte[] srcIp, byte[] dstIp, int proto, int l4Len) {
    int s = proto + l4Len;
    s = sum(srcIp, 0, srcIp.length, s);
    s = sum(dstIp, 0, dstIp.length, s);
    return s;
  }

  static String ipString(byte[] addr) {
    try {
      return InetAddress.getByAddress(addr).getHostAddress();
    } catch (UnknownHostException e) {
      return "?";
    }
  }

  String srcIpString() {
    return ipString(srcIp);
  }

  String dstIpString() {
    return ipString(dstIp);
  }

  byte[] payloadCopy() {
    if (payloadLen <= 0) return new byte[0];
    return Arrays.copyOfRange(raw, payloadOffset, payloadOffset + payloadLen);
  }

  /**
   * Parses an IPv4 or IPv6 packet, optionally reassembling IPv4 fragments. Returns null if malformed
   * or waiting for more IPv4 fragments.
   */
  static IpPacket parse(byte[] b, int len, FragmentAssembler assembler) {
    if (b == null || len < 20 || len > b.length) return null;
    int version = (b[0] >>> 4) & 0xF;
    if (version == 4) {
      int ihl = (b[0] & 0xF) * 4;
      if (ihl < 20 || ihl > len) return null;
      int totalLen = u16(b, 2);
      if (totalLen < ihl || totalLen > len) return null;
      if (sum(b, 0, ihl, 0) != 0xFFFF) return null;
      int flagsOffset = u16(b, 6);
      boolean mf = (flagsOffset & 0x2000) != 0;
      int fragOff = (flagsOffset & 0x1FFF) * 8;
      if (mf || fragOff > 0) {
        if (assembler == null) return null;
        byte[] reassembled = assembler.accept(b, ihl, totalLen, mf, fragOff);
        if (reassembled == null) return null;
        return parse(reassembled, reassembled.length, null);
      }
      int proto = b[9] & 0xFF;
      byte[] src = Arrays.copyOfRange(b, 12, 16);
      byte[] dst = Arrays.copyOfRange(b, 16, 20);
      return parseL4(4, proto, ihl, totalLen, src, dst, b);
    } else if (version == 6) {
      if (len < 40) return null;
      int payloadLen = u16(b, 4);
      int totalLen = 40 + payloadLen;
      if (totalLen > len) return null;
      int next = b[6] & 0xFF;
      int pos = 40;
      int extCount = 0;
      while (extCount++ < 8 && (next == 0 || next == 43 || next == 44 || next == 51 || next == 60)) {
        if (next == 44) {
          // IPv6 fragment header is 8 bytes; reject non-atomic fragments cleanly.
          if (pos + 8 > totalLen) return null;
          int frag = u16(b, pos + 2);
          if ((frag & 0xFFF9) != 0) return null;
          next = b[pos] & 0xFF;
          pos += 8;
        } else if (next == 51) {
          if (pos + 2 > totalLen) return null;
          int extLen = ((b[pos + 1] & 0xFF) + 2) * 4;
          if (extLen < 8 || pos + extLen > totalLen) return null;
          next = b[pos] & 0xFF;
          pos += extLen;
        } else {
          if (pos + 2 > totalLen) return null;
          int extLen = ((b[pos + 1] & 0xFF) + 1) * 8;
          if (extLen < 8 || pos + extLen > totalLen) return null;
          next = b[pos] & 0xFF;
          pos += extLen;
        }
      }
      byte[] src = Arrays.copyOfRange(b, 8, 24);
      byte[] dst = Arrays.copyOfRange(b, 24, 40);
      return parseL4(6, next, pos, totalLen, src, dst, b);
    }
    return null;
  }

  private static IpPacket parseL4(
      int version, int proto, int l3Len, int totalLen, byte[] src, byte[] dst, byte[] b) {
    int l4Len = totalLen - l3Len;
    if (proto == PROTO_TCP) {
      if (l4Len < 20) return null;
      int doff = ((b[l3Len + 12] & 0xF0) >>> 2);
      if (doff < 20 || doff > l4Len) return null;
      int psum = pseudoSum(src, dst, PROTO_TCP, l4Len);
      if (sum(b, l3Len, totalLen, psum) != 0xFFFF) return null;
      int srcPort = u16(b, l3Len);
      int dstPort = u16(b, l3Len + 2);
      int seq = u32(b, l3Len + 4);
      int ack = u32(b, l3Len + 8);
      int flags = b[l3Len + 13] & 0xFF;
      int win = u16(b, l3Len + 14);
      int mss = 1460;
      if ((flags & 0x02) != 0 && doff > 20) {
        mss = parseTcpMss(b, l3Len + 20, l3Len + doff);
      }
      int payloadOff = l3Len + doff;
      int payloadLen = totalLen - payloadOff;
      return new IpPacket(
          version,
          PROTO_TCP,
          l3Len,
          totalLen,
          l3Len,
          payloadOff,
          payloadLen,
          src,
          dst,
          srcPort,
          dstPort,
          seq,
          ack,
          flags,
          win,
          mss,
          b);
    } else if (proto == PROTO_UDP) {
      if (l4Len < 8) return null;
      int udpLen = u16(b, l3Len + 4);
      if (udpLen != l4Len) return null;
      int csum = u16(b, l3Len + 6);
      if (version == 6 && csum == 0) return null;
      if (csum != 0) {
        int psum = pseudoSum(src, dst, PROTO_UDP, l4Len);
        if (sum(b, l3Len, totalLen, psum) != 0xFFFF) return null;
      }
      int srcPort = u16(b, l3Len);
      int dstPort = u16(b, l3Len + 2);
      int payloadOff = l3Len + 8;
      int payloadLen = totalLen - payloadOff;
      return new IpPacket(
          version,
          PROTO_UDP,
          l3Len,
          totalLen,
          l3Len,
          payloadOff,
          payloadLen,
          src,
          dst,
          srcPort,
          dstPort,
          0,
          0,
          0,
          0,
          0,
          b);
    }
    return new IpPacket(
        version,
        proto,
        l3Len,
        totalLen,
        l3Len,
        l3Len,
        l4Len,
        src,
        dst,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        b);
  }

  private static int parseTcpMss(byte[] b, int start, int end) {
    int p = start;
    while (p < end) {
      int kind = b[p] & 0xFF;
      if (kind == 0) break;
      if (kind == 1) {
        p++;
        continue;
      }
      if (p + 1 >= end) break;
      int optLen = b[p + 1] & 0xFF;
      if (optLen < 2 || p + optLen > end) break;
      if (kind == 2 && optLen == 4) {
        return Math.max(536, Math.min(1460, u16(b, p + 2)));
      }
      p += optLen;
    }
    return 1460;
  }

  static byte[] buildUdp(
      int version,
      byte[] srcIp,
      int srcPort,
      byte[] dstIp,
      int dstPort,
      byte[] payload,
      int off,
      int len) {
    int l3 = version == 4 ? 20 : 40;
    int l4Len = 8 + len;
    byte[] pkt = new byte[l3 + l4Len];
    writeIpHeader(pkt, version, PROTO_UDP, l4Len, srcIp, dstIp);
    put16(pkt, l3, srcPort);
    put16(pkt, l3 + 2, dstPort);
    put16(pkt, l3 + 4, l4Len);
    if (len > 0) System.arraycopy(payload, off, pkt, l3 + 8, len);
    int psum = pseudoSum(srcIp, dstIp, PROTO_UDP, l4Len);
    int c = 0xFFFF - sum(pkt, l3, pkt.length, psum);
    put16(pkt, l3 + 6, c == 0 ? 0xFFFF : c);
    return pkt;
  }

  static byte[] buildTcp(
      int version,
      byte[] srcIp,
      int srcPort,
      byte[] dstIp,
      int dstPort,
      int seq,
      int ack,
      int flags,
      int window,
      int mssOption,
      byte[] payload,
      int off,
      int len) {
    int l3 = version == 4 ? 20 : 40;
    int optLen = mssOption > 0 ? 4 : 0;
    int tcpHdrLen = 20 + optLen;
    int l4Len = tcpHdrLen + len;
    byte[] pkt = new byte[l3 + l4Len];
    writeIpHeader(pkt, version, PROTO_TCP, l4Len, srcIp, dstIp);
    put16(pkt, l3, srcPort);
    put16(pkt, l3 + 2, dstPort);
    put32(pkt, l3 + 4, seq);
    put32(pkt, l3 + 8, ack);
    pkt[l3 + 12] = (byte) ((tcpHdrLen / 4) << 4);
    pkt[l3 + 13] = (byte) flags;
    put16(pkt, l3 + 14, Math.max(0, Math.min(65535, window)));
    if (mssOption > 0) {
      pkt[l3 + 20] = 2;
      pkt[l3 + 21] = 4;
      put16(pkt, l3 + 22, mssOption);
    }
    if (len > 0) System.arraycopy(payload, off, pkt, l3 + tcpHdrLen, len);
    int psum = pseudoSum(srcIp, dstIp, PROTO_TCP, l4Len);
    int c = 0xFFFF - sum(pkt, l3, pkt.length, psum);
    put16(pkt, l3 + 16, c);
    return pkt;
  }

  private static void writeIpHeader(
      byte[] pkt, int version, int proto, int payloadLen, byte[] srcIp, byte[] dstIp) {
    if (version == 4) {
      pkt[0] = 0x45;
      put16(pkt, 2, 20 + payloadLen);
      put16(pkt, 6, 0x4000); // DF
      pkt[8] = 64;
      pkt[9] = (byte) proto;
      System.arraycopy(srcIp, 0, pkt, 12, 4);
      System.arraycopy(dstIp, 0, pkt, 16, 4);
      put16(pkt, 10, 0xFFFF - sum(pkt, 0, 20, 0));
    } else {
      pkt[0] = 0x60;
      put16(pkt, 4, payloadLen);
      pkt[6] = (byte) proto;
      pkt[7] = 64;
      System.arraycopy(srcIp, 0, pkt, 8, 16);
      System.arraycopy(dstIp, 0, pkt, 24, 16);
    }
  }

  /** Bounded IPv4 fragment reassembler (max 64 partial datagrams, max 16 KiB each, 5s timeout). */
  static final class FragmentAssembler {
    private static final int MAX_PENDING = 64;
    private static final int MAX_PAYLOAD = 16384;
    private static final long TIMEOUT_MS = 5000L;

    static final class FragGroup {
      final byte[] firstHeader;
      final TreeMap<Integer, byte[]> slices = new TreeMap<>();
      int totalPayload = -1;
      long updatedAt;

      FragGroup(byte[] hdr, long now) {
        firstHeader = hdr;
        updatedAt = now;
      }
    }

    private final LinkedHashMap<String, FragGroup> pending =
        new LinkedHashMap<>(32, 0.75f, true) {
          @Override
          protected boolean removeEldestEntry(Map.Entry<String, FragGroup> eldest) {
            return size() > MAX_PENDING;
          }
        };

    synchronized byte[] accept(byte[] b, int ihl, int totalLen, boolean mf, int fragOff) {
      int fragLen = totalLen - ihl;
      if (fragLen <= 0 || fragOff + fragLen > MAX_PAYLOAD) return null;
      long now = System.currentTimeMillis();
      pending.values().removeIf(e -> now - e.updatedAt > TIMEOUT_MS);
      int id = u16(b, 4);
      int proto = b[9] & 0xFF;
      String key =
          ipString(Arrays.copyOfRange(b, 12, 16))
              + ">"
              + ipString(Arrays.copyOfRange(b, 16, 20))
              + "#"
              + proto
              + "#"
              + id;
      FragGroup entry = pending.get(key);
      if (entry == null) {
        entry = new FragGroup(Arrays.copyOf(b, ihl), now);
        pending.put(key, entry);
      } else if (fragOff == 0) {
        // Keep the initial IP header if the first fragment arrived out of order.
        entry = replaceHeader(entry, Arrays.copyOf(b, ihl));
        pending.put(key, entry);
      }
      entry.updatedAt = now;
      entry.slices.put(fragOff, Arrays.copyOfRange(b, ihl, totalLen));
      if (!mf) entry.totalPayload = fragOff + fragLen;
      if (entry.totalPayload <= 0) return null;

      int cursor = 0;
      for (Map.Entry<Integer, byte[]> slice : entry.slices.entrySet()) {
        if (slice.getKey() > cursor) return null;
        cursor = Math.max(cursor, slice.getKey() + slice.getValue().length);
      }
      if (cursor < entry.totalPayload) return null;

      pending.remove(key);
      int hdrLen = entry.firstHeader.length;
      byte[] out = new byte[hdrLen + entry.totalPayload];
      System.arraycopy(entry.firstHeader, 0, out, 0, hdrLen);
      for (Map.Entry<Integer, byte[]> slice : entry.slices.entrySet()) {
        int off = slice.getKey();
        byte[] data = slice.getValue();
        int copyLen = Math.min(data.length, entry.totalPayload - off);
        if (copyLen > 0) System.arraycopy(data, 0, out, hdrLen + off, copyLen);
      }
      put16(out, 2, out.length);
      put16(out, 6, 0);
      put16(out, 10, 0);
      put16(out, 10, 0xFFFF - sum(out, 0, hdrLen, 0));
      return out;
    }

    private static FragGroup replaceHeader(FragGroup old, byte[] hdr) {
      FragGroup next = new FragGroup(hdr, old.updatedAt);
      next.slices.putAll(old.slices);
      next.totalPayload = old.totalPayload;
      return next;
    }

    synchronized int pendingCount() {
      return pending.size();
    }
  }
}
