package io.benx.shield;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Passive, non-decrypting inspection of unencrypted transport metadata (TLS ClientHello SNI and
 * cleartext HTTP request headers) plus QUIC Initial detection. Never decrypts or intercepts HTTPS
 * content.
 */
final class ProtocolInspect {
  record HttpMetadata(String host, String path, String method) {}

  private ProtocolInspect() {}

  /**
   * Extracts the plaintext TLS SNI hostname from a TLS ClientHello record if present and valid.
   * Returns null if the payload is not a TLS ClientHello, is truncated, or lacks SNI.
   */
  static String extractTlsSni(byte[] data, int off, int len) {
    if (data == null || len < 44 || off < 0 || off + len > data.length) return null;
    // TLS record header: type=22 (Handshake), legacy version 0x0300..0x0304
    if ((data[off] & 0xFF) != 22 || (data[off + 1] & 0xFF) != 3) return null;
    int recordLen = ((data[off + 3] & 0xFF) << 8) | (data[off + 4] & 0xFF);
    int end = Math.min(off + len, off + 5 + recordLen);
    int p = off + 5;
    if (p + 4 > end || (data[p] & 0xFF) != 1) return null; // Handshake type 1 = ClientHello
    int hsLen = ((data[p + 1] & 0xFF) << 16) | ((data[p + 2] & 0xFF) << 8) | (data[p + 3] & 0xFF);
    p += 4;
    if (p + hsLen < end) end = p + hsLen;
    // client_version (2) + random (32)
    p += 34;
    if (p >= end) return null;
    int sessionLen = data[p++] & 0xFF;
    p += sessionLen;
    if (p + 2 > end) return null;
    int cipherLen = ((data[p] & 0xFF) << 8) | (data[p + 1] & 0xFF);
    p += 2 + cipherLen;
    if (p >= end) return null;
    int compLen = data[p++] & 0xFF;
    p += compLen;
    if (p + 2 > end) return null;
    int extTotal = ((data[p] & 0xFF) << 8) | (data[p + 1] & 0xFF);
    p += 2;
    int extEnd = Math.min(end, p + extTotal);
    while (p + 4 <= extEnd) {
      int extType = ((data[p] & 0xFF) << 8) | (data[p + 1] & 0xFF);
      int extLen = ((data[p + 2] & 0xFF) << 8) | (data[p + 3] & 0xFF);
      p += 4;
      if (p + extLen > extEnd) break;
      if (extType == 0) { // server_name extension
        if (extLen < 5) return null;
        int listLen = ((data[p] & 0xFF) << 8) | (data[p + 1] & 0xFF);
        int q = p + 2;
        int listEnd = Math.min(p + extLen, q + listLen);
        while (q + 3 <= listEnd) {
          int nameType = data[q] & 0xFF;
          int nameLen = ((data[q + 1] & 0xFF) << 8) | (data[q + 2] & 0xFF);
          q += 3;
          if (q + nameLen > listEnd) break;
          if (nameType == 0 && nameLen > 0 && nameLen <= 253) {
            String raw = new String(data, q, nameLen, StandardCharsets.US_ASCII);
            try {
              return Dns.normalize(raw);
            } catch (IllegalArgumentException ignored) {
              return null;
            }
          }
          q += nameLen;
        }
      }
      p += extLen;
    }
    return null;
  }

  /**
   * Extracts HTTP method, path, and Host header from cleartext HTTP/1.x requests only. Never stores
   * cookies, authorization headers, or request bodies.
   */
  static HttpMetadata extractHttpMetadata(byte[] data, int off, int len) {
    if (data == null || len < 16 || off < 0 || off + len > data.length) return null;
    int maxScan = Math.min(len, 2048);
    String head = new String(data, off, maxScan, StandardCharsets.US_ASCII);
    int lineEnd = head.indexOf("\r\n");
    if (lineEnd <= 0) return null;
    String requestLine = head.substring(0, lineEnd);
    String[] parts = requestLine.split(" ");
    if (parts.length != 3 || !parts[2].startsWith("HTTP/")) return null;
    String method = parts[0];
    if (!method.equals("GET")
        && !method.equals("POST")
        && !method.equals("HEAD")
        && !method.equals("PUT")
        && !method.equals("OPTIONS")) return null;
    String path = parts[1];
    String host = null;
    for (String line : head.substring(lineEnd + 2).split("\r\n")) {
      if (line.isEmpty()) break;
      int colon = line.indexOf(':');
      if (colon <= 0) continue;
      if (line.substring(0, colon).trim().equalsIgnoreCase("Host")) {
        String rawHost = line.substring(colon + 1).trim();
        int portSep = rawHost.lastIndexOf(':');
        if (portSep > 0 && !rawHost.startsWith("[")) rawHost = rawHost.substring(0, portSep);
        try {
          host = Dns.normalize(rawHost);
        } catch (IllegalArgumentException ignored) {
          return null;
        }
        break;
      }
    }
    return host == null ? null : new HttpMetadata(host, path, method);
  }

  /** Returns true if a UDP packet looks like a QUIC long-header Initial packet on port 443. */
  static boolean isQuicInitial(byte[] data, int off, int len, int dstPort) {
    if (dstPort != 443 || data == null || len < 1200 || off + len > data.length) return false;
    int first = data[off] & 0xFF;
    return (first & 0x80) != 0 && (first & 0x40) != 0;
  }

  static boolean looksLikeAdPath(String path) {
    if (path == null) return false;
    String lower = path.toLowerCase(Locale.ROOT);
    return lower.contains("/pagead/")
        || lower.contains("/adserver")
        || lower.contains("/ads/vast")
        || lower.contains("/vpaid")
        || lower.contains("/adunit")
        || lower.contains("/doubleclick/");
  }
}
