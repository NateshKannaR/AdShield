package io.benx.shield;

import android.net.*;
import android.os.SystemClock;
import java.io.*;
import java.net.*;
import java.util.*;
import javax.net.ssl.*;

final class Resolver {
  final Guard vpn;

  Resolver(Guard vpn) {
    this.vpn = vpn;
  }

  record Entry(long time, byte[] data) {}

  final Map<String, Entry> cache =
      Collections.synchronizedMap(
          new LinkedHashMap<>() {
            protected boolean removeEldestEntry(Map.Entry<String, Resolver.Entry> e) {
              return size() > 256;
            }
          });

  byte[] resolve(Dns d, Network net, boolean tls) throws IOException {
    if (net == null) throw new IOException();
    String key =
        net
            + "-"
            + tls
            + Base64.getEncoder().encodeToString(Arrays.copyOfRange(d.q, 2, d.q.length));
    Entry old = cache.get(key);
    long start = SystemClock.elapsedRealtime();
    if (old != null) {
      byte[] r = old.data.clone();
      int elapsed = (int) ((start - old.time) / 1000);
      if (elapsed < 300 && Dns.age(r, elapsed) > 0) {
        Dns.put(r, 0, Dns.u(d.q, 0));
        return r;
      }
    }
    byte[] answer = exchange(d, tls, () -> doh(net, d.q), () -> dot(net, d.q));
    Guard.latency = SystemClock.elapsedRealtime() - start;
    if (Dns.age(answer, 0) > 0) cache.put(key, new Entry(start, answer));
    return answer;
  }

  interface Transport {
    byte[] send() throws IOException;
  }

  static byte[] exchange(Dns d, boolean tls, Transport https, Transport tcpTls) throws IOException {
    byte[] answer;
    try {
      answer = (tls ? tcpTls : https).send();
    } catch (IOException failure) {
      answer = (tls ? https : tcpTls).send();
    }
    if (!d.valid(answer)) throw new IOException("Unmatched response");
    if ((answer[2] & 2) != 0) answer = tcpTls.send();
    if (!d.valid(answer) || (answer[2] & 2) != 0) throw new IOException("Invalid fallback");
    return answer;
  }

  byte[] doh(Network net, byte[] q) throws IOException {
    HttpsURLConnection c =
        (HttpsURLConnection)
            net.openConnection(new URL("https://1.1.1.1/dns-query"), java.net.Proxy.NO_PROXY);
    try {
      c.setConnectTimeout(2400);
      c.setReadTimeout(3000);
      c.setInstanceFollowRedirects(false);
      c.setRequestProperty("Content-Type", "application/dns-message");
      c.setRequestProperty("Accept", "application/dns-message");
      c.setDoOutput(true);
      c.setFixedLengthStreamingMode(q.length);
      try (OutputStream out = c.getOutputStream()) {
        out.write(q);
      }
      if (c.getResponseCode() != 200
          || !"application/dns-message".equalsIgnoreCase(c.getContentType()))
        throw new IOException();
      return Lists.read(c.getInputStream(), 65535);
    } finally {
      c.disconnect();
    }
  }

  byte[] dot(Network net, byte[] q) throws IOException {
    try (Socket raw = new Socket()) {
      if (!vpn.protect(raw)) throw new IOException();
      net.bindSocket(raw);
      raw.connect(new InetSocketAddress("1.1.1.1", 853), 2400);
      raw.setSoTimeout(3000);
      try (SSLSocket s =
          (SSLSocket)
              ((SSLSocketFactory) SSLSocketFactory.getDefault())
                  .createSocket(raw, "one.one.one.one", 853, true)) {
        SSLParameters p = s.getSSLParameters();
        p.setEndpointIdentificationAlgorithm("HTTPS");
        s.setSSLParameters(p);
        s.startHandshake();
        DataOutputStream out = new DataOutputStream(s.getOutputStream());
        out.writeShort(q.length);
        out.write(q);
        out.flush();
        DataInputStream in = new DataInputStream(s.getInputStream());
        byte[] r = new byte[in.readUnsignedShort()];
        in.readFully(r);
        return r;
      }
    }
  }
}
