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

  volatile int timeout = 2600;
  static volatile String last = "No samples";

  byte[] resolve(Dns d, Network net, boolean tls) throws IOException {
    if (net == null) throw new IOException();
    Provider provider = Provider.selected(Lists.prefs(vpn));
    String key =
        provider.endpoint()
            + ":"
            + net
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
    byte[] answer = request(provider, net, d, tls);
    if (!net.equals(vpn.network)) throw new IOException("Network changed");
    Guard.latency = SystemClock.elapsedRealtime() - start;
    timeout = (int) Math.max(1400, Math.min(4500, Guard.latency * 4 + 600));
    if (Dns.age(answer, 0) > 0) cache.put(key, new Entry(start, answer));
    return answer;
  }

  byte[] request(Provider provider, Network net, Dns d, boolean tls) throws IOException {
    if (provider.address() == null) {
      byte[] result = doh(net, d.q, provider);
      if (!d.valid(result) || (result[2] & 2) != 0) throw new IOException();
      return result;
    }
    return exchange(d, tls, () -> doh(net, d.q, provider), () -> dot(net, d.q, provider));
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

  byte[] doh(Network net, byte[] q, Provider provider) throws IOException {
    HttpsURLConnection c =
        (HttpsURLConnection)
            net.openConnection(new URL(provider.endpoint()), java.net.Proxy.NO_PROXY);
    try {
      c.setConnectTimeout(timeout);
      c.setReadTimeout(timeout);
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
      byte[] result = Lists.read(c.getInputStream(), 65535);
      if (vpn != null) last = provider.name() + " • HTTPS";
      return result;
    } finally {
      c.disconnect();
    }
  }

  byte[] dot(Network net, byte[] q, Provider provider) throws IOException {
    try (Socket raw = new Socket()) {
      if (vpn != null && !vpn.protect(raw)) throw new IOException();
      net.bindSocket(raw);
      raw.connect(new InetSocketAddress(provider.address(), 853), timeout);
      raw.setSoTimeout(timeout);
      try (SSLSocket s =
          (SSLSocket)
              ((SSLSocketFactory) SSLSocketFactory.getDefault())
                  .createSocket(raw, provider.hostname(), 853, true)) {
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
        if (vpn != null) last = provider.name() + " • TLS";
        return r;
      }
    }
  }
}
