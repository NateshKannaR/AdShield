package io.benx.shield;

import android.content.SharedPreferences;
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
  static volatile String lastError = "";
  private static final long[] LATENCY_RING = new long[64];
  private static int latencyPos;
  private static int latencyCount;
  static final java.util.concurrent.atomic.AtomicLong cacheHits = new java.util.concurrent.atomic.AtomicLong();
  static final java.util.concurrent.atomic.AtomicLong cacheMisses = new java.util.concurrent.atomic.AtomicLong();

  static synchronized void recordLatency(long ms) {
    LATENCY_RING[latencyPos] = ms;
    latencyPos = (latencyPos + 1) % LATENCY_RING.length;
    if (latencyCount < LATENCY_RING.length) latencyCount++;
  }

  static synchronized long percentileLatency(int pct) {
    if (latencyCount == 0) return -1;
    long[] copy = Arrays.copyOf(LATENCY_RING, latencyCount);
    Arrays.sort(copy);
    int idx = Math.min(copy.length - 1, Math.max(0, (copy.length * pct) / 100));
    return copy[idx];
  }

  byte[] resolve(Dns d, Network net, boolean tls) throws IOException {
    if (net == null) throw new IOException();
    SharedPreferences prefs = Lists.prefs(vpn);
    Provider provider = Provider.selected(prefs);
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
        cacheHits.incrementAndGet();
        Dns.put(r, 0, Dns.u(d.q, 0));
        return r;
      }
    }
    cacheMisses.incrementAndGet();
    byte[] answer;
    try {
      answer = request(provider, net, d, tls);
    } catch (IOException primaryErr) {
      String fbName = prefs.getString("fallback_provider", "None");
      Provider fallback = Provider.byName(fbName);
      if (fallback == null || fallback.name().equals(provider.name())) throw primaryErr;
      answer = request(fallback, net, d, tls);
    }
    if (!net.equals(vpn.network)) throw new IOException("Network changed");
    long ms = SystemClock.elapsedRealtime() - start;
    Guard.latency = ms;
    recordLatency(ms);
    timeout = (int) Math.max(1400, Math.min(4500, ms * 4 + 600));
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
      lastError = failure.toString();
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
      raw.bind(new InetSocketAddress(0));
      if (vpn != null && !vpn.protect(raw)) throw new IOException("protect failed");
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

  static final class ProtectedSslSocketFactory extends SSLSocketFactory {
    private final SSLSocketFactory delegate;
    private final Guard vpn;
    private final Network net;

    ProtectedSslSocketFactory(SSLSocketFactory delegate, Guard vpn, Network net) {
      this.delegate = delegate;
      this.vpn = vpn;
      this.net = net;
    }

    private Socket wrap(Socket s) throws IOException {
      if (vpn != null) vpn.protect(s);
      if (net != null) {
        try {
          net.bindSocket(s);
        } catch (IOException ignored) {
        }
      }
      return s;
    }

    @Override
    public String[] getDefaultCipherSuites() {
      return delegate.getDefaultCipherSuites();
    }

    @Override
    public String[] getSupportedCipherSuites() {
      return delegate.getSupportedCipherSuites();
    }

    @Override
    public Socket createSocket(Socket s, String host, int port, boolean autoClose)
        throws IOException {
      return wrap(delegate.createSocket(s, host, port, autoClose));
    }

    @Override
    public Socket createSocket(String host, int port) throws IOException {
      return wrap(delegate.createSocket(host, port));
    }

    @Override
    public Socket createSocket(String host, int port, InetAddress localHost, int localPort)
        throws IOException {
      return wrap(delegate.createSocket(host, port, localHost, localPort));
    }

    @Override
    public Socket createSocket(InetAddress host, int port) throws IOException {
      return wrap(delegate.createSocket(host, port));
    }

    @Override
    public Socket createSocket(
        InetAddress address, int port, InetAddress localAddress, int localPort) throws IOException {
      return wrap(delegate.createSocket(address, port, localAddress, localPort));
    }
  }
}
