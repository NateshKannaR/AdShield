package io.benx.shield;

import android.net.ConnectivityManager;
import android.net.Network;
import android.os.SystemClock;
import android.system.OsConstants;
import java.io.ByteArrayOutputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.*;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Full-network pure-Java NIO user-space TCP/UDP forwarding engine for Android VpnService.
 * Implements IPv4/IPv6 packet handling, IPv4 fragment reassembly, TCP 3-way handshake, sequence
 * tracking, out-of-order segment buffering, retransmission with exponential backoff, receive-window
 * flow control, UDP NAT, protected loop-free upstream sockets, and Layer 3 policy enforcement.
 */
final class TunnelEngine {
  interface DnsHandler {
    void handle(IpPacket pkt);
  }

  static final int MAX_TCP_SESSIONS = 512;
  static final int MAX_UDP_SESSIONS = 512;
  static final int MAX_OOO_SEGMENTS = 32;
  static final int MAX_UNACKED_BYTES = 65536;
  static final int MAX_PENDING_WRITE = 65536;

  static final AtomicLong activeTcp = new AtomicLong();
  static final AtomicLong activeUdp = new AtomicLong();
  static final AtomicLong packetsIn = new AtomicLong();
  static final AtomicLong packetsOut = new AtomicLong();
  static final AtomicLong bytesTx = new AtomicLong();
  static final AtomicLong bytesRx = new AtomicLong();
  static final AtomicLong tcpRetransmits = new AtomicLong();
  static final AtomicLong fragmentsReassembled = new AtomicLong();

  private final Guard vpn;
  private final ConnectivityManager cm;
  private final DnsIpMap ipMap;
  private final DnsHandler dnsHandler;
  private final FileOutputStream tunOut;
  private final IpPacket.FragmentAssembler fragmentAssembler = new IpPacket.FragmentAssembler();
  private final ConcurrentLinkedQueue<IpPacket> inboundQueue = new ConcurrentLinkedQueue<>();
  private final ArrayBlockingQueue<byte[]> outboundQueue = new ArrayBlockingQueue<>(1024);
  private final Map<String, TcpSession> tcpSessions = new LinkedHashMap<>();
  private final Map<String, UdpSession> udpSessions = new LinkedHashMap<>();
  private final Map<String, Long> recentBlockedFlows = new ConcurrentHashMap<>();
  private final SecureRandom random = new SecureRandom();
  private final AtomicBoolean running = new AtomicBoolean(true);

  private volatile Selector selector;
  private Thread selectorThread;
  private Thread writerThread;

  TunnelEngine(
      Guard vpn,
      ConnectivityManager cm,
      DnsIpMap ipMap,
      DnsHandler dnsHandler,
      FileOutputStream tunOut) {
    this.vpn = vpn;
    this.cm = cm;
    this.ipMap = ipMap;
    this.dnsHandler = dnsHandler;
    this.tunOut = tunOut;
  }

  void start() throws IOException {
    selector = Selector.open();
    writerThread = new Thread(this::writerLoop, "BenX-TunWriter");
    writerThread.setDaemon(true);
    writerThread.start();

    selectorThread = new Thread(this::selectorLoop, "BenX-NetEngine");
    selectorThread.setDaemon(true);
    selectorThread.start();
  }

  void stop() {
    if (!running.compareAndSet(true, false)) return;
    if (selector != null) selector.wakeup();
    if (selectorThread != null) selectorThread.interrupt();
    if (writerThread != null) writerThread.interrupt();
  }

  void writeTun(byte[] packet) {
    if (!running.get() || packet == null) return;
    if (!outboundQueue.offer(packet)) {
      // Drop oldest under extreme backpressure instead of blocking NIO selector
      outboundQueue.poll();
      outboundQueue.offer(packet);
    }
  }

  /** Accepts a raw IP packet from the TUN fd. Returns false if malformed or unsupported protocol. */
  boolean receiveRaw(byte[] raw, int len) {
    packetsIn.incrementAndGet();
    boolean maybeFragment =
        len >= 20 && ((raw[0] >>> 4) & 0xF) == 4 && ((IpPacket.u16(raw, 6) & 0x3FFF) != 0);
    IpPacket pkt = IpPacket.parse(raw, len, fragmentAssembler);
    if (pkt == null) {
      // If it was an IPv4 fragment still waiting for remaining pieces, it's valid in-flight traffic
      return maybeFragment && fragmentAssembler.pendingCount() > 0;
    }
    if (maybeFragment) fragmentsReassembled.incrementAndGet();
    if (pkt.protocol != IpPacket.PROTO_TCP && pkt.protocol != IpPacket.PROTO_UDP) {
      // ICMP / IGMP etc. are not forwarded by user-space TCP/UDP proxy
      return false;
    }
    if (pkt.dstPort == 53) {
      boolean interceptAll = Lists.prefs(vpn).getBoolean("intercept_dns_53", true);
      String dst = pkt.dstIpString();
      if (interceptAll || dst.equals("192.0.2.2") || dst.equals("fd42:be::2")) {
        dnsHandler.handle(pkt);
        return true;
      }
    }
    if (inboundQueue.size() > 2048) {
      return false;
    }
    inboundQueue.offer(pkt);
    Selector sel = selector;
    if (sel != null) sel.wakeup();
    return true;
  }

  private void writerLoop() {
    while (running.get()) {
      try {
        byte[] pkt = outboundQueue.take();
        synchronized (tunOut) {
          if (!vpn.closed) {
            tunOut.write(pkt);
            packetsOut.incrementAndGet();
          }
        }
      } catch (InterruptedException e) {
        if (!running.get()) break;
      } catch (IOException e) {
        if (!vpn.closed) {
          Guard.status = "VPN write failed";
          vpn.shutdown();
          vpn.stopSelf();
        }
        break;
      }
    }
  }

  private void selectorLoop() {
    ByteBuffer readBuf = ByteBuffer.allocate(4096);
    long lastHousekeeping = SystemClock.elapsedRealtime();
    try {
      while (running.get()) {
        drainInbound();
        int ready = selector.select(150);
        if (ready > 0) {
          Iterator<SelectionKey> it = selector.selectedKeys().iterator();
          while (it.hasNext()) {
            SelectionKey key = it.next();
            it.remove();
            if (!key.isValid()) continue;
            Object att = key.attachment();
            if (att instanceof TcpSession tcp) {
              handleTcpSelection(tcp, key, readBuf);
            } else if (att instanceof UdpSession udp) {
              handleUdpSelection(udp, key, readBuf);
            }
          }
        }
        long now = SystemClock.elapsedRealtime();
        if (now - lastHousekeeping >= 150) {
          housekeeping(now);
          lastHousekeeping = now;
        }
      }
    } catch (Exception e) {
      if (running.get() && !vpn.closed) {
        Guard.errors.incrementAndGet();
      }
    } finally {
      closeAllSessions();
      try {
        if (selector != null) selector.close();
      } catch (IOException ignored) {
      }
    }
  }

  private void drainInbound() {
    IpPacket pkt;
    List<DnsIpMap.IpRule> ipRules = null;
    while ((pkt = inboundQueue.poll()) != null) {
      if (ipRules == null) ipRules = DnsIpMap.loadRules(Lists.prefs(vpn));
      if (pkt.protocol == IpPacket.PROTO_TCP) {
        handleClientTcp(pkt, ipRules);
      } else if (pkt.protocol == IpPacket.PROTO_UDP) {
        handleClientUdp(pkt, ipRules);
      }
    }
  }

  private static String flowKey(IpPacket pkt) {
    return pkt.version
        + ":"
        + pkt.srcIpString()
        + ":"
        + pkt.srcPort
        + ">"
        + pkt.dstIpString()
        + ":"
        + pkt.dstPort;
  }

  private void protectAndBind(java.net.Socket s) throws IOException {
    if (!vpn.protect(s)) throw new IOException("vpn.protect failed");
    Network net = vpn.network;
    if (net != null) {
      try {
        net.bindSocket(s);
      } catch (IOException ignored) {
      }
    }
  }

  private void protectAndBind(java.net.DatagramSocket s) throws IOException {
    if (!vpn.protect(s)) throw new IOException("vpn.protect failed");
    Network net = vpn.network;
    if (net != null) {
      try {
        net.bindSocket(s);
      } catch (IOException ignored) {
      }
    }
  }

  private AppAttribution.AppStats attribute(IpPacket pkt, int proto) {
    try {
      InetSocketAddress local =
          new InetSocketAddress(InetAddress.getByAddress(pkt.srcIp), pkt.srcPort);
      InetSocketAddress remote =
          new InetSocketAddress(InetAddress.getByAddress(pkt.dstIp), pkt.dstPort);
      return AppAttribution.resolve(vpn, cm, proto, local, remote);
    } catch (Exception e) {
      return AppAttribution.UNATTRIBUTED;
    }
  }

  private void recordConnectionEvent(
      String hostOrIp,
      ConnectionPolicy.Decision decision,
      AppAttribution.AppStats app,
      long bytes) {
    if (app != null) {
      app.observedRequests.incrementAndGet();
      if (!decision.permitted()) {
        app.blockedRequests.incrementAndGet();
        if (decision.category() == ClassifierEngine.Category.ADVERTISING)
          app.adsBlocked.incrementAndGet();
        else if (decision.category() == ClassifierEngine.Category.TRACKING)
          app.trackersBlocked.incrementAndGet();
      }
    }
    TelemetryFeed.push(
        vpn,
        hostOrIp,
        decision.result(),
        decision.reason(),
        decision.layer(),
        app,
        decision.category(),
        decision.permitted() ? 0.65f : 0.94f,
        bytes);
    if (!decision.permitted() && Lists.prefs(vpn).getBoolean("logging", false)) {
      History.record(vpn, hostOrIp, decision.result(), decision.reason());
    }
  }

  // ==================== TCP State Machine ====================

  enum TcpState {
    CONNECTING,
    ESTABLISHED,
    FIN_WAIT_CLIENT,
    FIN_WAIT_SERVER,
    TIME_WAIT,
    CLOSED
  }

  static final class UnackedSeg {
    final int seq;
    final int flags;
    final byte[] payload;
    long sentAt;
    long rtoMs = 400;
    int retries;

    UnackedSeg(int seq, int flags, byte[] payload, long now) {
      this.seq = seq;
      this.flags = flags;
      this.payload = payload;
      this.sentAt = now;
    }

    int seqLen() {
      return payload.length + ((flags & 0x03) != 0 ? 1 : 0);
    }
  }

  static final class TcpSession {
    final String key;
    final int version;
    final byte[] srcIp;
    final byte[] dstIp;
    final int srcPort;
    final int dstPort;
    final AppAttribution.AppStats app;
    final SocketChannel channel;
    SelectionKey selKey;

    TcpState state = TcpState.CONNECTING;
    int clientNextSeq;
    int serverSeq;
    int serverUnackedSeq;
    int clientWindow = 65535;
    int clientMss = 1360;
    int dupAckCount;
    int lastAckReceived;

    boolean metadataInspected;
    boolean upstreamReadPaused;
    boolean clientFinAcked;
    boolean serverFinSent;
    long lastActivity;
    long timeWaitStart;

    final TreeMap<Integer, byte[]> ooo = new TreeMap<>();
    int oooBytes;
    final ByteArrayOutputStream pendingWrite = new ByteArrayOutputStream();
    final ByteArrayOutputStream inspectBuf = new ByteArrayOutputStream();
    final ArrayDeque<UnackedSeg> unacked = new ArrayDeque<>();
    int unackedBytes;

    TcpSession(
        String key,
        IpPacket syn,
        AppAttribution.AppStats app,
        SocketChannel ch,
        int initialServerSeq,
        long now) {
      this.key = key;
      this.version = syn.version;
      this.srcIp = syn.srcIp;
      this.dstIp = syn.dstIp;
      this.srcPort = syn.srcPort;
      this.dstPort = syn.dstPort;
      this.app = app;
      this.channel = ch;
      this.clientNextSeq = syn.tcpSeq + 1;
      this.serverSeq = initialServerSeq;
      this.serverUnackedSeq = initialServerSeq;
      this.clientMss = Math.max(536, Math.min(1360, syn.tcpMss));
      this.clientWindow = Math.max(1024, syn.tcpWindow);
      this.lastActivity = now;
    }
  }

  private void handleClientTcp(IpPacket pkt, List<DnsIpMap.IpRule> ipRules) {
    String key = flowKey(pkt);
    long now = SystemClock.elapsedRealtime();
    TcpSession s = tcpSessions.get(key);
    boolean syn = (pkt.tcpFlags & 0x02) != 0;
    boolean ack = (pkt.tcpFlags & 0x10) != 0;
    boolean rst = (pkt.tcpFlags & 0x04) != 0;
    boolean fin = (pkt.tcpFlags & 0x01) != 0;

    if (rst) {
      if (s != null) closeTcpSession(s);
      return;
    }

    if (s == null) {
      if (!syn || ack) {
        if (!rst) sendTcpControl(pkt.version, pkt.dstIp, pkt.dstPort, pkt.srcIp, pkt.srcPort, pkt.tcpAck, pkt.tcpSeq + Math.max(1, pkt.payloadLen), 0x14, 0, 0);
        return;
      }
      if (tcpSessions.size() >= MAX_TCP_SESSIONS) evictOldestTcp();

      AppAttribution.AppStats app = attribute(pkt, OsConstants.IPPROTO_TCP);
      String dstIpStr = pkt.dstIpString();
      ConnectionPolicy.Decision decision =
          ConnectionPolicy.evaluateFlowStart(
              Lists.prefs(vpn),
              app,
              Guard.link,
              pkt.dstIp,
              dstIpStr,
              pkt.dstPort,
              IpPacket.PROTO_TCP,
              ipMap,
              ipRules);
      if (!decision.permitted()) {
        sendTcpControl(pkt.version, pkt.dstIp, pkt.dstPort, pkt.srcIp, pkt.srcPort, 0, pkt.tcpSeq + 1, 0x14, 0, 0);
        Long prevLog = recentBlockedFlows.get(key);
        if (prevLog == null || now - prevLog > 5000) {
          recentBlockedFlows.put(key, now);
          recordConnectionEvent(
              decision.matchedHostOrRule().isEmpty() ? dstIpStr : decision.matchedHostOrRule(),
              decision,
              app,
              0);
        }
        return;
      }

      try {
        SocketChannel ch = SocketChannel.open();
        ch.configureBlocking(false);
        ch.socket().setTcpNoDelay(true);
        protectAndBind(ch.socket());
        InetSocketAddress remote =
            new InetSocketAddress(InetAddress.getByAddress(pkt.dstIp), pkt.dstPort);
        boolean connected = ch.connect(remote);
        TcpSession session =
            new TcpSession(key, pkt, app, ch, random.nextInt() & 0x7FFFFFFF, now);
        tcpSessions.put(key, session);
        activeTcp.set(tcpSessions.size());
        if (connected) {
          onTcpConnected(session, now);
        } else {
          session.selKey = ch.register(selector, SelectionKey.OP_CONNECT, session);
        }
      } catch (IOException e) {
        sendTcpControl(pkt.version, pkt.dstIp, pkt.dstPort, pkt.srcIp, pkt.srcPort, 0, pkt.tcpSeq + 1, 0x14, 0, 0);
      }
      return;
    }

    s.lastActivity = now;
    if (syn && s.state == TcpState.CONNECTING) {
      return;
    }
    if (!ack) return;

    if (s.state == TcpState.TIME_WAIT) {
      if (fin) {
        sendTcpControl(s.version, s.dstIp, s.dstPort, s.srcIp, s.srcPort, s.serverSeq, s.clientNextSeq, 0x10, 65535, 0);
      }
      return;
    }

    processTcpAck(s, pkt.tcpAck, pkt.tcpWindow, now);

    if (pkt.payloadLen > 0) {
      byte[] payload = pkt.payloadCopy();
      int diff = pkt.tcpSeq - s.clientNextSeq;
      if (diff == 0) {
        acceptTcpPayload(s, payload, now);
        while (!s.ooo.isEmpty()) {
          Integer firstSeq = s.ooo.firstKey();
          int gap = firstSeq - s.clientNextSeq;
          if (gap > 0) break;
          byte[] seg = s.ooo.remove(firstSeq);
          s.oooBytes -= seg.length;
          if (gap == 0) {
            acceptTcpPayload(s, seg, now);
          } else if (gap + seg.length > 0) {
            int skip = -gap;
            acceptTcpPayload(s, Arrays.copyOfRange(seg, skip, seg.length), now);
          }
        }
      } else if (diff > 0 && diff < 65536 && s.ooo.size() < MAX_OOO_SEGMENTS && s.oooBytes + payload.length <= 65536) {
        if (!s.ooo.containsKey(pkt.tcpSeq)) {
          s.ooo.put(pkt.tcpSeq, payload);
          s.oooBytes += payload.length;
        }
        sendTcpControl(s.version, s.dstIp, s.dstPort, s.srcIp, s.srcPort, s.serverSeq, s.clientNextSeq, 0x10, clientRecvWindow(s), 0);
      } else if (diff < 0 && diff + payload.length > 0) {
        int skip = -diff;
        acceptTcpPayload(s, Arrays.copyOfRange(payload, skip, payload.length), now);
      } else {
        sendTcpControl(s.version, s.dstIp, s.dstPort, s.srcIp, s.srcPort, s.serverSeq, s.clientNextSeq, 0x10, clientRecvWindow(s), 0);
      }
    }

    if (s.state == TcpState.CLOSED) return;

    if (fin && pkt.tcpSeq + pkt.payloadLen - s.clientNextSeq <= 0) {
      if (!s.clientFinAcked) {
        s.clientNextSeq++;
        s.clientFinAcked = true;
        sendTcpControl(s.version, s.dstIp, s.dstPort, s.srcIp, s.srcPort, s.serverSeq, s.clientNextSeq, 0x10, clientRecvWindow(s), 0);
        if (s.pendingWrite.size() == 0) {
          try {
            s.channel.shutdownOutput();
          } catch (IOException ignored) {
          }
        }
        if (s.serverFinSent) {
          s.state = TcpState.TIME_WAIT;
          s.timeWaitStart = now;
        } else {
          s.state = TcpState.FIN_WAIT_SERVER;
        }
      }
    } else if (pkt.payloadLen > 0) {
      sendTcpControl(s.version, s.dstIp, s.dstPort, s.srcIp, s.srcPort, s.serverSeq, s.clientNextSeq, 0x10, clientRecvWindow(s), 0);
    }
  }

  private void acceptTcpPayload(TcpSession s, byte[] data, long now) {
    if (s.state == TcpState.CLOSED) return;
    s.clientNextSeq += data.length;
    bytesTx.addAndGet(data.length);
    if (s.app != null) s.app.bytesTx.addAndGet(data.length);

    if (!s.metadataInspected) {
      s.inspectBuf.write(data, 0, Math.min(data.length, 2048 - s.inspectBuf.size()));
      byte[] buf = s.inspectBuf.toByteArray();
      boolean maybeTruncatedTls =
          buf.length >= 5
              && (buf[0] & 0xFF) == 22
              && (buf[1] & 0xFF) == 3
              && buf.length < Math.min(2048, 5 + (((buf[3] & 0xFF) << 8) | (buf[4] & 0xFF)));
      if (!maybeTruncatedTls || s.inspectBuf.size() >= 1536) {
        s.metadataInspected = true;
        ConnectionPolicy.Decision d =
            ConnectionPolicy.evaluatePayloadMetadata(
                Lists.prefs(vpn), buf, 0, buf.length, s.dstPort);
        if (d != null) {
          if (!d.permitted()) {
            recordConnectionEvent(d.matchedHostOrRule(), d, s.app, data.length);
            sendTcpControl(s.version, s.dstIp, s.dstPort, s.srcIp, s.srcPort, s.serverSeq, s.clientNextSeq, 0x14, 0, 0);
            closeTcpSession(s);
            return;
          } else if (d.layer().contains("SNI")) {
            recordConnectionEvent(d.matchedHostOrRule(), d, s.app, 0);
          }
        }
      }
    }

    if (s.pendingWrite.size() < MAX_PENDING_WRITE) {
      s.pendingWrite.write(data, 0, data.length);
    }
    flushTcpUpstream(s);
  }

  private void flushTcpUpstream(TcpSession s) {
    if (s.pendingWrite.size() == 0) return;
    byte[] data = s.pendingWrite.toByteArray();
    ByteBuffer bb = ByteBuffer.wrap(data);
    try {
      int written = s.channel.write(bb);
      s.pendingWrite.reset();
      if (bb.hasRemaining()) {
        s.pendingWrite.write(data, written, bb.remaining());
        if (s.selKey != null && s.selKey.isValid()) {
          s.selKey.interestOps(s.selKey.interestOps() | SelectionKey.OP_WRITE);
        }
      } else {
        if (s.selKey != null && s.selKey.isValid()) {
          s.selKey.interestOps(s.selKey.interestOps() & ~SelectionKey.OP_WRITE);
        }
        if (s.clientFinAcked) {
          try {
            s.channel.shutdownOutput();
          } catch (IOException ignored) {
          }
        }
      }
    } catch (IOException e) {
      sendTcpControl(s.version, s.dstIp, s.dstPort, s.srcIp, s.srcPort, s.serverSeq, s.clientNextSeq, 0x14, 0, 0);
      closeTcpSession(s);
    }
  }

  private void onTcpConnected(TcpSession s, long now) {
    try {
      s.state = TcpState.ESTABLISHED;
      int synSeq = s.serverSeq;
      s.serverSeq++;
      sendAndTrackTcp(s, synSeq, s.clientNextSeq, 0x12, new byte[0], s.clientMss, now);
      if (s.selKey != null && s.selKey.isValid()) {
        s.selKey.interestOps(SelectionKey.OP_READ);
      } else {
        s.selKey = s.channel.register(selector, SelectionKey.OP_READ, s);
      }
    } catch (IOException e) {
      sendTcpControl(s.version, s.dstIp, s.dstPort, s.srcIp, s.srcPort, 0, s.clientNextSeq, 0x14, 0, 0);
      closeTcpSession(s);
    }
  }

  private void handleTcpSelection(TcpSession s, SelectionKey key, ByteBuffer readBuf) {
    long now = SystemClock.elapsedRealtime();
    try {
      if (key.isConnectable()) {
        if (s.channel.finishConnect()) {
          onTcpConnected(s, now);
        }
        return;
      }
      if (key.isWritable()) {
        flushTcpUpstream(s);
      }
      if (key.isReadable()) {
        s.lastActivity = now;
        if (s.unackedBytes >= MAX_UNACKED_BYTES || s.clientWindow < 512) {
          s.upstreamReadPaused = true;
          key.interestOps(key.interestOps() & ~SelectionKey.OP_READ);
          return;
        }
        int budget = Math.min(s.clientMss, Math.min(s.clientWindow, MAX_UNACKED_BYTES - s.unackedBytes));
        readBuf.clear();
        readBuf.limit(Math.max(1, Math.min(readBuf.capacity(), budget)));
        int n = s.channel.read(readBuf);
        if (n > 0) {
          byte[] data = new byte[n];
          readBuf.flip();
          readBuf.get(data);
          bytesRx.addAndGet(n);
          if (s.app != null) s.app.bytesRx.addAndGet(n);
          int seq = s.serverSeq;
          s.serverSeq += n;
          sendAndTrackTcp(s, seq, s.clientNextSeq, 0x18, data, 0, now);
        } else if (n < 0) {
          key.interestOps(key.interestOps() & ~SelectionKey.OP_READ);
          if (!s.serverFinSent) {
            s.serverFinSent = true;
            int seq = s.serverSeq;
            s.serverSeq++;
            sendAndTrackTcp(s, seq, s.clientNextSeq, 0x11, new byte[0], 0, now);
            if (s.clientFinAcked) {
              s.state = TcpState.TIME_WAIT;
              s.timeWaitStart = now;
            } else {
              s.state = TcpState.FIN_WAIT_CLIENT;
            }
          }
        }
      }
    } catch (IOException e) {
      sendTcpControl(s.version, s.dstIp, s.dstPort, s.srcIp, s.srcPort, s.serverSeq, s.clientNextSeq, 0x14, 0, 0);
      closeTcpSession(s);
    }
  }

  private void processTcpAck(TcpSession s, int ackNum, int window, long now) {
    s.clientWindow = Math.max(0, window);
    int advance = ackNum - s.serverUnackedSeq;
    if (advance > 0) {
      s.serverUnackedSeq = ackNum;
      s.dupAckCount = 0;
      while (!s.unacked.isEmpty()) {
        UnackedSeg head = s.unacked.peekFirst();
        int end = head.seq + head.seqLen();
        if (ackNum - end >= 0) {
          s.unacked.pollFirst();
          s.unackedBytes = Math.max(0, s.unackedBytes - head.payload.length);
        } else {
          break;
        }
      }
      if (s.upstreamReadPaused && s.unackedBytes < MAX_UNACKED_BYTES / 2 && s.clientWindow >= 1024) {
        s.upstreamReadPaused = false;
        if (s.selKey != null && s.selKey.isValid()) {
          s.selKey.interestOps(s.selKey.interestOps() | SelectionKey.OP_READ);
        }
      }
    } else if (ackNum == s.lastAckReceived && !s.unacked.isEmpty()) {
      s.dupAckCount++;
      if (s.dupAckCount == 3) {
        UnackedSeg head = s.unacked.peekFirst();
        if (head != null) {
          retransmitSegment(s, head, now);
        }
      }
    }
    s.lastAckReceived = ackNum;
  }

  private void sendAndTrackTcp(
      TcpSession s, int seq, int ack, int flags, byte[] data, int mssOpt, long now) {
    UnackedSeg seg = new UnackedSeg(seq, flags, data, now);
    s.unacked.addLast(seg);
    s.unackedBytes += data.length;
    writeTun(
        IpPacket.buildTcp(
            s.version,
            s.dstIp,
            s.dstPort,
            s.srcIp,
            s.srcPort,
            seq,
            ack,
            flags,
            clientRecvWindow(s),
            mssOpt,
            data,
            0,
            data.length));
  }

  private void retransmitSegment(TcpSession s, UnackedSeg seg, long now) {
    tcpRetransmits.incrementAndGet();
    seg.sentAt = now;
    seg.rtoMs = Math.min(4000, seg.rtoMs * 2);
    seg.retries++;
    writeTun(
        IpPacket.buildTcp(
            s.version,
            s.dstIp,
            s.dstPort,
            s.srcIp,
            s.srcPort,
            seg.seq,
            s.clientNextSeq,
            seg.flags,
            clientRecvWindow(s),
            0,
            seg.payload,
            0,
            seg.payload.length));
  }

  private int clientRecvWindow(TcpSession s) {
    return Math.max(1024, Math.min(65535, MAX_PENDING_WRITE - s.pendingWrite.size()));
  }

  private void sendTcpControl(
      int version,
      byte[] srcIp,
      int srcPort,
      byte[] dstIp,
      int dstPort,
      int seq,
      int ack,
      int flags,
      int win,
      int mss) {
    writeTun(
        IpPacket.buildTcp(
            version, srcIp, srcPort, dstIp, dstPort, seq, ack, flags, win, mss, new byte[0], 0, 0));
  }

  private void closeTcpSession(TcpSession s) {
    s.state = TcpState.CLOSED;
    tcpSessions.remove(s.key);
    activeTcp.set(tcpSessions.size());
    try {
      if (s.selKey != null) s.selKey.cancel();
    } catch (Exception ignored) {
    }
    try {
      s.channel.close();
    } catch (IOException ignored) {
    }
  }

  private void evictOldestTcp() {
    TcpSession oldest = null;
    for (TcpSession s : tcpSessions.values()) {
      if (oldest == null || s.lastActivity < oldest.lastActivity) oldest = s;
    }
    if (oldest != null) closeTcpSession(oldest);
  }

  // ==================== UDP NAT ====================

  static final class UdpSession {
    final String key;
    final int version;
    final byte[] srcIp;
    final byte[] dstIp;
    final int srcPort;
    final int dstPort;
    final AppAttribution.AppStats app;
    final DatagramChannel channel;
    SelectionKey selKey;
    long lastActivity;

    UdpSession(
        String key, IpPacket pkt, AppAttribution.AppStats app, DatagramChannel ch, long now) {
      this.key = key;
      this.version = pkt.version;
      this.srcIp = pkt.srcIp;
      this.dstIp = pkt.dstIp;
      this.srcPort = pkt.srcPort;
      this.dstPort = pkt.dstPort;
      this.app = app;
      this.channel = ch;
      this.lastActivity = now;
    }
  }

  private void handleClientUdp(IpPacket pkt, List<DnsIpMap.IpRule> ipRules) {
    String key = flowKey(pkt);
    long now = SystemClock.elapsedRealtime();
    UdpSession s = udpSessions.get(key);
    if (s == null) {
      if (udpSessions.size() >= MAX_UDP_SESSIONS) evictOldestUdp();
      AppAttribution.AppStats app = attribute(pkt, OsConstants.IPPROTO_UDP);
      String dstIpStr = pkt.dstIpString();
      ConnectionPolicy.Decision decision =
          ConnectionPolicy.evaluateFlowStart(
              Lists.prefs(vpn),
              app,
              Guard.link,
              pkt.dstIp,
              dstIpStr,
              pkt.dstPort,
              IpPacket.PROTO_UDP,
              ipMap,
              ipRules);
      if (!decision.permitted()) {
        Long prevLog = recentBlockedFlows.get(key);
        if (prevLog == null || now - prevLog > 5000) {
          recentBlockedFlows.put(key, now);
          recordConnectionEvent(
              decision.matchedHostOrRule().isEmpty() ? dstIpStr : decision.matchedHostOrRule(),
              decision,
              app,
              0);
        }
        return;
      }
      try {
        DatagramChannel ch = DatagramChannel.open();
        ch.configureBlocking(false);
        protectAndBind(ch.socket());
        ch.connect(new InetSocketAddress(InetAddress.getByAddress(pkt.dstIp), pkt.dstPort));
        s = new UdpSession(key, pkt, app, ch, now);
        s.selKey = ch.register(selector, SelectionKey.OP_READ, s);
        udpSessions.put(key, s);
        activeUdp.set(udpSessions.size());
      } catch (IOException e) {
        return;
      }
    }
    s.lastActivity = now;
    if (pkt.payloadLen > 0) {
      try {
        bytesTx.addAndGet(pkt.payloadLen);
        if (s.app != null) s.app.bytesTx.addAndGet(pkt.payloadLen);
        s.channel.write(ByteBuffer.wrap(pkt.raw, pkt.payloadOffset, pkt.payloadLen));
      } catch (IOException e) {
        closeUdpSession(s);
      }
    }
  }

  private void handleUdpSelection(UdpSession s, SelectionKey key, ByteBuffer buf) {
    if (!key.isReadable()) return;
    s.lastActivity = SystemClock.elapsedRealtime();
    buf.clear();
    try {
      int n = s.channel.read(buf);
      if (n > 0) {
        bytesRx.addAndGet(n);
        if (s.app != null) s.app.bytesRx.addAndGet(n);
        byte[] payload = new byte[n];
        buf.flip();
        buf.get(payload);
        writeTun(
            IpPacket.buildUdp(
                s.version, s.dstIp, s.dstPort, s.srcIp, s.srcPort, payload, 0, n));
      }
    } catch (IOException e) {
      closeUdpSession(s);
    }
  }

  private void closeUdpSession(UdpSession s) {
    udpSessions.remove(s.key);
    activeUdp.set(udpSessions.size());
    try {
      if (s.selKey != null) s.selKey.cancel();
    } catch (Exception ignored) {
    }
    try {
      s.channel.close();
    } catch (IOException ignored) {
    }
  }

  private void evictOldestUdp() {
    UdpSession oldest = null;
    for (UdpSession s : udpSessions.values()) {
      if (oldest == null || s.lastActivity < oldest.lastActivity) oldest = s;
    }
    if (oldest != null) closeUdpSession(oldest);
  }

  private void housekeeping(long now) {
    List<TcpSession> toCloseTcp = new ArrayList<>();
    for (TcpSession s : tcpSessions.values()) {
      if (s.state == TcpState.CONNECTING && now - s.lastActivity > 10000) {
        sendTcpControl(s.version, s.dstIp, s.dstPort, s.srcIp, s.srcPort, 0, s.clientNextSeq, 0x14, 0, 0);
        toCloseTcp.add(s);
      } else if (s.state == TcpState.TIME_WAIT && now - s.timeWaitStart > 10000) {
        toCloseTcp.add(s);
      } else if (now - s.lastActivity > 120000) {
        toCloseTcp.add(s);
      } else if (!s.unacked.isEmpty()) {
        UnackedSeg head = s.unacked.peekFirst();
        if (head != null && now - head.sentAt >= head.rtoMs) {
          if (head.retries >= 5) {
            sendTcpControl(s.version, s.dstIp, s.dstPort, s.srcIp, s.srcPort, s.serverSeq, s.clientNextSeq, 0x14, 0, 0);
            toCloseTcp.add(s);
          } else {
            retransmitSegment(s, head, now);
          }
        }
      }
    }
    for (TcpSession s : toCloseTcp) closeTcpSession(s);

    List<UdpSession> toCloseUdp = new ArrayList<>();
    for (UdpSession s : udpSessions.values()) {
      if (now - s.lastActivity > 60000) toCloseUdp.add(s);
    }
    for (UdpSession s : toCloseUdp) closeUdpSession(s);

    recentBlockedFlows.values().removeIf(t -> now - t > 15000);
  }

  private void closeAllSessions() {
    for (TcpSession s : new ArrayList<>(tcpSessions.values())) closeTcpSession(s);
    for (UdpSession s : new ArrayList<>(udpSessions.values())) closeUdpSession(s);
    activeTcp.set(0);
    activeUdp.set(0);
  }
}
