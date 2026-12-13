package io.benx.shield;

import static org.junit.Assert.*;

import android.content.*;
import android.net.VpnService;
import android.os.*;
import android.view.accessibility.AccessibilityNodeInfo;
import androidx.test.platform.app.InstrumentationRegistry;
import java.io.*;
import java.net.*;
import java.util.Arrays;
import org.junit.*;

/** Consent interaction is confined to disposable CI emulators. */
public class TunnelTest {
  static void waitFor(java.util.function.BooleanSupplier done, String what) throws Exception {
    for (int i = 0; i < 80; i++) {
      if (done.getAsBoolean()) return;
      Thread.sleep(200);
    }
    fail(what + " / " + Guard.status + " / unsupported " + Guard.unsupported);
  }

  static byte[] query(String domain) throws Exception {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.write(new byte[] {7, 19, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0});
    for (String label : domain.split("\\.")) {
      out.write(label.length());
      out.write(label.getBytes());
    }
    out.write(new byte[] {0, 0, 1, 0, 1});
    return out.toByteArray();
  }

  static byte[] udp(String address, byte[] q) throws Exception {
    try (DatagramSocket sock = new DatagramSocket()) {
      sock.setSoTimeout(10000);
      sock.connect(InetAddress.getByName(address), 53);
      sock.send(new DatagramPacket(q, q.length));
      DatagramPacket p = new DatagramPacket(new byte[4096], 4096);
      sock.receive(p);
      return Arrays.copyOf(p.getData(), p.getLength());
    }
  }

  static byte[] tcp(String address, byte[] q) throws Exception {
    try (Socket sock = new Socket()) {
      sock.connect(new InetSocketAddress(address, 53), 5000);
      sock.setSoTimeout(7000);
      DataOutputStream out = new DataOutputStream(sock.getOutputStream());
      out.writeShort(q.length);
      out.write(q);
      out.flush();
      DataInputStream in = new DataInputStream(sock.getInputStream());
      byte[] bytes = new byte[in.readUnsignedShort()];
      in.readFully(bytes);
      return bytes;
    }
  }

  @Test
  public void consentBlockAndRestart() throws Exception {
    Assume.assumeTrue(
        "true".equals(InstrumentationRegistry.getArguments().getString("disposable")));
    assertTrue(
        Build.HARDWARE + " / " + Build.MODEL,
        Build.HARDWARE.contains("ranchu") || Build.HARDWARE.contains("goldfish"));
    var runner = InstrumentationRegistry.getInstrumentation();
    Context context = runner.getTargetContext();
    Main main =
        (Main)
            runner.startActivitySync(
                new Intent(context, Main.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
    try {
      boolean ask = VpnService.prepare(context) != null;
      runner.runOnMainSync(main::authorize);
      if (ask) {
        var ui = runner.getUiAutomation();
        var settings = ui.getServiceInfo();
        settings.flags |=
            android.accessibilityservice.AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS;
        ui.setServiceInfo(settings);
        waitFor(
            () -> {
              var root = ui.getRootInActiveWindow();
              if (root == null || !"com.android.vpndialogs".contentEquals(root.getPackageName()))
                return false;
              for (var button : root.findAccessibilityNodeInfosByViewId("android:id/button1"))
                if (button.isEnabled())
                  return button.performAction(AccessibilityNodeInfo.ACTION_CLICK);
              return false;
            },
            "VPN consent prompt");
      }
      waitFor(() -> Guard.since != 0, "start");
      Thread.sleep(1200);
      byte[] q = query("ad.doubleclick.net");
      for (String ip : new String[] {"192.0.2.2", "fd42:be::2"}) {
        assertArrayEquals("UDP " + ip, new Dns(q).error(3), udp(ip, q));
        assertArrayEquals("TCP " + ip, new Dns(q).error(3), tcp(ip, q));
      }
      assertTrue(Guard.blocked.get() >= 4);
      byte[] permitted = query("example.org");
      byte[] reply = udp("192.0.2.2", permitted);
      assertTrue(new Dns(permitted).valid(reply));
      assertEquals("Allowed DNS result", 0, reply[3] & 15);
      assertTrue(Dns.u(reply, 6) > 0);
      Guard.stop(context);
      waitFor(() -> Guard.since == 0, "stop");
      Thread.sleep(700);
      Lists.prefs(context)
          .edit()
          .putStringSet("excluded", java.util.Set.of(context.getPackageName()))
          .commit();
      runner.runOnMainSync(main::authorize);
      waitFor(() -> Guard.since != 0, "restart");
      var cm = context.getSystemService(android.net.ConnectivityManager.class);
      Thread.sleep(1200);
      var caps = cm.getNetworkCapabilities(cm.getActiveNetwork());
      assertNotNull(caps);
      assertFalse(
          "Excluded app should retain the underlying network",
          caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN));
    } finally {
      Lists.prefs(context).edit().remove("excluded").commit();
      Guard.stop(context);
      runner.runOnMainSync(main::finish);
    }
  }
}
