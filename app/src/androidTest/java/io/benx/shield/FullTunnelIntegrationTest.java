package io.benx.shield;

import static org.junit.Assert.*;

import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.view.accessibility.AccessibilityNodeInfo;
import androidx.test.platform.app.InstrumentationRegistry;
import java.io.*;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import org.junit.Assume;
import org.junit.Test;

public class FullTunnelIntegrationTest {
  @Test
  public void backupRestoreLkgAndValidation() throws Exception {
    Context c = InstrumentationRegistry.getInstrumentation().getTargetContext();
    Lists.load(c);
    var p = Lists.prefs(c);
    String origMode = p.getString("mode", "Balanced");
    try {
      Policy.snapshotPrevious(p);
      p.edit().putString("mode", "Aggressive").putStringSet("deny", Set.of("ads.test.example")).commit();
      byte[] json = BackupManager.exportJson(c);
      p.edit().putString("mode", "Balanced").putStringSet("deny", Set.of()).commit();
      String msg = BackupManager.importJson(c, json);
      assertTrue(msg.contains("Aggressive"));
      assertTrue(p.getStringSet("deny", Set.of()).contains("ads.test.example"));
      assertThrows(
          IllegalArgumentException.class,
          () -> BackupManager.importJson(c, "{\"schema\":999}".getBytes(StandardCharsets.UTF_8)));

      Policy.restorePrevious(p);

      // Verify LKG fallback when primary subscription file is corrupted
      StringBuilder oisd = new StringBuilder("[Adblock Plus]\n");
      for (int i = 0; i < 10005; i++) oisd.append("||lkg").append(i).append(".example^\n");
      byte[] validBytes = oisd.toString().getBytes(StandardCharsets.UTF_8);
      SubscriptionManager.persistWithLkg(c, "oisd_small", validBytes);
      SubscriptionManager.persistWithLkg(c, "oisd_small", validBytes); // copies valid -> .lkg
      try (FileOutputStream corrupt = new FileOutputStream(SubscriptionManager.feedFile(c, "oisd_small").getBaseFile())) {
        corrupt.write("CORRUPT".getBytes(StandardCharsets.UTF_8));
      }
      SubscriptionManager.tries.remove("oisd_small");
      SubscriptionManager.loadAll(c);
      assertNotNull(SubscriptionManager.tries.get("oisd_small"));

      // Controlled validation suite on Android runtime
      ValidationSuite.Report report = ValidationSuite.runControlled(p);
      assertTrue(report.formatSummary(), report.allPassed());
      assertEquals(0, report.falsePositives());
    } finally {
      p.edit().putString("mode", origMode).remove("deny").commit();
    }
  }

  @Test
  public void fullTunnelForwardingAndSniBlocking() throws Exception {
    Assume.assumeTrue(
        "true".equals(InstrumentationRegistry.getArguments().getString("disposable")));
    var runner = InstrumentationRegistry.getInstrumentation();
    Context context = runner.getTargetContext();
    Lists.prefs(context).edit().putString("mode", "Balanced").putBoolean("full_tunnel", true).commit();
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
        TunnelTest.waitFor(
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
      TunnelTest.waitFor(() -> Guard.since != 0, "full tunnel start");
      Thread.sleep(1000);

      // 1. Verify permitted TCP forwarding through full-tunnel TUN (example.org HTTP)
      try (Socket s = new Socket()) {
        s.connect(new InetSocketAddress("example.org", 80), 8000);
        s.setSoTimeout(8000);
        OutputStream out = s.getOutputStream();
        out.write("HEAD / HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n"
            .getBytes(StandardCharsets.US_ASCII));
        out.flush();
        BufferedReader br = new BufferedReader(new InputStreamReader(s.getInputStream()));
        String status = br.readLine();
        assertNotNull("Expected HTTP reply via TunnelEngine", status);
        assertTrue("Unexpected HTTP status: " + status, status.startsWith("HTTP/1."));
      }
      assertTrue("Expected forwarded bytes > 0", TunnelEngine.bytesRx.get() > 0);

      // 2. Verify Layer 3 TLS SNI blocks direct-IP ad connection even without DNS query
      long prevSni = ConnectionPolicy.sniBlocked.get();
      try (Socket s = new Socket()) {
        s.connect(new InetSocketAddress("1.1.1.1", 443), 5000);
        s.setSoTimeout(4000);
        OutputStream out = s.getOutputStream();
        out.write(ValidationSuite.buildTlsClientHello("ad.doubleclick.net"));
        out.flush();
        int read = -1;
        try {
          read = s.getInputStream().read();
        } catch (IOException expectedReset) {
          read = -1;
        }
        assertEquals("Ad SNI connection should be reset/closed", -1, read);
      }
      assertTrue("Expected Layer 3 SNI block count increment", ConnectionPolicy.sniBlocked.get() > prevSni);
    } finally {
      Guard.stop(context);
      TunnelTest.waitFor(() -> Guard.since == 0, "stop");
      Thread.sleep(500);
      runner.runOnMainSync(main::finish);
    }
  }
}
