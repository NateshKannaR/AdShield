package io.benx.shield;

import static org.junit.Assert.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.Test;

public class ClassifierAndValidationTest {
  @Test
  public void unknownDomainsNeverAutoBlocked() {
    ClassifierEngine.clear();
    long now = System.currentTimeMillis();
    for (int i = 0; i < 20; i++) {
      ClassifierEngine.recordObservation("beacon.unknown-app.example", now);
    }
    Policy permitted = new Policy("Allowed", "No matching block", "");
    ClassifierEngine.Classification cls =
        ClassifierEngine.classify(null, "beacon.unknown-app.example", permitted, List.of(), null, now);
    assertEquals(ClassifierEngine.Category.UNKNOWN, cls.category());
    assertTrue(cls.suggestedForReview());
    assertTrue(permitted.permitted());
  }

  @Test
  public void sdkCatalogPrecisionPreservesCoreServices() {
    assertNotNull(SdkCatalog.match(null, "ad.doubleclick.net"));
    assertNotNull(SdkCatalog.match(null, "an.facebook.com"));
    assertNotNull(SdkCatalog.match(null, "app.adjust.com"));
    assertNotNull(SdkCatalog.match(null, "launches.appsflyer.com"));
    assertNotNull(SdkCatalog.match(null, "imasdk.googleapis.com"));
    assertNotNull(SdkCatalog.match(null, "ads.youtube.com"));
    assertNotNull(SdkCatalog.match(null, "adeventtracker.spotify.com"));
    assertNotNull(SdkCatalog.match(null, "adnxs.com"));
    assertNotNull(SdkCatalog.match(null, "moatads.com"));
    // Authentication, payments, and streaming media playback endpoints must NOT be matched as ads
    assertNull(SdkCatalog.match(null, "accounts.google.com"));
    assertNull(SdkCatalog.match(null, "pay.google.com"));
    assertNull(SdkCatalog.match(null, "graph.facebook.com"));
    assertNull(SdkCatalog.match(null, "rr1---sn-abc.googlevideo.com"));
    assertNull(SdkCatalog.match(null, "youtubei.googleapis.com"));
    assertNull(SdkCatalog.match(null, "api.hotstar.com"));
    assertNull(SdkCatalog.match(null, "spclient.wg.spotify.com"));
    assertNull(SdkCatalog.match(null, "audio-fa.scdn.co"));
  }

  @Test
  public void controlledValidationSuitePasses() throws Exception {
    byte[] data = Files.readAllBytes(Path.of("src/main/assets/hosts.txt"));
    Lists.install(data);
    ValidationSuite.Report report = ValidationSuite.runControlled(null);
    assertTrue(report.formatSummary(), report.allPassed());
    assertEquals(0, report.falsePositives());
    assertTrue(report.dnsBlocked() >= 6);
    assertTrue(report.connectionsBlocked() >= 2);
    assertTrue(report.browserRequestsBlocked() >= 1);
  }
}
