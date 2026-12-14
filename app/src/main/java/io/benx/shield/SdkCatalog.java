package io.benx.shield;

import android.content.SharedPreferences;
import java.util.*;

/**
 * Layer 5 Advertising & Tracking SDK intelligence catalog. Categorizes distinct advertising and
 * analytics endpoints while avoiding broad rules that break authentication, payments, or core
 * application content.
 */
final class SdkCatalog {
  enum Kind {
    AD,
    TRACKER,
    TELEMETRY
  }

  record Vendor(String id, String name, Kind kind, boolean defaultOn, Set<String> domains) {}

  static final List<Vendor> VENDORS =
      List.of(
          new Vendor(
              "sdk_google_ads",
              "Google Ads & AdMob",
              Kind.AD,
              true,
              Set.of(
                  "doubleclick.net",
                  "googlesyndication.com",
                  "googleadservices.com",
                  "admob.com",
                  "app-measurement.com",
                  "google-analytics.com",
                  "googletagmanager.com",
                  "googletagservices.com")),
          new Vendor(
              "sdk_unity",
              "Unity Ads",
              Kind.AD,
              true,
              Set.of("ads.unity3d.com", "unityads.unity3d.com", "cdp.cloud.unity3d.com")),
          new Vendor(
              "sdk_applovin",
              "AppLovin",
              Kind.AD,
              true,
              Set.of("applovin.com", "applvn.com")),
          new Vendor(
              "sdk_meta_ads",
              "Meta Advertising & Pixel",
              Kind.AD,
              true,
              Set.of(
                  "an.facebook.com",
                  "pixel.facebook.com",
                  "ads.facebook.com",
                  "analytics.facebook.com")),
          new Vendor(
              "sdk_inmobi",
              "InMobi",
              Kind.AD,
              true,
              Set.of("inmobi.com", "inmobicdn.net")),
          new Vendor(
              "sdk_ironsource",
              "IronSource / LevelPlay",
              Kind.AD,
              true,
              Set.of("ironsrc.com", "supersonicads.com", "is.com")),
          new Vendor(
              "sdk_adjust",
              "Adjust Attribution",
              Kind.TRACKER,
              true,
              Set.of("adjust.com", "adjust.io", "adjust.net.in")),
          new Vendor(
              "sdk_appsflyer",
              "AppsFlyer Attribution",
              Kind.TRACKER,
              true,
              Set.of("appsflyer.com", "appsflyersdk.com")),
          new Vendor(
              "sdk_other_ads",
              "Other Mobile Ad Networks",
              Kind.AD,
              true,
              Set.of(
                  "vungle.com",
                  "liftoff.io",
                  "chartboost.com",
                  "mbridge.com",
                  "rayjump.com",
                  "pangleglobal.com",
                  "startappservice.com",
                  "criteo.com",
                  "criteo.net",
                  "taboola.com",
                  "outbrain.com",
                  "smaato.net",
                  "pubmatic.com",
                  "openx.net",
                  "rubiconproject.com")),
          new Vendor(
              "sdk_other_trackers",
              "Mobile Analytics & Telemetry SDKs",
              Kind.TRACKER,
              true,
              Set.of(
                  "mixpanel.com",
                  "segment.io",
                  "segment.com",
                  "amplitude.com",
                  "flurry.com",
                  "kochava.com",
                  "singular.net",
                  "braze.com",
                  "clevertap-prod.com",
                  "moengage.com")),
          new Vendor(
              "sdk_video_vast",
              "Video VAST / IMA & Ad Verification",
              Kind.AD,
              true,
              Set.of(
                  "imasdk.googleapis.com",
                  "pubads.g.doubleclick.net",
                  "securepubads.g.doubleclick.net",
                  "adservice.google.com",
                  "adservice.google.co.in",
                  "2mdn.net",
                  "moatads.com",
                  "adsafeprotected.com",
                  "scorecardresearch.com",
                  "imrworldwide.com",
                  "innovid.com",
                  "flashtalking.com",
                  "serving-sys.com",
                  "sizmek.com",
                  "spotxchange.com",
                  "spotx.tv",
                  "springserve.com",
                  "lkqd.net",
                  "teads.tv")),
          new Vendor(
              "sdk_programmatic",
              "Programmatic Ad Exchanges & SSPs",
              Kind.AD,
              true,
              Set.of(
                  "adnxs.com",
                  "amazon-adsystem.com",
                  "casalemedia.com",
                  "indexww.com",
                  "3lift.com",
                  "yieldmo.com",
                  "sharethrough.com",
                  "contextweb.com",
                  "lijit.com",
                  "sonobi.com",
                  "sovrn.com",
                  "kargo.com",
                  "revcontent.com",
                  "mgid.com",
                  "bidswitch.net",
                  "demdex.net",
                  "omtrdc.net",
                  "krxd.net",
                  "bluekai.com",
                  "rlcdn.com",
                  "tapad.com",
                  "crwdcntrl.net",
                  "exelator.com",
                  "eyeota.net",
                  "mathtag.com",
                  "adsrvr.org",
                  "quantserve.com",
                  "quantcount.com",
                  "primis.tech",
                  "connatix.com",
                  "nativo.com",
                  "ezoic.net",
                  "mediavine.com",
                  "adthrive.com",
                  "smartadserver.com",
                  "adform.net")),
          new Vendor(
              "sdk_streaming_ads",
              "Streaming Ad & Event Endpoints (YT / Spotify)",
              Kind.AD,
              true,
              Set.of(
                  "ads.youtube.com",
                  "ad.youtube.com",
                  "adeventtracker.spotify.com",
                  "ads-fa.spotify.com",
                  "analytics.spotify.com",
                  "pixel.spotify.com",
                  "log.spotify.com",
                  "log2.spotify.com",
                  "adstudio.spotify.com")),
          new Vendor(
              "sdk_oem_telemetry",
              "Device & Browser Telemetry",
              Kind.TELEMETRY,
              false,
              Set.of(
                  "data.mistat.xiaomi.com",
                  "tracking.miui.com",
                  "samsungcloudsolution.com",
                  "metrics.data.hicloud.com",
                  "telemetry.mozilla.org",
                  "use-application-dns.net")));

  record SdkMatch(Vendor vendor, String domain) {}

  private static final DomainTrie SDK_TRIE = new DomainTrie();
  private static final Map<String, Vendor> DOMAIN_TO_VENDOR = new HashMap<>();

  static {
    int bit = 0;
    for (Vendor v : VENDORS) {
      for (String d : v.domains) {
        SDK_TRIE.add(d, false, false, bit % 32, v.name);
        DOMAIN_TO_VENDOR.put(d, v);
      }
      bit++;
    }
  }

  static SdkMatch match(SharedPreferences prefs, String host) {
    DomainTrie.Match m = SDK_TRIE.lookup(host);
    if (m == null || m.exception()) return null;
    Vendor v = DOMAIN_TO_VENDOR.get(m.rule());
    if (v == null) return null;
    if (!isVendorEnabled(prefs, v)) return null;
    return new SdkMatch(v, m.rule());
  }

  static boolean isVendorEnabled(SharedPreferences prefs, Vendor v) {
    if (prefs == null) return v.defaultOn;
    String mode = prefs.getString("mode", "Balanced");
    if (v.kind == Kind.AD && !Policy.enabled(prefs, "ads")) return false;
    if (v.kind == Kind.TRACKER && !Policy.enabled(prefs, "trackers")) return false;
    if (v.kind == Kind.TELEMETRY && !Policy.enabled(prefs, "telemetry")) return false;
    if (mode.equals("Custom")) {
      return prefs.getBoolean(v.id, v.defaultOn);
    }
    if (mode.equals("Maximum") || mode.equals("Maximum Protection")) return true;
    if (mode.equals("Aggressive") || mode.equals("Strict")) return v.kind != Kind.TELEMETRY || prefs.getBoolean(v.id, false);
    return v.defaultOn;
  }

  static int totalDomainCount() {
    return DOMAIN_TO_VENDOR.size();
  }
}
