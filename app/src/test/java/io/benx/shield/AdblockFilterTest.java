package io.benx.shield;

import static org.junit.Assert.*;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import org.junit.Test;

public class AdblockFilterTest {
  @Test
  public void networkAndCosmeticSeparation() throws Exception {
    String rules =
        "[Adblock Plus 2.0]\n"
            + "! Comment\n"
            + "||tracker.example^$third-party\n"
            + "/pagead/js/adsbygoogle.js$domain=news.example|~trusted.news.example\n"
            + "@@||allowed.tracker.example^\n"
            + "news.example,~trusted.news.example##.sponsored-box\n"
            + "##.global-ad-slot\n"
            + "trusted.news.example#@#.global-ad-slot\n";

    AdblockFilterEngine engine = new AdblockFilterEngine();
    engine.parseStream(
        new ByteArrayInputStream(rules.getBytes(StandardCharsets.UTF_8)), "EasyList", 1000);

    // Third-party tracker blocked on news.example
    assertTrue(
        engine
            .evaluateRequest("https://cdn.tracker.example/p.js", "cdn.tracker.example", "news.example")
            .blocked());
    // First-party tracker NOT matched by $third-party
    assertFalse(
        engine
            .evaluateRequest("https://tracker.example/p.js", "tracker.example", "tracker.example")
            .blocked());
    // Exception rule overrides block
    assertFalse(
        engine
            .evaluateRequest(
                "https://allowed.tracker.example/ok.js", "allowed.tracker.example", "news.example")
            .blocked());
    // Path + domain scoped rule
    assertTrue(
        engine
            .evaluateRequest(
                "https://news.example/pagead/js/adsbygoogle.js", "news.example", "news.example")
            .blocked());
    assertFalse(
        engine
            .evaluateRequest(
                "https://trusted.news.example/pagead/js/adsbygoogle.js",
                "trusted.news.example",
                "trusted.news.example")
            .blocked());

    // Cosmetic rules scoped strictly to matching page hosts
    String newsCss = engine.cosmeticCssForHost("news.example");
    assertTrue(newsCss.contains(".sponsored-box"));
    assertTrue(newsCss.contains(".global-ad-slot"));
    String trustedCss = engine.cosmeticCssForHost("trusted.news.example");
    assertFalse(trustedCss.contains(".sponsored-box"));
    assertFalse(trustedCss.contains(".global-ad-slot"));
  }

  @Test
  public void clearResetsDomainTrieAndRules() throws Exception {
    AdblockFilterEngine engine = new AdblockFilterEngine();
    engine.parseStream(
        new ByteArrayInputStream("||ads.stale.example^\nnews.example##.stale-ad\n".getBytes(StandardCharsets.UTF_8)),
        "EasyList",
        100);
    assertTrue(
        engine.evaluateRequest("https://ads.stale.example/ad.js", "ads.stale.example", "news.example")
            .blocked());
    assertTrue(engine.cosmeticCssForHost("news.example").contains(".stale-ad"));

    engine.clear();
    assertFalse(
        engine.evaluateRequest("https://ads.stale.example/ad.js", "ads.stale.example", "news.example")
            .blocked());
    assertFalse(engine.cosmeticCssForHost("news.example").contains(".stale-ad"));
    assertEquals(0, engine.parsedRuleCount());
  }
}
