package io.benx.shield;

import static org.junit.Assert.*;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.junit.Test;

public class TrieAndBlocklistTest {
  @Test
  public void trieExactSuffixExceptionAndDeduplication() {
    DomainTrie trie = new DomainTrie();
    assertTrue(trie.add("doubleclick.net", false, false, 0, "AdAway"));
    // Subdomain under already wildcard-blocked parent deduplicates cleanly
    assertFalse(trie.add("ad.doubleclick.net", false, false, 1, "HaGeZi Light"));
    assertTrue(trie.add("=exact.only.test", true, false, 2, "Custom"));
    assertTrue(trie.add("safe.doubleclick.net", false, true, 3, "Exception"));

    DomainTrie.Match m1 = trie.lookup("stats.ad.doubleclick.net");
    assertNotNull(m1);
    assertFalse(m1.exception());
    assertEquals("doubleclick.net", m1.rule());

    DomainTrie.Match m2 = trie.lookup("safe.doubleclick.net");
    assertNotNull(m2);
    assertTrue(m2.exception());

    assertNotNull(trie.lookup("=exact.only.test".substring(1)));
    assertNull(trie.lookup("sub.exact.only.test"));
  }

  @Test
  public void parseStevenBlackAndOisdFormats() throws Exception {
    StringBuilder sb = new StringBuilder("# Title: StevenBlack\n127.0.0.1 localhost\n255.255.255.255 broadcasthost\n");
    for (int i = 0; i < 20005; i++) {
      sb.append("0.0.0.0 ad").append(i).append(".tracker.example\n");
    }
    DomainTrie sbTrie =
        SubscriptionManager.parseDnsTrie(
            new ByteArrayInputStream(sb.toString().getBytes(StandardCharsets.UTF_8)),
            SubscriptionManager.findFeed("stevenblack"));
    assertEquals(20005, sbTrie.size());
    assertNull(sbTrie.lookup("localhost"));
    assertNull(sbTrie.lookup("broadcasthost"));
    assertNotNull(sbTrie.lookup("sub.ad42.tracker.example"));

    StringBuilder oisd = new StringBuilder("[Adblock Plus]\n! Title: oisd small\n");
    for (int i = 0; i < 10005; i++) {
      oisd.append("||promo").append(i).append(".example^\n");
    }
    oisd.append("@@||safe.promo10.example^\n");
    DomainTrie oisdTrie =
        SubscriptionManager.parseDnsTrie(
            new ByteArrayInputStream(oisd.toString().getBytes(StandardCharsets.UTF_8)),
            SubscriptionManager.findFeed("oisd_small"));
    assertNotNull(oisdTrie.lookup("cdn.promo10.example"));
    assertTrue(oisdTrie.lookup("safe.promo10.example").exception());
  }

  @Test
  public void trieMemoryAndLookupBenchmark() {
    DomainTrie trie = new DomainTrie();
    for (int i = 0; i < 50000; i++) {
      trie.add("d" + i + ".ads.example.net", false, false, 0, "Bench");
    }
    assertEquals(50000, trie.size());
    assertTrue(trie.estimateBytes() > 0);
    List<String> probes =
        new ArrayList<>(
            List.of("d123.ads.example.net", "d49999.ads.example.net", "www.example.org"));
    long nsPerLookup = trie.benchmarkLookupNanos(probes, 20000);
    assertTrue("Lookup took " + nsPerLookup + " ns", nsPerLookup > 0 && nsPerLookup < 500_000L);
  }
}
