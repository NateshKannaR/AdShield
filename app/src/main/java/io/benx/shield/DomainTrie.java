package io.benx.shield;

import java.util.*;

/**
 * Memory-efficient reversed-label domain trie supporting suffix wildcards, exact-only rules (=),
 * exception rules (@@), deduplication, rule provenance bitmasks, and lookup/memory benchmarks.
 */
final class DomainTrie {
  record Match(String rule, boolean exact, boolean exception, int sourceMask, String primarySource) {}

  static final class Node {
    Map<String, Node> children;
    boolean wildcardBlock;
    boolean exactBlock;
    boolean wildcardAllow;
    boolean exactAllow;
    int blockSources;
    int allowSources;
    String primarySource;
  }

  private final Node root = new Node();
  private final Map<String, String> labelPool = new HashMap<>(4096);
  private final String[] sourceNames = new String[32];
  private int uniqueRules;
  private int totalNodes = 1;

  private String internLabel(String label) {
    String existing = labelPool.get(label);
    if (existing != null) return existing;
    if (labelPool.size() < 65536) labelPool.put(label, label);
    return label;
  }

  synchronized void registerSource(int bit, String name) {
    if (bit >= 0 && bit < 32) sourceNames[bit] = name;
  }

  synchronized boolean add(String domain, boolean exactOnly, boolean exception, int sourceBit, String sourceName) {
    if (domain == null || domain.isEmpty()) return false;
    if (domain.startsWith("=")) {
      exactOnly = true;
      domain = domain.substring(1);
    }
    if (domain.isEmpty()) return false;
    registerSource(sourceBit, sourceName);
    int mask = sourceBit >= 0 && sourceBit < 32 ? (1 << sourceBit) : 0;
    String[] labels = domain.toLowerCase(Locale.ROOT).split("\\.", -1);
    Node cur = root;
    for (int i = labels.length - 1; i >= 0; i--) {
      String lbl = labels[i];
      if (lbl.isEmpty()) return false;
      // Deduplicate: if a parent label already wildcard-blocks and this is an overlapping non-exact block,
      // just merge provenance into the parent without allocating child nodes!
      if (!exception && !exactOnly && cur.wildcardBlock) {
        cur.blockSources |= mask;
        if (cur.primarySource == null) cur.primarySource = sourceName;
        return false;
      }
      if (cur.children == null) cur.children = new HashMap<>(2);
      Node next = cur.children.get(lbl);
      if (next == null) {
        next = new Node();
        cur.children.put(internLabel(lbl), next);
        totalNodes++;
      }
      cur = next;
    }
    boolean added = false;
    if (exception) {
      if (exactOnly) {
        added = !cur.exactAllow;
        cur.exactAllow = true;
      } else {
        added = !cur.wildcardAllow;
        cur.wildcardAllow = true;
      }
      cur.allowSources |= mask;
    } else {
      if (exactOnly) {
        added = !cur.exactBlock;
        cur.exactBlock = true;
      } else {
        added = !cur.wildcardBlock;
        cur.wildcardBlock = true;
      }
      cur.blockSources |= mask;
    }
    if (cur.primarySource == null) cur.primarySource = sourceName;
    if (added) uniqueRules++;
    return added;
  }

  synchronized Match lookup(String host) {
    if (host == null || host.isEmpty()) return null;
    String[] labels = host.toLowerCase(Locale.ROOT).split("\\.", -1);
    Node cur = root;
    Match bestAllow = null;
    Match bestBlock = null;
    StringBuilder matched = new StringBuilder();
    for (int i = labels.length - 1; i >= 0; i--) {
      if (cur.children == null) break;
      Node next = cur.children.get(labels[i]);
      if (next == null) break;
      if (matched.length() > 0) matched.insert(0, '.');
      matched.insert(0, labels[i]);
      cur = next;
      boolean isExact = (i == 0);
      if (cur.wildcardAllow || (isExact && cur.exactAllow)) {
        String r = (isExact && cur.exactAllow ? "=" : "") + matched;
        bestAllow =
            new Match(
                r,
                isExact && cur.exactAllow,
                true,
                cur.allowSources,
                firstSource(cur.allowSources, cur.primarySource));
      }
      if (cur.wildcardBlock || (isExact && cur.exactBlock)) {
        String r = (isExact && cur.exactBlock ? "=" : "") + matched;
        bestBlock =
            new Match(
                r,
                isExact && cur.exactBlock,
                false,
                cur.blockSources,
                firstSource(cur.blockSources, cur.primarySource));
      }
    }
    if (bestAllow != null) return bestAllow;
    return bestBlock;
  }

  private String firstSource(int mask, String fallback) {
    for (int i = 0; i < 32; i++) {
      if ((mask & (1 << i)) != 0 && sourceNames[i] != null) return sourceNames[i];
    }
    return fallback == null ? "Subscription" : fallback;
  }

  synchronized List<String> sourcesFor(int mask) {
    List<String> out = new ArrayList<>();
    for (int i = 0; i < 32; i++) {
      if ((mask & (1 << i)) != 0 && sourceNames[i] != null) out.add(sourceNames[i]);
    }
    return out;
  }

  synchronized int size() {
    return uniqueRules;
  }

  synchronized int nodeCount() {
    return totalNodes;
  }

  synchronized long estimateBytes() {
    // Approximate JVM object footprint per Node (~88 bytes avg with HashMap) + pooled label strings
    long nodesBytes = (long) totalNodes * 88L;
    long labelsBytes = (long) labelPool.size() * 48L;
    return nodesBytes + labelsBytes;
  }

  /** Measures actual lookup throughput across sample domains in nanoseconds per lookup. */
  long benchmarkLookupNanos(List<String> probes, int iterations) {
    if (probes == null || probes.isEmpty() || iterations <= 0) return 0;
    long start = System.nanoTime();
    int hits = 0;
    for (int i = 0; i < iterations; i++) {
      Match m = lookup(probes.get(i % probes.size()));
      if (m != null) hits++;
    }
    long elapsed = Math.max(1L, System.nanoTime() - start);
    if (hits < 0) throw new IllegalStateException();
    return elapsed / iterations;
  }
}
