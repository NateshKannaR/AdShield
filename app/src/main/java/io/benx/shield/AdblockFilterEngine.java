package io.benx.shield;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Layer 4 Protected Browser filter engine supporting EasyList/EasyPrivacy network rules and
 * cosmetic CSS element hiding rules (strictly scoped to BenX's own Private Browser). Separates
 * browser-only cosmetic and path rules cleanly from DNS rules.
 */
final class AdblockFilterEngine {
  record NetworkRule(
      String raw,
      String pattern,
      boolean exception,
      boolean domainAnchored,
      boolean thirdPartyOnly,
      boolean firstPartyOnly,
      Set<String> includeDomains,
      Set<String> excludeDomains,
      String source) {
    boolean matches(String urlLower, String reqHost, String pageHost, boolean isThirdParty) {
      if (thirdPartyOnly && !isThirdParty) return false;
      if (firstPartyOnly && isThirdParty) return false;
      if (!includeDomains.isEmpty() && (pageHost == null || !matchesAnyDomain(includeDomains, pageHost))) {
        return false;
      }
      if (!excludeDomains.isEmpty() && pageHost != null && matchesAnyDomain(excludeDomains, pageHost)) {
        return false;
      }
      if (domainAnchored) {
        if (reqHost == null) return false;
        int slash = pattern.indexOf('/');
        String ruleHost = slash > 0 ? pattern.substring(0, slash) : pattern;
        if (!reqHost.equals(ruleHost) && !reqHost.endsWith("." + ruleHost)) return false;
        if (slash > 0) {
          String pathPart = pattern.substring(slash);
          int hostEnd = urlLower.indexOf(reqHost) + reqHost.length();
          return hostEnd <= urlLower.length() && urlLower.substring(hostEnd).contains(pathPart);
        }
        return true;
      }
      return urlLower.contains(pattern);
    }
  }

  record CosmeticRule(
      String selector, boolean exception, Set<String> includeDomains, Set<String> excludeDomains) {
    boolean appliesTo(String pageHost) {
      if (!excludeDomains.isEmpty() && pageHost != null && matchesAnyDomain(excludeDomains, pageHost)) {
        return false;
      }
      return includeDomains.isEmpty()
          || (pageHost != null && matchesAnyDomain(includeDomains, pageHost));
    }
  }

  record Decision(boolean blocked, String reason, String matchedRule) {}

  private final List<NetworkRule> networkBlocks = new ArrayList<>();
  private final List<NetworkRule> networkAllows = new ArrayList<>();
  private DomainTrie domainTrie = new DomainTrie();
  private final List<CosmeticRule> cosmeticBlocks = new ArrayList<>();
  private final List<CosmeticRule> cosmeticAllows = new ArrayList<>();
  private int parsedNetworkCount;
  private int parsedCosmeticCount;

  private static final List<String> DEFAULT_COSMETIC_SELECTORS =
      List.of(
          ".advertisement",
          "ins.adsbygoogle",
          "[id^=\"ad-slot\"]",
          "[id^=\"google_ads_iframe\"]",
          ".ad-banner",
          ".ad-container",
          ".ad-wrapper",
          "[data-ad-slot]",
          "[data-ad-client]",
          ".sponsored-post",
          ".taboola-widget",
          ".OUTBRAIN",
          "ytd-ad-slot-renderer",
          "ytm-promoted-sparkles-web-renderer",
          "ytm-companion-slot-renderer",
          "ytd-display-ad-renderer",
          "ytd-promoted-video-renderer",
          ".ytp-ad-module",
          ".ytp-ad-overlay-container");

  static boolean matchesAnyDomain(Set<String> domains, String host) {
    String cur = host;
    while (true) {
      if (domains.contains(cur)) return true;
      int dot = cur.indexOf('.');
      if (dot < 0) return false;
      cur = cur.substring(dot + 1);
    }
  }

  synchronized void clear() {
    networkBlocks.clear();
    networkAllows.clear();
    domainTrie = new DomainTrie();
    cosmeticBlocks.clear();
    cosmeticAllows.clear();
    parsedNetworkCount = 0;
    parsedCosmeticCount = 0;
  }

  synchronized void parseStream(InputStream in, String sourceName, int maxRules) throws IOException {
    try (BufferedReader reader =
        new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
      String line;
      int count = 0;
      while ((line = reader.readLine()) != null && count < maxRules) {
        String s = line.trim();
        if (s.isEmpty() || s.startsWith("!") || s.startsWith("[")) continue;
        // Cosmetic hiding or exception rule
        int hideIdx = s.indexOf("##");
        int unhideIdx = s.indexOf("#@#");
        if (unhideIdx >= 0 || (hideIdx >= 0 && !s.contains("#?#") && !s.contains("#$#"))) {
          boolean ex = unhideIdx >= 0;
          int split = ex ? unhideIdx : hideIdx;
          int sepLen = ex ? 3 : 2;
          String domainPart = s.substring(0, split).trim();
          String selector = s.substring(split + sepLen).trim();
          if (selector.isEmpty() || selector.length() > 300 || selector.contains("</style")) continue;
          Set<String> inc = new HashSet<>();
          Set<String> exc = new HashSet<>();
          if (!domainPart.isEmpty()) parseDomainList(domainPart, inc, exc);
          CosmeticRule cr = new CosmeticRule(selector, ex, inc, exc);
          if (ex) cosmeticAllows.add(cr);
          else if (cosmeticBlocks.size() < 25000) cosmeticBlocks.add(cr);
          parsedCosmeticCount++;
          count++;
          continue;
        }
        // Skip unsupported extended cosmetic/snippet syntax safely
        if (s.contains("#?#") || s.contains("#$#") || s.contains("#%#")) continue;

        boolean exception = s.startsWith("@@");
        String body = exception ? s.substring(2) : s;
        String optionsPart = "";
        int optSep = body.lastIndexOf('$');
        if (optSep > 0 && !body.substring(optSep).contains("/")) {
          optionsPart = body.substring(optSep + 1);
          body = body.substring(0, optSep);
        }
        if (body.length() < 4 || body.startsWith("/") && body.endsWith("/")) continue;

        boolean thirdParty = false, firstParty = false;
        Set<String> inc = new HashSet<>();
        Set<String> exc = new HashSet<>();
        boolean unsupportedOpt = false;
        if (!optionsPart.isEmpty()) {
          for (String opt : optionsPart.split(",")) {
            String o = opt.trim().toLowerCase(Locale.ROOT);
            if (o.equals("third-party") || o.equals("3p")) thirdParty = true;
            else if (o.equals("~third-party") || o.equals("~3p") || o.equals("1p")) firstParty = true;
            else if (o.startsWith("domain=")) {
              parseDomainList(o.substring(7).replace('|', ','), inc, exc);
            } else if (o.equals("popup") || o.equals("csp") || o.equals("rewrite")) {
              unsupportedOpt = true;
            }
          }
        }
        if (unsupportedOpt) continue;

        // Pure ||domain^ rule with no path/options goes into the ultra-fast DomainTrie
        if (optionsPart.isEmpty()
            && body.startsWith("||")
            && body.endsWith("^")
            && !body.contains("*")) {
          String dom = body.substring(2, body.length() - 1).toLowerCase(Locale.ROOT);
          if (isValidSimpleDomain(dom)) {
            domainTrie.add(dom, false, exception, 7, sourceName);
            parsedNetworkCount++;
            count++;
            continue;
          }
        }

        boolean domainAnchored = body.startsWith("||");
        String pat = domainAnchored ? body.substring(2) : body;
        if (pat.startsWith("|")) pat = pat.substring(1);
        if (pat.endsWith("^") || pat.endsWith("|")) pat = pat.substring(0, pat.length() - 1);
        pat = pat.replace("^", "/").replace("*", "");
        if (pat.length() < 4) continue;
        NetworkRule nr =
            new NetworkRule(
                s,
                pat.toLowerCase(Locale.ROOT),
                exception,
                domainAnchored,
                thirdParty,
                firstParty,
                inc,
                exc,
                sourceName);
        if (exception) networkAllows.add(nr);
        else if (networkBlocks.size() < 40000) networkBlocks.add(nr);
        parsedNetworkCount++;
        count++;
      }
    }
  }

  private static void parseDomainList(String spec, Set<String> inc, Set<String> exc) {
    for (String part : spec.split(",")) {
      String d = part.trim().toLowerCase(Locale.ROOT);
      if (d.isEmpty()) continue;
      if (d.startsWith("~")) exc.add(d.substring(1));
      else inc.add(d);
    }
  }

  private static boolean isValidSimpleDomain(String dom) {
    if (dom.length() < 3 || dom.length() > 253 || !dom.contains(".")) return false;
    for (int i = 0; i < dom.length(); i++) {
      char c = dom.charAt(i);
      if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_'))
        return false;
    }
    return true;
  }

  synchronized Decision evaluateRequest(String url, String reqHost, String pageHost) {
    String lowerUrl = url == null ? "" : url.toLowerCase(Locale.ROOT);
    boolean isThirdParty =
        reqHost != null && pageHost != null && !sameRegistrableHint(reqHost, pageHost);

    for (NetworkRule allow : networkAllows) {
      if (allow.matches(lowerUrl, reqHost, pageHost, isThirdParty)) {
        return new Decision(false, "Browser exception (" + allow.source + ")", allow.raw);
      }
    }
    if (reqHost != null) {
      DomainTrie.Match tm = domainTrie.lookup(reqHost);
      if (tm != null) {
        if (tm.exception()) {
          return new Decision(false, "Browser domain exception (" + tm.primarySource() + ")", tm.rule());
        }
        return new Decision(true, "Browser filter (" + tm.primarySource() + ")", tm.rule());
      }
    }
    for (NetworkRule block : networkBlocks) {
      if (block.matches(lowerUrl, reqHost, pageHost, isThirdParty)) {
        return new Decision(true, "Browser URL filter (" + block.source + ")", block.raw);
      }
    }
    return new Decision(false, "Allowed", "");
  }

  private static boolean sameRegistrableHint(String a, String b) {
    if (a.equals(b)) return true;
    return a.endsWith("." + b) || b.endsWith("." + a);
  }

  /**
   * Builds a safe CSS stylesheet string of cosmetic selectors for the given page host, capped at
   * 350 selectors for fast WebView injection.
   */
  synchronized String cosmeticCssForHost(String pageHost) {
    Set<String> suppressed = new HashSet<>();
    for (CosmeticRule ex : cosmeticAllows) {
      if (ex.appliesTo(pageHost)) suppressed.add(ex.selector);
    }
    LinkedHashSet<String> selectors = new LinkedHashSet<>();
    for (String base : DEFAULT_COSMETIC_SELECTORS) {
      if (!suppressed.contains(base)) selectors.add(base);
    }
    for (CosmeticRule cr : cosmeticBlocks) {
      if (selectors.size() >= 350) break;
      if (!suppressed.contains(cr.selector) && cr.appliesTo(pageHost)) {
        selectors.add(cr.selector);
      }
    }
    if (selectors.isEmpty()) return "";
    return String.join(",", selectors) + "{display:none!important;visibility:hidden!important}";
  }

  synchronized int networkRuleCount() {
    return parsedNetworkCount;
  }

  synchronized int cosmeticRuleCount() {
    return parsedCosmeticCount + DEFAULT_COSMETIC_SELECTORS.size();
  }

  synchronized int parsedRuleCount() {
    return parsedNetworkCount + parsedCosmeticCount;
  }
}
