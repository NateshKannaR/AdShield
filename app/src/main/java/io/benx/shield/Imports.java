package io.benx.shield;

import java.nio.charset.StandardCharsets;
import java.util.*;

final class Imports {
  static Set<String> parse(byte[] data) {
    Wire.check(data.length <= 262144);
    Set<String> rules = new TreeSet<>();
    for (String line : new String(data, StandardCharsets.UTF_8).split("\n")) {
      String s = line.split("#", 2)[0].trim();
      if (s.isEmpty() || s.startsWith("!") || s.equals("[Adblock Plus]")) continue;
      if (s.startsWith("||") && s.endsWith("^")) s = s.substring(2, s.length() - 1);
      else s = s.replaceFirst("^(127\\.0\\.0\\.1|0\\.0\\.0\\.0|::1)\\s+", "");
      if (s.equals("localhost")) continue;
      boolean exact = s.startsWith("=");
      String name = Dns.normalize(exact ? s.substring(1) : s);
      Wire.check(name.contains(".") && !name.matches("[0-9.]+"));
      rules.add((exact ? "=" : "") + name);
      Wire.check(rules.size() <= 5000);
    }
    Wire.check(!rules.isEmpty());
    return rules;
  }
}
