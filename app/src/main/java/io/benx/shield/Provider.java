package io.benx.shield;

import android.content.SharedPreferences;
import java.net.*;
import java.util.*;

record Provider(String name, String address, String hostname, String endpoint) {
  static final List<Provider> ALL =
      List.of(
          new Provider("Cloudflare", "1.1.1.1", "one.one.one.one", "https://1.1.1.1/dns-query"),
          new Provider("Quad9", "9.9.9.9", "dns.quad9.net", "https://dns.quad9.net/dns-query"),
          new Provider("Google", "8.8.8.8", "dns.google", "https://dns.google/dns-query"),
          new Provider(
              "AdGuard",
              "94.140.14.14",
              "dns.adguard-dns.com",
              "https://dns.adguard-dns.com/dns-query"));

  static Provider custom(String s) {
    URI uri = URI.create(s);
    Wire.check(
        "https".equals(uri.getScheme())
            && uri.getHost() != null
            && uri.getUserInfo() == null
            && uri.getFragment() == null
            && uri.getQuery() == null
            && !uri.getPath().isEmpty());
    return new Provider("Custom", null, uri.getHost(), s);
  }

  static Provider byName(String id) {
    if (id == null || id.equals("None") || id.isEmpty()) return null;
    for (Provider item : ALL) if (item.name.equals(id)) return item;
    return null;
  }

  static Provider selected(SharedPreferences p) {
    String id = p.getString("provider", "Cloudflare");
    for (Provider item : ALL) if (item.name.equals(id)) return item;
    return custom(id);
  }
}
