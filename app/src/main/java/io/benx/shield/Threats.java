package io.benx.shield;

import android.content.Context;
import android.util.AtomicFile;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Pattern;
import javax.net.ssl.HttpsURLConnection;

final class Threats {
  static volatile Set<String> hosts = Collections.emptySet();
  static volatile Set<String> light = Set.of();
  static final int LIMIT = 6000000;
  static final String URL_TEXT =
      "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.mini.txt";
  static final Pattern DOMAIN = Pattern.compile("[a-z0-9_-]{1,63}(\\.[a-z0-9_-]{1,63})+");

  static Set<String> parse(byte[] bytes) throws IOException {
    Set<String> next = new HashSet<>();
    try (BufferedReader in =
        new BufferedReader(
            new InputStreamReader(new ByteArrayInputStream(bytes), StandardCharsets.US_ASCII))) {
      if (!"[Adblock Plus]".equals(in.readLine())) throw new IOException();
      String line;
      while ((line = in.readLine()) != null) {
        if (line.isEmpty() || line.startsWith("!")) continue;
        if (!line.startsWith("||")
            || !line.endsWith("^")
            || line.length() < 6
            || line.length() > 256) throw new IOException();
        String h = line.substring(2, line.length() - 1).toLowerCase(Locale.ROOT);
        if (!DOMAIN.matcher(h).matches()) throw new IOException();
        next.add(h);
      }
    }
    if (next.size() < 20000 || next.size() > 250000) throw new IOException();
    return next;
  }

  static AtomicFile file(Context c, String id) {
    return new AtomicFile(new File(c.getFilesDir(), id));
  }

  static synchronized void load(Context c) {
    for (String key : List.of("light", "threats")) {
      if (!(key.equals("light") ? light : hosts).isEmpty()) continue;
      try {
        Set<String> parsed = parse(Lists.read(file(c, key).openRead(), LIMIT));
        if (key.equals("light")) light = parsed;
        else hosts = parsed;
      } catch (IOException ignored) {
      }
    }
  }

  static void refresh(Context c, String id) throws IOException {
    String url = id.equals("light") ? URL_TEXT.replace("tif.mini", "light") : URL_TEXT;
    HttpsURLConnection conn = (HttpsURLConnection) new URL(url).openConnection();
    conn.setInstanceFollowRedirects(false);
    conn.setConnectTimeout(8000);
    conn.setReadTimeout(20000);
    byte[] bytes;
    try {
      if (conn.getResponseCode() != 200) throw new IOException();
      bytes = Lists.read(conn.getInputStream(), LIMIT);
    } finally {
      conn.disconnect();
    }
    Set<String> next = parse(bytes);
    synchronized (Threats.class) {
      AtomicFile f = file(c, id);
      FileOutputStream out = f.startWrite();
      try {
        out.write(bytes);
        f.finishWrite(out);
      } catch (IOException e) {
        f.failWrite(out);
        throw e;
      }
      if (id.equals("light")) light = next;
      else hosts = next;
    }
  }
}
