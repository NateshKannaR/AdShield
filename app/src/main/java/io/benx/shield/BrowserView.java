package io.benx.shield;

import android.app.AlertDialog;
import android.content.Context;
import android.os.Message;
import android.view.Gravity;
import android.webkit.*;
import android.widget.*;
import com.google.android.material.button.MaterialButton;
import java.io.ByteArrayInputStream;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Layer 4 Protected Private Browser (WebView). Implements EasyList/EasyPrivacy network request
 * filtering, browser-scoped CSS cosmetic hiding, popup suppression, tracker/third-party cookie
 * blocking, per-site exceptions, website compatibility mode, and optional JavaScript controls.
 */
final class BrowserView {
  final Main main;
  WebView web;
  final Set<String> siteExceptions = ConcurrentHashMap.newKeySet();
  final List<String> pageBlockedLog = Collections.synchronizedList(new ArrayList<>());
  final AtomicInteger pageRequestsBlocked = new AtomicInteger();
  final AtomicInteger pageElementsHidden = new AtomicInteger();
  boolean scriptsEnabled;
  boolean compatMode;
  String currentHost = "";

  BrowserView(Main m) {
    this.main = m;
  }

  void mount(LinearLayout root) {
    LinearLayout noticeCard = UiTheme.card(main, UiTheme.SURFACE_GRAPHITE, UiTheme.BORDER_SUBTLE);
    noticeCard.addView(
        UiTheme.text(
            main,
            "HTTPS-only Private Browser • Third-party cookies blocked • Popups suppressed. Cosmetic element hiding applies only inside this browser.",
            12,
            UiTheme.TEXT_SECONDARY,
            false));
    root.addView(noticeCard);

    LinearLayout navRow = new LinearLayout(main);
    navRow.setOrientation(LinearLayout.HORIZONTAL);
    navRow.setGravity(Gravity.CENTER_VERTICAL);
    EditText urlInput = UiTheme.styledInput(main, "https://example.org");
    LinearLayout.LayoutParams urlLp = new LinearLayout.LayoutParams(0, -2, 1f);
    urlLp.setMargins(0, 0, main.dp(8), 0);
    navRow.addView(urlInput, urlLp);

    MaterialButton goBtn =
        UiTheme.actionButton(
            main,
            "Open",
            UiTheme.EMERALD,
            0xFF002418,
            () -> loadEntered(urlInput.getText().toString()));
    navRow.addView(goBtn);
    root.addView(navRow);

    TextView shieldStatus =
        UiTheme.text(main, "Page Shield: 0 blocked • 0 CSS rules", 12, UiTheme.EMERALD, true);
    shieldStatus.setPadding(0, main.dp(6), 0, main.dp(6));
    root.addView(shieldStatus);

    final CheckBox jsBox = new CheckBox(main);
    HorizontalScrollView controlsScroll = new HorizontalScrollView(main);
    controlsScroll.setHorizontalScrollBarEnabled(false);
    LinearLayout controls = new LinearLayout(main);
    controls.setOrientation(LinearLayout.HORIZONTAL);
    controls.addView(
        UiTheme.iconButton(
            main,
            "Back",
            R.drawable.ic_back,
            UiTheme.SURFACE_ELEVATED,
            UiTheme.TEXT_PRIMARY,
            () -> {
              if (web != null && web.canGoBack()) web.goBack();
            }));
    controls.addView(
        UiTheme.iconButton(
            main,
            "Reload",
            R.drawable.ic_mod_recovery,
            UiTheme.SURFACE_ELEVATED,
            UiTheme.TEXT_PRIMARY,
            () -> {
              if (web != null) web.reload();
            }));
    controls.addView(
        UiTheme.iconButton(
            main,
            "Site Shield",
            R.drawable.ic_nav_shield,
            UiTheme.SURFACE_ELEVATED,
            UiTheme.BLUE_ACCENT,
            () -> showSiteShieldDialog(urlInput.getText().toString(), shieldStatus)));
    controls.addView(
        UiTheme.iconButton(
            main,
            "YT Web",
            R.drawable.ic_play,
            UiTheme.SURFACE_ELEVATED,
            UiTheme.EMERALD,
            () -> {
              urlInput.setText("https://m.youtube.com");
              if (!scriptsEnabled) {
                jsBox.setChecked(true);
              }
              loadEntered("https://m.youtube.com");
            }));
    controls.addView(
        UiTheme.actionButton(
            main,
            "Wipe",
            UiTheme.SURFACE_ELEVATED,
            UiTheme.AD_RED,
            () -> main.show(7)));
    controlsScroll.addView(controls);
    root.addView(controlsScroll);

    jsBox.setText("Enable JavaScript & cosmetic element hiding for this session");
    jsBox.setTextColor(UiTheme.TEXT_PRIMARY);
    jsBox.setMinHeight(main.dp(48));
    root.addView(jsBox);

    web = new WebView(main);
    CookieManager cm = CookieManager.getInstance();
    cm.setAcceptCookie(false);
    cm.setAcceptThirdPartyCookies(web, false);
    WebSettings s = web.getSettings();
    s.setSupportMultipleWindows(true);
    s.setJavaScriptCanOpenWindowsAutomatically(false);
    s.setJavaScriptEnabled(false);
    s.setAllowFileAccess(false);
    s.setAllowContentAccess(false);
    s.setCacheMode(WebSettings.LOAD_NO_CACHE);

    jsBox.setOnCheckedChangeListener(
        (v, on) -> {
          scriptsEnabled = on;
          s.setJavaScriptEnabled(on);
          web.reload();
        });

    web.setWebChromeClient(
        new WebChromeClient() {
          @Override
          public boolean onCreateWindow(
              WebView view, boolean dialog, boolean gesture, Message result) {
            main.runOnUiThread(() -> main.toast("Popup window suppressed by BenX Browser"));
            return false;
          }
        });

    web.setWebViewClient(
        new WebViewClient() {
          @Override
          public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
            String u = r.getUrl().toString();
            if (!u.startsWith("https://")) {
              main.runOnUiThread(() -> main.toast("Blocked non-HTTPS navigation"));
              return true;
            }
            return isBlocked(u, currentHost);
          }

          @Override
          public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest r) {
            String u = r.getUrl().toString();
            if (isBlocked(u, currentHost)) {
              int total = pageRequestsBlocked.incrementAndGet();
              if (pageBlockedLog.size() < 40) pageBlockedLog.add(u);
              main.runOnUiThread(
                  () ->
                      shieldStatus.setText(
                          "Page Shield: "
                              + total
                              + " blocked • "
                              + pageElementsHidden.get()
                              + " CSS rules"));
              return new WebResourceResponse(
                  "text/plain", "UTF-8", new ByteArrayInputStream(new byte[0]));
            }
            return null;
          }

          @Override
          public void onPageFinished(WebView v, String u) {
            if (v != web) return;
            try {
              currentHost = Dns.normalize(android.net.Uri.parse(u).getHost());
              urlInput.setText(u);
            } catch (Exception ignored) {
            }
            if (!scriptsEnabled || compatMode || siteExceptions.contains(currentHost)) return;
            String css = SubscriptionManager.browserEngine.cosmeticCssForHost(currentHost);
            if (!css.isEmpty()) {
              String escaped =
                  css.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "");
              int selCount = css.split(",").length;
              pageElementsHidden.set(selCount);
              shieldStatus.setText(
                  "Page Shield: "
                      + pageRequestsBlocked.get()
                      + " blocked • "
                      + selCount
                      + " CSS rules");
              v.evaluateJavascript(
                  "(()=>{let s=document.getElementById('benx-cosmetic');"
                      + "if(!s){s=document.createElement('style');s.id='benx-cosmetic';document.head?.appendChild(s)}"
                      + "s.textContent='"
                      + escaped
                      + "'})()",
                  null);
            }
          }
        });

    root.addView(web, -1, main.dp(540));
  }

  private void loadEntered(String raw) {
    String u = raw.trim();
    if (u.isEmpty()) return;
    if (!u.contains("://")) u = "https://" + u;
    try {
      android.net.Uri uri = android.net.Uri.parse(u);
      String host = Dns.normalize(uri.getHost());
      if (!"https".equals(uri.getScheme()) || uri.getUserInfo() != null) {
        main.toast("HTTPS without credentials required");
        return;
      }
      currentHost = host;
      pageRequestsBlocked.set(0);
      pageElementsHidden.set(0);
      pageBlockedLog.clear();
      if (isBlocked(u, host)) {
        main.toast("Destination blocked by active filter policy");
        return;
      }
      if (web != null) web.loadUrl(u);
    } catch (Exception e) {
      main.toast("Invalid URL");
    }
  }

  private boolean isBlocked(String url, String pageHost) {
    try {
      android.net.Uri u = android.net.Uri.parse(url);
      if (!"https".equals(u.getScheme()) || u.getUserInfo() != null) return true;
      String reqHost = Dns.normalize(u.getHost());
      if (siteExceptions.contains(reqHost) || (pageHost != null && siteExceptions.contains(pageHost) && compatMode)) {
        return false;
      }
      if (!Policy.decide(main.prefs, reqHost).permitted()) return true;
      if (Policy.enabled(main.prefs, "browser_filter") && !compatMode) {
        return SubscriptionManager.browserEngine.evaluateRequest(url, reqHost, pageHost).blocked();
      }
      return false;
    } catch (Exception e) {
      return true;
    }
  }

  private void showSiteShieldDialog(String enteredUrl, TextView statusLabel) {
    String host = currentHost;
    if (host.isEmpty()) {
      try {
        String u = enteredUrl.contains("://") ? enteredUrl : "https://" + enteredUrl;
        host = Dns.normalize(android.net.Uri.parse(u).getHost());
      } catch (Exception ignored) {
      }
    }
    final String resolvedHost = host;
    String targetHost = resolvedHost.isEmpty() ? "current site" : resolvedHost;
    StringBuilder details = new StringBuilder();
    details.append("Host: ").append(targetHost).append("\n");
    details.append("Compatibility mode: ").append(compatMode ? "ON" : "OFF").append("\n");
    details.append("Session exception: ").append(siteExceptions.contains(targetHost) ? "Allowed" : "Protected").append("\n");
    details.append("Blocked sub-requests: ").append(pageRequestsBlocked.get()).append("\n");
    details.append("Cosmetic rules injected: ").append(pageElementsHidden.get()).append("\n\n");
    synchronized (pageBlockedLog) {
      int shown = 0;
      for (String item : pageBlockedLog) {
        if (shown++ >= 8) break;
        details.append("• ").append(item).append("\n");
      }
    }
    new AlertDialog.Builder(main)
        .setTitle("Site Shield Controls")
        .setMessage(details.toString())
        .setPositiveButton(
            siteExceptions.contains(targetHost) ? "Re-enable blocking" : "Allow site (session)",
            (d, w) -> {
              if (!resolvedHost.isEmpty()) {
                if (siteExceptions.contains(resolvedHost)) siteExceptions.remove(resolvedHost);
                else siteExceptions.add(resolvedHost);
                if (web != null) web.reload();
              }
            })
        .setNeutralButton(
            compatMode ? "Disable Compat Mode" : "Compat Mode",
            (d, w) -> {
              compatMode = !compatMode;
              if (web != null) web.reload();
            })
        .setNegativeButton("Close", null)
        .show();
  }

  void clear() {
    if (web == null) return;
    scriptsEnabled = false;
    compatMode = false;
    siteExceptions.clear();
    pageBlockedLog.clear();
    web.stopLoading();
    web.clearHistory();
    web.clearCache(true);
    CookieManager.getInstance().removeAllCookies(null);
    WebStorage.getInstance().deleteAllData();
    if (web.getParent() instanceof LinearLayout parent) parent.removeView(web);
    web.destroy();
    web = null;
  }
}
