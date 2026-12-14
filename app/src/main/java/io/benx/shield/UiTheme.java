package io.benx.shield;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.PorterDuff;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.widget.CompoundButton;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.materialswitch.MaterialSwitch;

/** Design system tokens and modern OLED Material 3 UI builders for BenX AdShield 3.0. */
final class UiTheme {
  static final int BG_OLED = 0xFF000000;
  static final int SURFACE_GRAPHITE = 0xFF0B1118;
  static final int SURFACE_ELEVATED = 0xFF121B25;
  static final int BORDER_SUBTLE = 0xFF1D2A3A;
  static final int EMERALD = 0xFF00E699;
  static final int EMERALD_SOFT = 0x2200E699;
  static final int BLUE_ACCENT = 0xFF4DA6FF;
  static final int BLUE_SOFT = 0x224DA6FF;
  static final int AD_RED = 0xFFFF4D6A;
  static final int AD_RED_SOFT = 0x22FF4D6A;
  static final int TRACKER_ORANGE = 0xFFFFA940;
  static final int TRACKER_SOFT = 0x22FFA940;
  static final int THREAT_MAGENTA = 0xFFE056FD;
  static final int UNKNOWN_SLATE = 0xFF8AA0B8;
  static final int TEXT_PRIMARY = 0xFFF2F7FC;
  static final int TEXT_SECONDARY = 0xFFB0C2D4;
  static final int TEXT_MUTED = 0xFF6F8499;

  private UiTheme() {}

  static int dp(Context c, int n) {
    return Math.round(n * c.getResources().getDisplayMetrics().density);
  }

  static GradientDrawable cardBg(Context c, int fill, int border, int radiusDp) {
    GradientDrawable d = new GradientDrawable();
    d.setColor(fill);
    d.setCornerRadius(dp(c, radiusDp));
    if (border != 0) d.setStroke(Math.max(1, dp(c, 1)), border);
    return d;
  }

  static LinearLayout card(Context c, int fill, int border) {
    LinearLayout box = new LinearLayout(c);
    box.setOrientation(LinearLayout.VERTICAL);
    box.setBackground(cardBg(c, fill, border, 20));
    int p = dp(c, 16);
    box.setPadding(p, p, p, p);
    LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
    lp.setMargins(0, dp(c, 6), 0, dp(c, 6));
    box.setLayoutParams(lp);
    return box;
  }

  static TextView text(Context c, String s, int sp, int color, boolean bold) {
    TextView tv = new TextView(c);
    tv.setText(s);
    tv.setTextSize(sp);
    tv.setTextColor(color);
    if (bold) tv.setTypeface(Typeface.DEFAULT_BOLD);
    tv.setLineSpacing(dp(c, 3), 1.0f);
    return tv;
  }

  static TextView badge(Context c, String label, int textColor, int bgColor) {
    TextView tv = new TextView(c);
    tv.setText(label);
    tv.setTextSize(11);
    tv.setTypeface(Typeface.DEFAULT_BOLD);
    tv.setTextColor(textColor);
    tv.setBackground(cardBg(c, bgColor, 0, 100));
    tv.setPadding(dp(c, 10), dp(c, 4), dp(c, 10), dp(c, 4));
    return tv;
  }

  static ImageView iconBadge(Context c, int iconRes, int tint, int bgFill, int boxDp, int iconDp) {
    ImageView iv = new ImageView(c);
    iv.setImageResource(iconRes);
    iv.setColorFilter(tint, PorterDuff.Mode.SRC_IN);
    iv.setBackground(cardBg(c, bgFill, 0, boxDp / 2));
    int pad = dp(c, (boxDp - iconDp) / 2);
    iv.setPadding(pad, pad, pad, pad);
    iv.setLayoutParams(new LinearLayout.LayoutParams(dp(c, boxDp), dp(c, boxDp)));
    return iv;
  }

  static MaterialButton actionButton(
      Context c, String label, int bgColor, int textColor, Runnable onClick) {
    MaterialButton b = new MaterialButton(c);
    b.setText(label);
    b.setAllCaps(false);
    b.setMinHeight(dp(c, 48));
    b.setCornerRadius(dp(c, 14));
    b.setTextSize(14);
    b.setBackgroundTintList(ColorStateList.valueOf(bgColor));
    b.setTextColor(textColor);
    b.setStrokeColor(ColorStateList.valueOf(BORDER_SUBTLE));
    b.setStrokeWidth(bgColor == SURFACE_GRAPHITE || bgColor == SURFACE_ELEVATED ? dp(c, 1) : 0);
    b.setGravity(Gravity.CENTER_VERTICAL | Gravity.START);
    b.setOnClickListener(v -> onClick.run());
    return b;
  }

  static MaterialButton iconButton(
      Context c, String label, int iconRes, int bgColor, int textColor, Runnable onClick) {
    MaterialButton b = actionButton(c, label, bgColor, textColor, onClick);
    b.setIconResource(iconRes);
    b.setIconSize(dp(c, 18));
    b.setIconPadding(dp(c, 8));
    b.setIconTint(ColorStateList.valueOf(textColor));
    b.setGravity(Gravity.CENTER);
    return b;
  }

  static EditText styledInput(Context c, String hint) {
    EditText et = new EditText(c);
    et.setHint(hint);
    et.setTextColor(TEXT_PRIMARY);
    et.setHintTextColor(TEXT_MUTED);
    et.setTextSize(14);
    et.setSingleLine(true);
    et.setBackground(cardBg(c, SURFACE_ELEVATED, BORDER_SUBTLE, 14));
    et.setPadding(dp(c, 14), dp(c, 12), dp(c, 14), dp(c, 12));
    LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
    lp.setMargins(0, dp(c, 4), 0, dp(c, 6));
    et.setLayoutParams(lp);
    return et;
  }

  static LinearLayout switchCard(
      Context c,
      String title,
      String subtitle,
      boolean checked,
      CompoundButton.OnCheckedChangeListener onChange) {
    LinearLayout row = card(c, SURFACE_GRAPHITE, BORDER_SUBTLE);
    row.setOrientation(LinearLayout.HORIZONTAL);
    row.setGravity(Gravity.CENTER_VERTICAL);
    LinearLayout textCol = new LinearLayout(c);
    textCol.setOrientation(LinearLayout.VERTICAL);
    textCol.addView(text(c, title, 14, TEXT_PRIMARY, true));
    if (subtitle != null && !subtitle.isEmpty()) {
      textCol.addView(text(c, subtitle, 12, TEXT_SECONDARY, false));
    }
    row.addView(textCol, new LinearLayout.LayoutParams(0, -2, 1f));

    MaterialSwitch sw = new MaterialSwitch(c);
    sw.setChecked(checked);
    sw.setTrackTintList(
        new ColorStateList(
            new int[][] {{android.R.attr.state_checked}, {}},
            new int[] {EMERALD_SOFT, SURFACE_ELEVATED}));
    sw.setThumbTintList(
        new ColorStateList(
            new int[][] {{android.R.attr.state_checked}, {}},
            new int[] {EMERALD, TEXT_MUTED}));
    sw.setOnCheckedChangeListener(onChange);
    row.addView(sw);
    row.setOnClickListener(v -> sw.toggle());
    return row;
  }

  static LinearLayout moduleCard(
      Context c, int iconRes, int accent, String title, String subtitle, Runnable onClick) {
    LinearLayout box = new LinearLayout(c);
    box.setOrientation(LinearLayout.VERTICAL);
    box.setBackground(cardBg(c, SURFACE_GRAPHITE, BORDER_SUBTLE, 20));
    box.setPadding(dp(c, 14), dp(c, 14), dp(c, 14), dp(c, 14));
    box.setMinimumHeight(dp(c, 102));
    box.setClickable(true);
    box.setFocusable(true);
    box.setOnClickListener(v -> onClick.run());

    int softBg = (accent & 0x00FFFFFF) | 0x20000000;
    box.addView(iconBadge(c, iconRes, accent, softBg, 38, 20));
    box.addView(spacer(c, 10));

    TextView tvTitle = text(c, title, 14, TEXT_PRIMARY, true);
    tvTitle.setMaxLines(1);
    tvTitle.setEllipsize(TextUtils.TruncateAt.END);
    box.addView(tvTitle);

    TextView tvSub = text(c, subtitle, 11, TEXT_MUTED, false);
    tvSub.setMaxLines(1);
    tvSub.setEllipsize(TextUtils.TruncateAt.END);
    box.addView(tvSub);
    return box;
  }

  static LinearLayout navTab(
      Context c, String label, int iconRes, boolean selected, Runnable onClick) {
    LinearLayout tab = new LinearLayout(c);
    tab.setOrientation(LinearLayout.VERTICAL);
    tab.setGravity(Gravity.CENTER);
    tab.setClickable(true);
    tab.setFocusable(true);
    tab.setOnClickListener(v -> onClick.run());

    ImageView iv = new ImageView(c);
    iv.setImageResource(iconRes);
    iv.setColorFilter(selected ? EMERALD : TEXT_MUTED, PorterDuff.Mode.SRC_IN);
    iv.setBackground(cardBg(c, selected ? EMERALD_SOFT : Color.TRANSPARENT, 0, 100));
    iv.setPadding(dp(c, 16), dp(c, 4), dp(c, 16), dp(c, 4));
    tab.addView(iv, new LinearLayout.LayoutParams(dp(c, 54), dp(c, 30)));

    TextView tv = text(c, label, 11, selected ? EMERALD : TEXT_MUTED, selected);
    tv.setGravity(Gravity.CENTER);
    tv.setPadding(0, dp(c, 2), 0, 0);
    tab.addView(tv);
    return tab;
  }

  static View spacer(Context c, int heightDp) {
    View v = new View(c);
    v.setLayoutParams(new LinearLayout.LayoutParams(-1, dp(c, heightDp)));
    return v;
  }

  static String formatBytes(long bytes) {
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1024 * 1024) return String.format(java.util.Locale.ROOT, "%.1f KB", bytes / 1024.0);
    if (bytes < 1024L * 1024 * 1024)
      return String.format(java.util.Locale.ROOT, "%.1f MB", bytes / (1024.0 * 1024.0));
    return String.format(java.util.Locale.ROOT, "%.2f GB", bytes / (1024.0 * 1024.0 * 1024.0));
  }

  static int colorForResult(String result) {
    if (result == null) return UNKNOWN_SLATE;
    return switch (result) {
      case "Threat" -> THREAT_MAGENTA;
      case "Ad", "Hosts", "Custom", "IP Block", "Firewall" -> AD_RED;
      case "Tracker", "Bypass DNS", "QUIC Fallback" -> TRACKER_ORANGE;
      case "Allowed" -> EMERALD;
      case "Failure" -> Color.GRAY;
      default -> BLUE_ACCENT;
    };
  }
}
