package io.benx.shield;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;

/** Quick Settings protection tile to inspect and toggle BenX AdShield 3.0 protection. */
public class ShieldTileService extends TileService {
  static void requestSync(Context c) {
    try {
      requestListeningState(c, new ComponentName(c, ShieldTileService.class));
    } catch (Exception ignored) {
    }
  }

  @Override
  public void onStartListening() {
    super.onStartListening();
    updateTile();
  }

  @Override
  public void onClick() {
    super.onClick();
    if (Guard.since != 0) {
      Guard.stop(this);
    } else if (VpnService.prepare(this) == null) {
      startForegroundService(new Intent(this, Guard.class));
    } else {
      startActivityAndCollapse(
          new Intent(this, Main.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
    }
    updateTile();
  }

  private void updateTile() {
    Tile tile = getQsTile();
    if (tile == null) return;
    boolean active = Guard.since != 0;
    tile.setState(active ? Tile.STATE_ACTIVE : Tile.STATE_INACTIVE);
    tile.setLabel(active ? "AdShield On" : "AdShield Off");
    tile.setSubtitle(
        active
            ? Policy.canonicalMode(Lists.prefs(this)) + " • " + Guard.blocked.get()
            : "Tap to protect");
    tile.updateTile();
  }
}
