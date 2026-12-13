package io.benx.shield;

import static org.junit.Assert.*;

import android.content.*;
import androidx.test.platform.app.InstrumentationRegistry;
import java.util.Set;
import org.junit.Test;

public class DeviceTest {
  @Test
  public void navigation() {
    var runner = InstrumentationRegistry.getInstrumentation();
    Context c = runner.getTargetContext();
    Main main =
        (Main)
            runner.startActivitySync(
                new Intent(c, Main.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
    runner.runOnMainSync(
        () -> {
          try {
            for (int n = 0; n < Main.pages.length; n++) {
              main.show(n);
              assertEquals(n, main.page);
              assertNotNull(main.root);
            }
          } finally {
            main.finish();
          }
        });
  }

  @Test
  public void aliasOverride() {
    var c = InstrumentationRegistry.getInstrumentation().getTargetContext();
    var p = c.getSharedPreferences("aliasTest", 0);
    p.edit()
        .clear()
        .putString("mode", "Strict")
        .putStringSet("deny", Set.of("ads.example"))
        .commit();
    Dns d =
        new Dns(
            new byte[] {
              0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 119, 119, 119, 7, 101, 120, 97, 109, 112, 108,
              101, 0, 0, 1, 0, 1
            });
    byte[] rr = {-64, 12, 0, 5, 0, 1, 0, 0, 0, 40, 0, 6, 3, 97, 100, 115, -64, 16};
    byte[] r = java.util.Arrays.copyOf(d.error(0), d.end + rr.length);
    System.arraycopy(rr, 0, r, d.end, rr.length);
    r[7] = 1;
    assertFalse(Policy.follow(p, Policy.decide(p, d.host), d, r).permitted());
    p.edit().putStringSet("allow", Set.of("=www.example")).commit();
    assertTrue(Policy.follow(p, Policy.decide(p, d.host), d, r).permitted());
  }

  @Test
  public void migration() {
    Context c = InstrumentationRegistry.getInstrumentation().getTargetContext();
    String name = "migration-test";
    c.deleteDatabase(name);
    try (var db = c.openOrCreateDatabase(name, 0, null)) {
      db.execSQL(
          "CREATE TABLE Event(id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,time INTEGER NOT"
              + " NULL,host TEXT,result TEXT)");
      db.execSQL("INSERT INTO Event(time,result) VALUES(1,'Allowed')");
      db.setVersion(1);
    }
    var room =
        androidx.room.Room.databaseBuilder(c, History.class, name)
            .addMigrations(History.UPGRADE)
            .build();
    try {
      assertEquals("Allowed", room.events().recent().get(0).result);
    } finally {
      room.close();
      c.deleteDatabase(name);
    }
  }
}
