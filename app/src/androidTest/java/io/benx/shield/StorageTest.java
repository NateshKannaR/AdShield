package io.benx.shield;

import static org.junit.Assert.*;

import androidx.room.Room;
import androidx.test.platform.app.InstrumentationRegistry;
import java.util.Set;
import org.junit.Test;

public class StorageTest {
  @Test
  public void overrideAndPrune() throws Exception {
    var c = InstrumentationRegistry.getInstrumentation().getTargetContext();
    assertEquals("example.org", Vault.open(Vault.seal("example.org")));
    Lists.load(c);
    var p = c.getSharedPreferences("test", 0);
    p.edit()
        .putStringSet("deny", Set.of("example.org"))
        .putStringSet("allow", Set.of("=safe.example.org"))
        .commit();
    assertEquals("Allowed", Lists.verdict(p, "safe.example.org"));
    assertEquals("Custom", Lists.verdict(p, "other.example.org"));
    History db = Room.inMemoryDatabaseBuilder(c, History.class).build();
    try {
      db.events().add(new History.Event());
      db.events().prune(1);
      assertTrue(db.events().recent().isEmpty());
    } finally {
      db.close();
    }
  }
}
