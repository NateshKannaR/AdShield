package io.benx.shield;
import androidx.test.platform.app.InstrumentationRegistry;
import androidx.room.Room;
import java.util.Set;
import org.junit.Test;
import static org.junit.Assert.*;
public class StorageTest {
 @Test public void overrideAndPrune()throws Exception{
  var c=InstrumentationRegistry.getInstrumentation().getTargetContext();
  Lists.load(c);var p=c.getSharedPreferences("test",0);
  p.edit().putStringSet("deny",Set.of("example.org")).putStringSet("allow",Set.of("=safe.example.org")).commit();
  assertEquals("Allowed",Lists.verdict(p,"safe.example.org"));
  assertEquals("Custom",Lists.verdict(p,"other.example.org"));
  try(History db=Room.inMemoryDatabaseBuilder(c,History.class).build()){
   db.events().add(new History.Event());db.events().prune(1);assertTrue(db.events().recent().isEmpty());
  }
 }
}
