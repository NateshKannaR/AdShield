package io.benx.shield;

import android.content.Context;
import androidx.room.*;
import java.util.List;

@Database(entities = History.Event.class, version = 1, exportSchema = false)
public abstract class History extends RoomDatabase {
  @Entity
  public static class Event {
    @PrimaryKey(autoGenerate = true)
    public long id;

    public long time;
    public String host, result;
  }

  @Dao
  public interface Events {
    @Insert
    void add(Event event);

    @Query("DELETE FROM Event WHERE time < :cut OR id <= (SELECT MAX(id) FROM Event)-2000")
    void prune(long cut);

    @Query("SELECT * FROM Event ORDER BY id DESC LIMIT 150")
    List<Event> recent();
  }

  abstract Events events();

  private static History instance;

  static synchronized Events get(Context c) {
    if (instance == null)
      instance = Room.databaseBuilder(c.getApplicationContext(), History.class, "events").build();
    return instance.events();
  }

  static void clean(Context c) {
    get(c).prune(System.currentTimeMillis() - Lists.prefs(c).getInt("hours", 24) * 3600000L);
  }
}
