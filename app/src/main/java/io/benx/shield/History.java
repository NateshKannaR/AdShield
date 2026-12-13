package io.benx.shield;

import android.content.Context;
import androidx.room.*;
import java.util.List;

@Database(entities = History.Event.class, version = 2, exportSchema = false)
public abstract class History extends RoomDatabase {
  @Entity
  public static class Event {
    @PrimaryKey(autoGenerate = true)
    public long id;

    public long time;
    public String host, result, detail;
  }

  @Dao
  public interface Events {
    @Insert
    void add(Event event);

    @Insert
    void batch(List<Event> events);

    @Query("SELECT result, COUNT(*) AS count FROM Event WHERE time>=:start GROUP BY result")
    List<Summary> report(long start);

    @Query("DELETE FROM Event WHERE time < :cut OR id <= (SELECT MAX(id) FROM Event)-2000")
    void prune(long cut);

    @Query("SELECT * FROM Event ORDER BY id DESC LIMIT 150")
    List<Event> recent();
  }

  public static class Summary {
    public String result;
    public int count;
  }

  static final androidx.room.migration.Migration UPGRADE =
      new androidx.room.migration.Migration(1, 2) {
        public void migrate(androidx.sqlite.db.SupportSQLiteDatabase db) {
          db.execSQL("ALTER TABLE Event ADD COLUMN detail TEXT");
        }
      };
  private static final java.util.concurrent.ScheduledExecutorService writer =
      java.util.concurrent.Executors.newSingleThreadScheduledExecutor();
  private static final java.util.ArrayDeque<Event> pending = new java.util.ArrayDeque<>();

  static synchronized void record(Context c, String host, String result, String detail) {
    if (pending.size() >= 256) return;
    Event e = new Event();
    e.host = host;
    e.result = result;
    e.detail = detail;
    e.time = System.currentTimeMillis();
    pending.add(e);
    if (pending.size() == 1)
      writer.schedule(
          () -> flush(c.getApplicationContext()), 350, java.util.concurrent.TimeUnit.MILLISECONDS);
  }

  static void flush(Context c) {
    List<Event> batch;
    synchronized (History.class) {
      batch = new java.util.ArrayList<>(pending);
      pending.clear();
    }
    try {
      for (Event e : batch) {
        e.host = Vault.seal(e.host);
        e.detail = Vault.seal(e.detail);
      }
      get(c).batch(batch);
      clean(c);
    } catch (Exception unavailable) {
      android.util.Log.w("BenX", "History batch unavailable");
    }
  }

  static synchronized void erase(Context c) {
    pending.clear();
    writer.execute(() -> get(c).prune(Long.MAX_VALUE));
  }

  abstract Events events();

  private static History instance;

  static synchronized Events get(Context c) {
    if (instance == null)
      instance =
          Room.databaseBuilder(c.getApplicationContext(), History.class, "events")
              .addMigrations(UPGRADE)
              .build();
    return instance.events();
  }

  static void clean(Context c) {
    get(c).prune(System.currentTimeMillis() - Lists.prefs(c).getInt("hours", 24) * 3600000L);
  }
}
