package security.hush.am;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.jupiter.api.Test;

class X509SourceLogTest {
  // The chain java-spiffe logs when the client closes its X.509 source.
  private static final Throwable CANCELLED =
      new RuntimeException(
          "Cancelling X.509 Context watch",
          new RuntimeException("CANCELLED: io.grpc.Context was cancelled without error"));

  private static final Throwable UNAVAILABLE =
      new RuntimeException(
          "Cancelling X.509 Context watch", new RuntimeException("UNAVAILABLE: io exception"));

  @Test
  void aCancelledWatchIsDroppedAndOtherErrorsAreKept() {
    Logger log = SpiffeTransport.x509SourceLog();
    List<LogRecord> seen = new CopyOnWriteArrayList<>();
    Handler handler =
        new Handler() {
          @Override
          public void publish(LogRecord record) {
            seen.add(record);
          }

          @Override
          public void flush() {}

          @Override
          public void close() {}
        };
    boolean parents = log.getUseParentHandlers();
    log.addHandler(handler);
    log.setUseParentHandlers(false);
    try {
      log.log(Level.SEVERE, "Error in X509Context watcher", CANCELLED);
      log.log(Level.SEVERE, "Error in X509Context watcher", UNAVAILABLE);
    } finally {
      log.removeHandler(handler);
      log.setUseParentHandlers(parents);
    }
    assertEquals(1, seen.size());
    assertEquals(UNAVAILABLE, seen.get(0).getThrown());
  }

  @Test
  void aFilterAlreadySetStillApplies() {
    Logger log = Logger.getLogger("security.hush.am.test.quiet");
    log.setFilter(r -> !"drop me".equals(r.getMessage()));
    SpiffeTransport.quietCancelledWatch(log);
    LogRecord dropped = new LogRecord(Level.SEVERE, "drop me");
    LogRecord kept = new LogRecord(Level.SEVERE, "keep me");
    assertFalse(log.getFilter().isLoggable(dropped));
    assertTrue(log.getFilter().isLoggable(kept));
  }
}
