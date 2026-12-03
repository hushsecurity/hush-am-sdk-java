package security.hush.am;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class HushTest {
  @AfterEach
  void reset() {
    Hush.reset();
  }

  private static HushClient someClient() {
    return new HushClient(
        new Transport("https://am.example.com", null) {
          @Override
          java.util.Map<String, String> headers(String userToken) {
            return java.util.Map.of();
          }

          @Override
          public void close() {}
        });
  }

  @Test
  void concurrentCallersShareOneClient() throws Exception {
    AtomicInteger builds = new AtomicInteger();
    CountDownLatch start = new CountDownLatch(1);
    ExecutorService pool = Executors.newFixedThreadPool(8);
    try {
      List<Future<HushClient>> results = new ArrayList<>();
      for (int i = 0; i < 8; i++) {
        results.add(
            pool.submit(
                () -> {
                  start.await();
                  return Hush.getClient(
                      () -> {
                        builds.incrementAndGet();
                        return someClient();
                      });
                }));
      }
      start.countDown();
      HushClient first = results.get(0).get(10, TimeUnit.SECONDS);
      for (Future<HushClient> r : results) {
        assertSame(first, r.get(10, TimeUnit.SECONDS));
      }
    } finally {
      pool.shutdownNow();
    }
    assertEquals(1, builds.get());
  }

  @Test
  void aFailedBuildIsTriedAgain() {
    assertThrows(
        HushConfigException.class,
        () ->
            Hush.getClient(
                () -> {
                  throw new HushConfigException("not yet");
                }));
    HushClient c = someClient();
    assertSame(c, Hush.getClient(() -> c));
  }

  @Test
  void aClosedClientIsReplaced() {
    HushClient first = Hush.getClient(HushTest::someClient);
    first.close();
    HushClient second = Hush.getClient(HushTest::someClient);
    assertNotSame(first, second);
    assertSame(second, Hush.getClient(HushTest::someClient));
  }
}
