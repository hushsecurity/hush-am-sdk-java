package security.hush.am;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class JwtClientTest {
  private static final String SECRET = "{\"user\":\"u\"}";

  private TestServer server;
  private final AtomicInteger exchanges = new AtomicInteger();
  private final MutableClock clock = new MutableClock();
  private final CountingSource tokens = new CountingSource();

  /** Workload tokens wt-1, wt-2, ... */
  static final class CountingSource implements WorkloadTokenSource {
    final AtomicInteger calls = new AtomicInteger();
    final AtomicBoolean closed = new AtomicBoolean();

    @Override
    public String getToken() {
      return "wt-" + calls.incrementAndGet();
    }

    @Override
    public void close() {
      closed.set(true);
    }
  }

  static final class MutableClock extends Clock {
    Instant now = Instant.parse("2026-12-01T00:00:00Z");

    @Override
    public Instant instant() {
      return now;
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }
  }

  @BeforeEach
  void start() throws Exception {
    server = new TestServer(TestTls.serverContext("tls-server", null), false);
    // Session tokens s1, s2, ... valid for 300s.
    server.route(
        "POST /oauth/token",
        r ->
            new TestServer.Response(
                200,
                "{\"access_token\":\"s"
                    + exchanges.incrementAndGet()
                    + "\",\"token_type\":\"Bearer\",\"expires_in\":300}"));
  }

  @AfterEach
  void stop() {
    server.close();
  }

  private HushClient.JwtBuilder builder() {
    return new HushClient.JwtBuilder(name -> null)
        .serverAddress(server.address())
        .caFile(TestTls.path("tls-ca.crt"))
        .tokenSource(tokens)
        .clock(clock);
  }

  private static Map<String, String> form(String body) {
    Map<String, String> form = new HashMap<>();
    for (String pair : body.split("&")) {
      String[] kv = pair.split("=", 2);
      form.put(kv[0], URLDecoder.decode(kv[1], StandardCharsets.UTF_8));
    }
    return form;
  }

  private List<TestServer.Request> dataRequests() {
    List<TestServer.Request> out = new ArrayList<>();
    for (TestServer.Request r : server.requests) {
      if (r.method.equals("GET")) {
        out.add(r);
      }
    }
    return out;
  }

  @Test
  void exchangesTheWorkloadTokenOnceAndSendsTheSession() {
    server.route("GET /getsecret/db", 200, SECRET);
    try (HushClient hush = builder().build()) {
      assertEquals(Map.of("user", "u"), hush.getSecret("db"));
      assertEquals(Map.of("user", "u"), hush.getSecret("db"));
    }
    TestServer.Request exchange = server.requests.get(0);
    assertEquals("/oauth/token", exchange.path);
    assertEquals(
        Map.of("grant_type", JwtTransport.GRANT_TYPE, "assertion", "wt-1"), form(exchange.body));
    assertEquals(1, exchanges.get());
    for (TestServer.Request r : dataRequests()) {
      assertEquals("Bearer s1", r.header("Authorization"));
      assertNull(r.header(SpiffeTransport.HEADER_POLICY_SNAPSHOT));
    }
  }

  @Test
  void renewsTheSessionBeforeItExpires() {
    server.route("GET /getsecret/db", 200, SECRET);
    try (HushClient hush = builder().build()) {
      hush.getSecret("db");
      clock.now = clock.now.plus(Duration.ofSeconds(269));
      hush.getSecret("db");
      assertEquals(1, exchanges.get());
      clock.now = clock.now.plus(Duration.ofSeconds(1));
      hush.getSecret("db");
    }
    assertEquals(2, exchanges.get());
    assertEquals("Bearer s2", dataRequests().get(2).header("Authorization"));
  }

  @Test
  void aFailedRenewalKeepsTheSessionUntilItExpires() {
    server.route("GET /getsecret/db", 200, SECRET);
    try (HushClient hush = builder().build()) {
      hush.getSecret("db");
      server.route("POST /oauth/token", 503, "{\"error\":\"temporarily_unavailable\"}");
      clock.now = clock.now.plus(Duration.ofSeconds(271));
      assertEquals(Map.of("user", "u"), hush.getSecret("db"));
      assertEquals("Bearer s1", dataRequests().get(1).header("Authorization"));
      clock.now = clock.now.plus(Duration.ofSeconds(29));
      assertThrows(HushServerException.class, () -> hush.getSecret("db"));
    }
  }

  @Test
  void othersKeepTheSessionWhileOneCallerRenews() throws Exception {
    server.route("GET /getsecret/db", 200, SECRET);
    CountDownLatch renewing = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    ExecutorService pool = Executors.newSingleThreadExecutor();
    try (HushClient hush = builder().build()) {
      hush.getSecret("db");
      server.route(
          "POST /oauth/token",
          r -> {
            renewing.countDown();
            release.await();
            return new TestServer.Response(200, "{\"access_token\":\"s2\",\"expires_in\":300}");
          });
      clock.now = clock.now.plus(Duration.ofSeconds(271));
      Future<Map<String, String>> renewer = pool.submit(() -> hush.getSecret("db"));
      assertTrue(renewing.await(10, TimeUnit.SECONDS));
      assertEquals(
          Map.of("user", "u"),
          assertTimeoutPreemptively(Duration.ofSeconds(5), () -> hush.getSecret("db")));
      assertEquals("Bearer s1", dataRequests().get(1).header("Authorization"));
      release.countDown();
      assertEquals(Map.of("user", "u"), renewer.get(10, TimeUnit.SECONDS));
      assertEquals("Bearer s2", dataRequests().get(2).header("Authorization"));
    } finally {
      release.countDown();
      pool.shutdownNow();
    }
  }

  @Test
  void aRefusedSessionIsExchangedAgainOnce() {
    server.route(
        "GET /getsecret/db",
        r ->
            "Bearer s1".equals(r.header("Authorization"))
                ? new TestServer.Response(401, "{\"message\":\"invalid session token\"}")
                : new TestServer.Response(200, SECRET));
    try (HushClient hush = builder().build()) {
      assertEquals(Map.of("user", "u"), hush.getSecret("db"));
    }
    assertEquals(2, exchanges.get());
    assertEquals(2, tokens.calls.get());
  }

  @Test
  void aSessionRefusedTwiceIsAnAuthError() {
    server.route("GET /getsecret/db", 401, "{\"message\":\"invalid session token\"}");
    try (HushClient hush = builder().build()) {
      assertThrows(HushAuthException.class, () -> hush.getSecret("db"));
    }
    assertEquals(2, exchanges.get());
    assertEquals(2, dataRequests().size());
  }

  @Test
  void noMatchingPolicyIsAccessDenied() {
    server.route("GET /getsecret/db", 403, "{\"message\":\"no policy matches the caller\"}");
    try (HushClient hush = builder().build()) {
      assertThrows(HushAccessDeniedException.class, () -> hush.getSecret("db"));
    }
  }

  @Test
  void aRefusedExchangeIsAnAuthErrorWithTheReason() {
    server.route(
        "POST /oauth/token",
        400,
        "{\"error\":\"invalid_grant\",\"error_description\":\"untrusted workload token issuer\"}");
    try (HushClient hush = builder().build()) {
      HushAuthException e = assertThrows(HushAuthException.class, () -> hush.getSecret("db"));
      assertEquals(
          "token exchange refused: invalid_grant: untrusted workload token issuer", e.getMessage());
    }
    assertTrue(dataRequests().isEmpty());
  }

  @Test
  void anUnavailableExchangeIsAServerError() {
    server.route(
        "POST /oauth/token",
        503,
        "{\"error\":\"temporarily_unavailable\",\"error_description\":\"issuer keys unavailable\"}");
    try (HushClient hush = builder().build()) {
      HushServerException e = assertThrows(HushServerException.class, () -> hush.getSecret("db"));
      assertEquals(503, e.getStatusCode());
      assertEquals("issuer keys unavailable", e.getServerMessage());
    }
  }

  @Test
  void aMalformedExchangeResponseIsAServerError() {
    for (String body :
        new String[] {"{\"expires_in\":300}", "{\"access_token\":\"s\",\"expires_in\":0}"}) {
      server.route("POST /oauth/token", 200, body);
      try (HushClient hush = builder().build()) {
        HushServerException e =
            assertThrows(HushServerException.class, () -> hush.getSecret("db"), body);
        assertEquals("malformed token exchange response", e.getServerMessage());
      }
    }
    assertTrue(dataRequests().isEmpty());
  }

  // Only a body with an OAuth "error" is a refusal; anything else is the server's failure.
  @Test
  void anExchange401WithoutAnOauthErrorIsAServerError() {
    server.route("POST /oauth/token", 401, "{\"message\":\"unauthorized\"}");
    try (HushClient hush = builder().build()) {
      HushServerException e = assertThrows(HushServerException.class, () -> hush.getSecret("db"));
      assertEquals(401, e.getStatusCode());
      assertEquals("unauthorized", e.getServerMessage());
    }
  }

  @Test
  void aFailingTokenSourceIsAnAuthErrorWithItsCause() {
    IllegalStateException cause = new IllegalStateException("no credentials");
    try (HushClient hush =
        builder()
            .tokenSource(
                () -> {
                  throw cause;
                })
            .build()) {
      HushAuthException e = assertThrows(HushAuthException.class, () -> hush.getSecret("db"));
      assertSame(cause, e.getCause());
    }
    assertTrue(server.requests.isEmpty());
  }

  @Test
  void aUserTokenIsRefusedBeforeAnyRequest() {
    try (HushClient hush = builder().build()) {
      assertThrows(IllegalArgumentException.class, () -> hush.getSecret("db", "user-jwt"));
    }
    assertTrue(server.requests.isEmpty());
  }

  @Test
  void concurrentCallersShareOneExchange() throws Exception {
    server.route(
        "POST /oauth/token",
        r -> {
          Thread.sleep(200);
          return new TestServer.Response(
              200,
              "{\"access_token\":\"s" + exchanges.incrementAndGet() + "\",\"expires_in\":300}");
        });
    server.route("GET /getsecret/db", 200, SECRET);
    CountDownLatch go = new CountDownLatch(1);
    ExecutorService pool = Executors.newFixedThreadPool(8);
    try (HushClient hush = builder().build()) {
      List<Future<Map<String, String>>> results = new ArrayList<>();
      for (int i = 0; i < 8; i++) {
        results.add(
            pool.submit(
                () -> {
                  go.await();
                  return hush.getSecret("db");
                }));
      }
      go.countDown();
      for (Future<Map<String, String>> r : results) {
        assertEquals(Map.of("user", "u"), r.get(30, TimeUnit.SECONDS));
      }
    } finally {
      pool.shutdownNow();
    }
    assertEquals(1, exchanges.get());
  }

  @Test
  void withoutTheCaFileTheServerIsNotTrusted() {
    try (HushClient hush = builder().caFile(null).build()) {
      assertThrows(HushAuthException.class, () -> hush.getSecret("db"));
    }
    assertTrue(server.requests.isEmpty());
  }

  @Test
  void anUnusableCaFileIsAConfigError(@TempDir Path dir) throws Exception {
    Path empty = Files.writeString(dir.resolve("empty.pem"), "");
    assertThrows(HushConfigException.class, () -> builder().caFile(empty).build());
    assertThrows(
        HushConfigException.class, () -> builder().caFile(dir.resolve("missing.pem")).build());
  }

  @Test
  void settingsComeFromTheEnvironment() throws Exception {
    server.route("GET /getsecret/db", 200, SECRET);
    Map<String, String> env = new HashMap<>();
    env.put("HUSH_AM_SERVER_ADDRESS", "https://" + server.address() + "/");
    env.put("HUSH_AM_CA_FILE", TestTls.path("tls-ca.crt").toString());
    try (HushClient hush = new HushClient.JwtBuilder(env::get).tokenSource(tokens).build()) {
      assertEquals(Map.of("user", "u"), hush.getSecret("db"));
    }
  }

  @Test
  void missingSettingsAreNamed() {
    HushConfigException noAddress =
        assertThrows(HushConfigException.class, () -> new HushClient.JwtBuilder(n -> null).build());
    assertTrue(noAddress.getMessage().contains("HUSH_AM_SERVER_ADDRESS"), noAddress.getMessage());
    HushConfigException noSource =
        assertThrows(
            HushConfigException.class,
            () -> new HushClient.JwtBuilder(n -> null).serverAddress("am.example.com").build());
    assertTrue(noSource.getMessage().contains("HUSH_AM_AUDIENCE"), noSource.getMessage());
  }

  @Test
  void closeClosesTheTokenSource() {
    builder().build().close();
    assertTrue(tokens.closed.get());
  }

  @Test
  void createOutsideAPodUsesAnAwsTokenForTheAudience() {
    server.route("GET /getsecret/db", 200, SECRET);
    Map<String, String> env =
        Map.of(
            "HUSH_AM_SERVER_ADDRESS", server.address(),
            "HUSH_AM_CA_FILE", TestTls.path("tls-ca.crt").toString(),
            "HUSH_AM_AUDIENCE", "hush");
    AwsTokenSourceTest.FakeSts sts = new AwsTokenSourceTest.FakeSts();
    try (HushClient hush =
        HushClient.create(
            env::get,
            null,
            audience -> AwsTokenSource.builder().audience(audience).stsClient(sts).build())) {
      assertEquals(Map.of("user", "u"), hush.getSecret("db"));
    }
    assertEquals(List.of("hush"), sts.request.get().audience());
    assertEquals("aws-jwt", form(server.requests.get(0).body).get("assertion"));
  }

  @Test
  void createWithoutEitherNamesBoth() {
    HushConfigException e =
        assertThrows(HushConfigException.class, () -> HushClient.create(n -> null, null, null));
    assertTrue(e.getMessage().contains("HUSH_AM_SERVER_ADDRESS"), e.getMessage());
    assertTrue(e.getMessage().contains("_HUSH_INJECTOR_SERVER_ADDRESS"), e.getMessage());
  }
}
