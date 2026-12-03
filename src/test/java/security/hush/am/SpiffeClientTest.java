package security.hush.am;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.x509svid.X509Svid;
import io.spiffe.workloadapi.Watcher;
import io.spiffe.workloadapi.WorkloadApiClient;
import io.spiffe.workloadapi.X509Context;
import io.spiffe.workloadapi.X509Source;
import java.net.ServerSocket;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SpiffeClientTest {
  private static final String SNAPSHOT = "eyJwb2xpY2llcyI6W119";
  private static final String SOCKET = "unix:///run/spire/agent/public/api.sock";

  private TestServer server;

  /** The workload's SVID and the example.org bundle, as the SPIRE agent would serve them. */
  static final class FakeSource implements X509Source {
    final AtomicBoolean closed = new AtomicBoolean();
    private final X509Svid svid;
    private final X509Bundle bundle;

    FakeSource() throws Exception {
      svid = X509Svid.parse(TestTls.bytes("workload.crt"), TestTls.bytes("workload.key"));
      bundle = X509Bundle.parse(TrustDomain.parse("example.org"), TestTls.bytes("spiffe-ca.crt"));
    }

    @Override
    public X509Svid getX509Svid() {
      return svid;
    }

    @Override
    public X509Bundle getBundleForTrustDomain(TrustDomain trustDomain)
        throws BundleNotFoundException {
      if (!trustDomain.equals(bundle.getTrustDomain())) {
        throw new BundleNotFoundException("no bundle for " + trustDomain);
      }
      return bundle;
    }

    @Override
    public void close() {
      closed.set(true);
    }
  }

  @AfterEach
  void stop() {
    if (server != null) {
      server.close();
    }
  }

  private TestServer simba(String serverCert) throws Exception {
    server = new TestServer(TestTls.serverContext(serverCert, "spiffe-ca"), true);
    return server;
  }

  private static Map<String, String> env(String address) {
    Map<String, String> env = new HashMap<>();
    env.put(SpiffeTransport.SERVER_ADDRESS_ENV, address);
    env.put(SpiffeTransport.SPIRE_AGENT_SOCKET_ENV, SOCKET);
    env.put(SpiffeTransport.POLICY_SNAPSHOT_ENV, SNAPSHOT);
    env.put(SpiffeTransport.TRUST_DOMAIN_ENV, "example.org");
    return env;
  }

  private static HushClient client(Map<String, String> env, FakeSource source) {
    return HushClient.create(env::get, socket -> source, null);
  }

  @Test
  void createPrefersSpiffeInAnInjectedPod() throws Exception {
    // A pod may also carry the JWT settings; the injector's take precedence.
    simba("simba-server").route("GET /getsecret/db", 200, "{\"user\":\"u\"}");
    Map<String, String> env = env(server.address());
    env.put(JwtTransport.SERVER_ADDRESS_ENV, "am.example.com");
    env.put(JwtTransport.AUDIENCE_ENV, "hush");
    try (HushClient hush = client(env, new FakeSource())) {
      assertEquals(Map.of("user", "u"), hush.getSecret("db"));
    }
    assertEquals(SNAPSHOT, server.requests.get(0).header(SpiffeTransport.HEADER_POLICY_SNAPSHOT));
  }

  @Test
  void getSecretOverMtlsWithThePolicySnapshot() throws Exception {
    simba("simba-server").route("GET /getsecret/db", 200, "{\"user\":\"u\",\"password\":\"p\"}");
    try (HushClient hush = client(env(server.address()), new FakeSource())) {
      assertEquals(Map.of("user", "u", "password", "p"), hush.getSecret("db"));
    }
    TestServer.Request r = server.requests.get(0);
    assertEquals("spiffe://example.org/workload", r.clientSpiffeId);
    assertEquals(SNAPSHOT, r.header(SpiffeTransport.HEADER_POLICY_SNAPSHOT));
    assertNull(r.header("Authorization"));
  }

  @Test
  void aUserTokenGoesInTheAuthorizationHeader() throws Exception {
    simba("simba-server").route("GET /getsecret/db", 200, "{}");
    try (HushClient hush = client(env(server.address()), new FakeSource())) {
      hush.getSecret("db", "user-jwt");
    }
    assertEquals("Bearer user-jwt", server.requests.get(0).header("Authorization"));
  }

  @Test
  void getSecretFieldEscapesThePath() throws Exception {
    simba("simba-server").route("GET /getsecret/a%20b%2Fc/h%C3%B6st", 200, "db.internal");
    try (HushClient hush = client(env(server.address()), new FakeSource())) {
      assertEquals("db.internal", hush.getSecretField("a b/c", "höst"));
    }
  }

  @Test
  void errorResponsesAreMapped() throws Exception {
    simba("simba-server")
        .route(
            "GET /getsecret/db/port",
            404,
            "{\"status\":404,\"message\":\"secret key not found: port\"}");
    try (HushClient hush = client(env(server.address()), new FakeSource())) {
      assertThrows(HushFieldNotFoundException.class, () -> hush.getSecretField("db", "port"));
    }
  }

  @Test
  void aMalformedSecretIsAServerError() throws Exception {
    simba("simba-server")
        .route("GET /getsecret/null", 200, "null")
        .route("GET /getsecret/list", 200, "[\"a\"]");
    try (HushClient hush = client(env(server.address()), new FakeSource())) {
      HushServerException e = assertThrows(HushServerException.class, () -> hush.getSecret("null"));
      assertEquals("malformed secret in the response", e.getServerMessage());
      e = assertThrows(HushServerException.class, () -> hush.getSecret("list"));
      assertInstanceOf(java.io.IOException.class, e.getCause());
    }
  }

  @Test
  void aServerWithAnotherSpiffeIdIsRefused() throws Exception {
    simba("impostor-server").route("GET /getsecret/db", 200, "{}");
    try (HushClient hush = client(env(server.address()), new FakeSource())) {
      HushAuthException e = assertThrows(HushAuthException.class, () -> hush.getSecret("db"));
      assertTrue(causes(e).contains("spiffe://example.org/other"), causes(e));
    }
    assertTrue(server.requests.isEmpty());
  }

  // A server that goes away mid-handshake, as in a rolling restart, may be back on a retry.
  @Test
  void aHandshakeCutByTheServerIsANetworkError() throws Exception {
    try (ServerSocket s = new ServerSocket(0, 50, java.net.InetAddress.getLoopbackAddress())) {
      Thread acceptor =
          new Thread(
              () -> {
                try {
                  while (true) {
                    s.accept().close();
                  }
                } catch (java.io.IOException e) {
                  // the socket closed: the test is over
                }
              });
      acceptor.start();
      try (HushClient hush = client(env("127.0.0.1:" + s.getLocalPort()), new FakeSource())) {
        assertThrows(HushNetworkException.class, () -> hush.getSecret("db"));
      }
    }
  }

  @Test
  void anUnreachableServerIsANetworkError() throws Exception {
    int port;
    try (ServerSocket s = new ServerSocket(0)) {
      port = s.getLocalPort();
    }
    try (HushClient hush = client(env("127.0.0.1:" + port), new FakeSource())) {
      assertThrows(HushNetworkException.class, () -> hush.getSecret("db"));
    }
  }

  @Test
  void aMissingEnvVarIsNamed() {
    Map<String, String> env = env("127.0.0.1:1");
    env.remove(SpiffeTransport.POLICY_SNAPSHOT_ENV);
    HushConfigException e = assertThrows(HushConfigException.class, () -> client(env, null));
    assertEquals(SpiffeTransport.POLICY_SNAPSHOT_ENV + " env var is required", e.getMessage());
  }

  @Test
  void aPlainHttpAddressIsRefused() {
    assertThrows(HushConfigException.class, () -> client(env("http://127.0.0.1:1"), null));
  }

  @Test
  void noSvidIsASpiffeError() {
    IllegalStateException cause = new IllegalStateException("no agent");
    HushSpiffeException e =
        assertThrows(
            HushSpiffeException.class,
            () ->
                HushClient.create(
                    env("127.0.0.1:1")::get,
                    socket -> {
                      throw cause;
                    },
                    null));
    assertInstanceOf(IllegalStateException.class, e.getCause());
  }

  @Test
  void closeReleasesTheSourceAndEndsTheClient() throws Exception {
    FakeSource source = new FakeSource();
    HushClient hush = client(env("127.0.0.1:1"), source);
    hush.close();
    hush.close();
    assertTrue(source.closed.get());
    assertThrows(IllegalStateException.class, () -> hush.getSecret("db"));
  }

  @Test
  void anEmptySecretNameIsRefused() throws Exception {
    try (HushClient hush = client(env("127.0.0.1:1"), new FakeSource())) {
      assertThrows(IllegalArgumentException.class, () -> hush.getSecret(""));
      assertThrows(IllegalArgumentException.class, () -> hush.getSecretField("db", null));
    }
  }

  private static String causes(Throwable e) {
    StringBuilder all = new StringBuilder();
    for (Throwable cur = e; cur != null; cur = cur.getCause()) {
      all.append(cur).append('\n');
    }
    return all.toString();
  }

  // A JVM whose main returns without closing the client must still exit.
  @Test
  void theWorkloadApiClientStartsOnlyDaemonThreads(@TempDir Path dir) throws Exception {
    Set<Thread> before = Thread.getAllStackTraces().keySet();
    WorkloadApiClient api = SpiffeTransport.workloadApiClient("unix:" + dir.resolve("agent.sock"));
    try {
      api.watchX509Context(
          new Watcher<X509Context>() {
            @Override
            public void onUpdate(X509Context update) {}

            @Override
            public void onError(Throwable error) {}
          });
      Set<Thread> started = new HashSet<>();
      for (int i = 0; i < 50 && started.isEmpty(); i++) {
        Thread.sleep(100);
        started.addAll(Thread.getAllStackTraces().keySet());
        started.removeAll(before);
      }
      assertFalse(started.isEmpty(), "the client started no threads");
      for (Thread t : started) {
        assertTrue(t.isDaemon(), t.getName() + " is not a daemon thread");
      }
    } finally {
      api.close();
    }
  }
}
