package security.hush.am;

import io.spiffe.exception.SocketEndpointAddressException;
import io.spiffe.provider.SpiffeSslContextFactory;
import io.spiffe.provider.SpiffeSslContextFactory.SslContextOptions;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.workloadapi.DefaultWorkloadApiClient;
import io.spiffe.workloadapi.DefaultWorkloadApiClient.ClientOptions;
import io.spiffe.workloadapi.DefaultX509Source;
import io.spiffe.workloadapi.DefaultX509Source.X509SourceOptions;
import io.spiffe.workloadapi.WorkloadApiClient;
import io.spiffe.workloadapi.X509Source;
import java.io.IOException;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.function.Function;
import javax.net.ssl.SSLContext;

/** mTLS with the workload's SVID; the server must present the access manager's SPIFFE ID. */
final class SpiffeTransport extends Transport {
  static final String SERVER_ADDRESS_ENV = "_HUSH_INJECTOR_SERVER_ADDRESS";
  static final String SPIRE_AGENT_SOCKET_ENV = "_HUSH_INJECTOR_SPIRE_AGENT_SOCKET_PATH";
  static final String POLICY_SNAPSHOT_ENV = "_HUSH_INJECTOR_POLICY_SNAPSHOT";
  static final String TRUST_DOMAIN_ENV = "_HUSH_INJECTOR_TRUST_DOMAIN";
  static final String HEADER_POLICY_SNAPSHOT = "X-Hush-Policy-Snapshot";

  private static final String SERVER_SPIFFE_PATH = "/hush/simba/server";
  private static final Duration SVID_TIMEOUT = Duration.ofSeconds(30);

  /** Opens the X.509 source for a Workload API socket. */
  interface SourceFactory {
    X509Source open(String socketPath) throws Exception;
  }

  static final SourceFactory WORKLOAD_API =
      socketPath ->
          DefaultX509Source.newSource(
              X509SourceOptions.builder()
                  .workloadApiClient(workloadApiClient(socketPath))
                  .initTimeout(SVID_TIMEOUT)
                  .build());

  // java-spiffe's default executors are non-daemon and would keep the JVM alive until close();
  // the shared client behind Hush.getSecret is never closed. Closing the source shuts them down.
  static WorkloadApiClient workloadApiClient(String socketPath)
      throws SocketEndpointAddressException {
    ThreadFactory daemon =
        r -> {
          Thread t = new Thread(r, "hush-spiffe");
          t.setDaemon(true);
          return t;
        };
    return DefaultWorkloadApiClient.newClient(
        ClientOptions.builder()
            .spiffeSocketPath(socketPath)
            .executorService(Executors.newCachedThreadPool(daemon))
            .retryExecutorService(Executors.newSingleThreadScheduledExecutor(daemon))
            .build());
  }

  private final String policySnapshot;
  private final X509Source source;

  private SpiffeTransport(
      String baseUrl, HttpClient http, String policySnapshot, X509Source source) {
    super(baseUrl, http);
    this.policySnapshot = policySnapshot;
    this.source = source;
  }

  static SpiffeTransport fromEnv(Function<String, String> env, SourceFactory sources) {
    String baseUrl = Addresses.baseUrl(required(env, SERVER_ADDRESS_ENV), SERVER_ADDRESS_ENV);
    String socketPath = required(env, SPIRE_AGENT_SOCKET_ENV);
    String policySnapshot = required(env, POLICY_SNAPSHOT_ENV);
    String trustDomain = required(env, TRUST_DOMAIN_ENV);
    SpiffeId serverId;
    try {
      serverId = SpiffeId.parse("spiffe://" + trustDomain + SERVER_SPIFFE_PATH);
    } catch (IllegalArgumentException e) {
      throw new HushConfigException("invalid trust domain in " + TRUST_DOMAIN_ENV, e);
    }

    X509Source source;
    try {
      source = sources.open(socketPath);
    } catch (Exception e) {
      throw new HushSpiffeException(
          "failed to obtain an SVID from the SPIRE Workload API at " + socketPath, e);
    }
    try {
      SSLContext ssl =
          SpiffeSslContextFactory.getSslContext(
              new SslContextOptions("TLS", source, () -> Collections.singleton(serverId), false));
      HttpClient http =
          HttpClient.newBuilder()
              .sslContext(ssl)
              .version(HttpClient.Version.HTTP_1_1)
              .connectTimeout(HushClient.TIMEOUT)
              .build();
      return new SpiffeTransport(baseUrl, http, policySnapshot, source);
    } catch (Exception e) {
      closeQuietly(source);
      throw new HushSpiffeException("failed to build the SPIFFE TLS context for " + serverId, e);
    }
  }

  @Override
  Map<String, String> headers(String userToken) {
    Map<String, String> headers = new HashMap<>();
    headers.put(HEADER_POLICY_SNAPSHOT, policySnapshot);
    if (!userToken.isEmpty()) {
      headers.put("Authorization", "Bearer " + userToken);
    }
    return headers;
  }

  @Override
  public void close() {
    closeQuietly(source);
  }

  // DefaultX509Source.close declares IOException but never throws it.
  private static void closeQuietly(X509Source source) {
    try {
      source.close();
    } catch (IOException e) {
      // nothing to release further
    }
  }

  private static String required(Function<String, String> env, String name) {
    String value = env.apply(name);
    if (isBlank(value)) {
      throw new HushConfigException(name + " env var is required");
    }
    return value;
  }

  private static boolean isBlank(String s) {
    return s == null || s.trim().isEmpty();
  }
}
