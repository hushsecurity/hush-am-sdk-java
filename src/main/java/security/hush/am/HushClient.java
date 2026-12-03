package security.hush.am;

import com.fasterxml.jackson.core.type.TypeReference;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Function;

/**
 * Fetches secrets from the Hush access manager. The workload authenticates with its SPIFFE SVID
 * ({@link #create()} in a pod the Hush injector configured) or with a workload JWT ({@link
 * #jwtBuilder()}). Thread-safe; close it to release the SPIRE connection or the token source.
 */
public final class HushClient implements AutoCloseable {
  static final Duration TIMEOUT = Duration.ofSeconds(30);

  private static final TypeReference<Map<String, String>> SECRET = new TypeReference<>() {};

  private final Transport transport;
  private final AtomicBoolean closed = new AtomicBoolean();

  HushClient(Transport transport) {
    this.transport = transport;
  }

  /**
   * A client configured by the environment: SPIFFE when the Hush injector configured the pod
   * (_HUSH_INJECTOR_SERVER_ADDRESS), else JWT when HUSH_AM_SERVER_ADDRESS is set, as {@link
   * #jwtBuilder()} with nothing set in code.
   *
   * @throws HushConfigException if neither is configured or a required variable is missing
   * @throws HushSpiffeException if no SVID can be obtained from the SPIRE agent
   */
  public static HushClient create() {
    return create(System::getenv, SpiffeTransport.WORKLOAD_API, null);
  }

  static HushClient create(
      Function<String, String> env,
      SpiffeTransport.SourceFactory sources,
      Function<String, WorkloadTokenSource> awsTokens) {
    if (!isBlank(env.apply(SpiffeTransport.SERVER_ADDRESS_ENV))) {
      return new HushClient(SpiffeTransport.fromEnv(env, sources));
    }
    if (!isBlank(env.apply(JwtTransport.SERVER_ADDRESS_ENV))) {
      return new JwtBuilder(env).awsTokens(awsTokens).build();
    }
    throw new HushConfigException(
        "no access manager configured: set HUSH_AM_SERVER_ADDRESS, or run in a pod the Hush injector configured (_HUSH_INJECTOR_SERVER_ADDRESS)");
  }

  /** A builder for a client that authenticates with a workload JWT. */
  public static JwtBuilder jwtBuilder() {
    return new JwtBuilder(System::getenv);
  }

  /** The secret's fields and values. */
  public Map<String, String> getSecret(String secretName) {
    return getSecret(secretName, "");
  }

  /** The secret's fields and values, for the user whose token is passed (user-claims policies). */
  public Map<String, String> getSecret(String secretName, String userToken) {
    requireArgument(secretName, "secretName");
    String body = get("/getsecret/" + segment(secretName), userToken, secretName, null);
    Map<String, String> secret;
    try {
      secret = Responses.JSON.readValue(body, SECRET);
    } catch (IOException e) {
      throw new HushServerException(200, "malformed secret in the response", e);
    }
    if (secret == null) {
      throw new HushServerException(200, "malformed secret in the response");
    }
    return secret;
  }

  /** One field of the secret. */
  public String getSecretField(String secretName, String field) {
    return getSecretField(secretName, field, "");
  }

  /** One field of the secret, for the user whose token is passed (user-claims policies). */
  public String getSecretField(String secretName, String field, String userToken) {
    requireArgument(secretName, "secretName");
    requireArgument(field, "field");
    return get(
        "/getsecret/" + segment(secretName) + "/" + segment(field), userToken, secretName, field);
  }

  /** Releases the client's resources. Idempotent. */
  @Override
  public void close() {
    if (closed.compareAndSet(false, true)) {
      transport.close();
    }
  }

  private String get(String path, String userToken, String secretName, String field) {
    if (closed.get()) {
      throw new IllegalStateException("client is closed");
    }
    String token = userToken == null ? "" : userToken;
    HttpResponse<String> resp = send(path, transport.headers(token));
    if (resp.statusCode() == 401 && transport.renewAfterUnauthorized()) {
      resp = send(path, transport.headers(token));
    }
    if (resp.statusCode() / 100 == 2) {
      return resp.body();
    }
    throw Responses.errorFor(resp.statusCode(), resp.body(), secretName, field);
  }

  private HttpResponse<String> send(String path, Map<String, String> headers) {
    HttpRequest.Builder request =
        HttpRequest.newBuilder(URI.create(transport.baseUrl + path)).timeout(TIMEOUT).GET();
    headers.forEach(request::header);
    return Http.send(transport, request.build());
  }

  private static String segment(String s) {
    return URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20");
  }

  static boolean isBlank(String s) {
    return s == null || s.trim().isEmpty();
  }

  private static void requireArgument(String value, String name) {
    if (value == null || value.isEmpty()) {
      throw new IllegalArgumentException(name + " is required");
    }
  }

  /**
   * Settings for a client that authenticates with a workload JWT. A setting left unset is read from
   * the environment: HUSH_AM_SERVER_ADDRESS, HUSH_AM_AUDIENCE (an {@link AwsTokenSource} for that
   * audience) and HUSH_AM_CA_FILE.
   */
  public static final class JwtBuilder {
    private final Function<String, String> env;
    private String serverAddress;
    private WorkloadTokenSource tokenSource;
    private Path caFile;
    private Clock clock = Clock.systemUTC();
    private Function<String, WorkloadTokenSource> awsTokens; // null: AwsTokenSource.forAudience

    JwtBuilder(Function<String, String> env) {
      this.env = env;
    }

    /** The access manager's address: a host (port 443), host:port or https URL. */
    public JwtBuilder serverAddress(String serverAddress) {
      this.serverAddress = serverAddress;
      return this;
    }

    /** Where the workload token comes from; the client closes it when it is closed. */
    public JwtBuilder tokenSource(WorkloadTokenSource tokenSource) {
      this.tokenSource = tokenSource;
      return this;
    }

    /** A PEM file of CA certificates to trust instead of the JVM's default trust store. */
    public JwtBuilder caFile(Path caFile) {
      this.caFile = caFile;
      return this;
    }

    JwtBuilder clock(Clock clock) {
      this.clock = clock;
      return this;
    }

    // For tests: the AWS token source for HUSH_AM_AUDIENCE, without a real STS client.
    JwtBuilder awsTokens(Function<String, WorkloadTokenSource> awsTokens) {
      this.awsTokens = awsTokens;
      return this;
    }

    /**
     * The client. It exchanges the workload token on its first request.
     *
     * @throws HushConfigException if the address or token source is missing, or the CA file is
     *     unusable
     */
    public HushClient build() {
      String address =
          serverAddress != null ? serverAddress : env.apply(JwtTransport.SERVER_ADDRESS_ENV);
      if (isBlank(address)) {
        throw new HushConfigException(
            "a server address is required: serverAddress or HUSH_AM_SERVER_ADDRESS");
      }
      String baseUrl = Addresses.baseUrl(address, "the server address");
      Path ca = caFile;
      String caEnv = env.apply(JwtTransport.CA_FILE_ENV);
      if (ca == null && !isBlank(caEnv)) {
        ca = Paths.get(caEnv);
      }
      HttpClient http = JwtTransport.httpClient(ca);
      WorkloadTokenSource tokens = tokenSource;
      if (tokens == null) {
        String audience = env.apply(JwtTransport.AUDIENCE_ENV);
        if (isBlank(audience)) {
          throw new HushConfigException(
              "a token source is required: tokenSource or HUSH_AM_AUDIENCE");
        }
        tokens =
            awsTokens == null ? AwsTokenSource.forAudience(audience) : awsTokens.apply(audience);
      }
      return new HushClient(new JwtTransport(baseUrl, http, tokens, clock));
    }
  }
}
