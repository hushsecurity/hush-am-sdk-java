package security.hush.am;

import com.fasterxml.jackson.core.type.TypeReference;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Function;

/**
 * Fetches secrets from the Hush access manager. Thread-safe; close it to release the SPIRE Workload
 * API connection.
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
   * A client configured by the environment the Hush injector sets in the workload's pod.
   *
   * @throws HushConfigException if a required variable is missing
   * @throws HushSpiffeException if no SVID can be obtained from the SPIRE agent
   */
  public static HushClient create() {
    return create(System::getenv, SpiffeTransport.WORKLOAD_API);
  }

  static HushClient create(Function<String, String> env, SpiffeTransport.SourceFactory sources) {
    return new HushClient(SpiffeTransport.fromEnv(env, sources));
  }

  boolean isClosed() {
    return closed.get();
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
    Map<String, String> headers = transport.headers(token);
    HttpResponse<String> resp = send(path, headers);
    if (resp.statusCode() == 401 && transport.renewAfterUnauthorized(headers)) {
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

  private static void requireArgument(String value, String name) {
    if (value == null || value.isEmpty()) {
      throw new IllegalArgumentException(name + " is required");
    }
  }
}
