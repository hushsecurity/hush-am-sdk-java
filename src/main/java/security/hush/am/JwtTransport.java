package security.hush.am;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.Collections;
import java.util.Map;
import java.util.concurrent.locks.ReentrantLock;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/**
 * TLS to the access manager's JWT listener. The workload token is exchanged for a session token
 * (RFC 7523 jwt-bearer grant), which data calls send as a bearer token.
 */
final class JwtTransport extends Transport {
  static final String SERVER_ADDRESS_ENV = "HUSH_AM_SERVER_ADDRESS";
  static final String AUDIENCE_ENV = "HUSH_AM_AUDIENCE";
  static final String CA_FILE_ENV = "HUSH_AM_CA_FILE";
  static final String GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer";

  private static final Duration RENEW_MARGIN = Duration.ofSeconds(30);

  private final WorkloadTokenSource tokens;
  private final Clock clock;
  // Not synchronized: on JDK 21-23 that pins virtual threads for the whole exchange.
  private final ReentrantLock renewal = new ReentrantLock();
  private volatile Session current;

  private static final class Session {
    final String token;
    final Instant renewAt;
    final Instant expiresAt;

    Session(String token, Instant renewAt, Instant expiresAt) {
      this.token = token;
      this.renewAt = renewAt;
      this.expiresAt = expiresAt;
    }
  }

  JwtTransport(String baseUrl, HttpClient http, WorkloadTokenSource tokens, Clock clock) {
    super(baseUrl, http);
    this.tokens = tokens;
    this.clock = clock;
  }

  static HttpClient httpClient(Path caFile) {
    HttpClient.Builder http =
        HttpClient.newBuilder()
            .version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(HushClient.TIMEOUT);
    if (caFile != null) {
      http.sslContext(trusting(caFile));
    }
    return http.build();
  }

  @Override
  Map<String, String> headers(String userToken) {
    if (!userToken.isEmpty()) {
      throw new IllegalArgumentException(
          "user-claims tokens are not supported with JWT authentication");
    }
    return Collections.singletonMap("Authorization", "Bearer " + session());
  }

  // Forgets the refused session. A concurrent renewal lost this way costs one extra exchange.
  @Override
  boolean renewAfterUnauthorized() {
    current = null;
    return true;
  }

  @Override
  public void close() {
    tokens.close();
  }

  // Within the renewal margin one caller renews while the others, and a failed renewal, keep
  // using the current session; only without a valid one does a caller wait for the exchange.
  private String session() {
    Session s = current;
    if (s != null && clock.instant().isBefore(s.renewAt)) {
      return s.token;
    }
    if (isValid(s)) {
      if (!renewal.tryLock()) {
        return s.token;
      }
    } else {
      renewal.lock();
    }
    try {
      s = current;
      if (s != null && clock.instant().isBefore(s.renewAt)) {
        return s.token;
      }
      try {
        current = exchange();
      } catch (RuntimeException e) {
        if (isValid(s)) {
          return s.token;
        }
        throw e;
      }
      return current.token;
    } finally {
      renewal.unlock();
    }
  }

  private boolean isValid(Session s) {
    return s != null && clock.instant().isBefore(s.expiresAt);
  }

  private Session exchange() {
    Instant sent = clock.instant();
    String assertion;
    try {
      assertion = tokens.getToken();
    } catch (Exception e) {
      throw new HushAuthException("the workload token source failed: " + e.getMessage(), e);
    }
    if (assertion == null || assertion.isEmpty()) {
      throw new HushAuthException("the workload token source returned no token");
    }
    String form = "grant_type=" + encode(GRANT_TYPE) + "&assertion=" + encode(assertion);
    HttpRequest request =
        HttpRequest.newBuilder(URI.create(baseUrl + "/oauth/token"))
            .timeout(HushClient.TIMEOUT)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Accept", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(form))
            .build();
    HttpResponse<String> resp = Http.send(this, request);
    JsonNode body = json(resp.body());
    if (resp.statusCode() != 200) {
      throw exchangeError(resp.statusCode(), body, resp.body());
    }
    String token = body.path("access_token").asText("");
    long expiresIn = body.path("expires_in").asLong(0);
    if (token.isEmpty() || expiresIn <= 0) {
      throw new HushServerException(200, "malformed token exchange response");
    }
    Duration lifetime = Duration.ofSeconds(expiresIn);
    Duration margin =
        RENEW_MARGIN.compareTo(lifetime.dividedBy(2)) < 0 ? RENEW_MARGIN : lifetime.dividedBy(2);
    Instant expiresAt = sent.plus(lifetime);
    return new Session(token, expiresAt.minus(margin), expiresAt);
  }

  // RFC 6749 section 5.2: a refused grant is 400 (or 401) with "error" and "error_description".
  private static HushException exchangeError(int status, JsonNode body, String raw) {
    String error = body.path("error").asText("");
    String description = body.path("error_description").asText("");
    if ((status == 400 || status == 401) && !error.isEmpty()) {
      String detail = description.isEmpty() ? error : error + ": " + description;
      return new HushAuthException("token exchange refused: " + detail);
    }
    String message = description.isEmpty() ? Responses.message(raw) : description;
    return new HushServerException(status, message);
  }

  private static JsonNode json(String body) {
    try {
      JsonNode node = Responses.JSON.readTree(body);
      return node == null ? Responses.JSON.missingNode() : node;
    } catch (IOException e) {
      return Responses.JSON.missingNode();
    }
  }

  private static String encode(String s) {
    return URLEncoder.encode(s, StandardCharsets.UTF_8);
  }

  // An SSL context that trusts only the CA certificates in a PEM file.
  private static SSLContext trusting(Path caFile) {
    Collection<? extends Certificate> certs;
    try (InputStream in = Files.newInputStream(caFile)) {
      certs = CertificateFactory.getInstance("X.509").generateCertificates(in);
    } catch (IOException | GeneralSecurityException e) {
      throw new HushConfigException("cannot read CA certificates from " + caFile, e);
    }
    if (certs.isEmpty()) {
      throw new HushConfigException("no CA certificates in " + caFile);
    }
    try {
      KeyStore trust = KeyStore.getInstance(KeyStore.getDefaultType());
      trust.load(null, null);
      int i = 0;
      for (Certificate cert : certs) {
        trust.setCertificateEntry("ca-" + i++, cert);
      }
      TrustManagerFactory tmf =
          TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
      tmf.init(trust);
      SSLContext ssl = SSLContext.getInstance("TLS");
      ssl.init(null, tmf.getTrustManagers(), null);
      return ssl;
    } catch (IOException | GeneralSecurityException e) {
      throw new HushConfigException("cannot trust the CA certificates in " + caFile, e);
    }
  }
}
