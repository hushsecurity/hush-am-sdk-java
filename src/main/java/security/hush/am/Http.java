package security.hush.am;

import java.io.IOException;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.cert.CertificateException;
import javax.net.ssl.SSLException;

final class Http {
  // How the JDK reports an alert the peer sent; JDK 17+ prefixes the alert's name.
  private static final String FATAL_ALERT = "Received fatal alert";

  private Http() {}

  // Sends a request, mapping a TLS failure to HushAuthException and others to network errors.
  static HttpResponse<String> send(Transport transport, HttpRequest request) {
    try {
      return transport.http.send(request, HttpResponse.BodyHandlers.ofString());
    } catch (IOException e) {
      if (isAuthFailure(e)) {
        throw new HushAuthException("TLS handshake with " + transport.baseUrl + " failed", e);
      }
      throw new HushNetworkException("failed to reach " + transport.baseUrl, e);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new HushNetworkException("interrupted calling " + transport.baseUrl, e);
    }
  }

  // Cert rejected by either side -> auth error; anything else -> network error.
  static boolean isAuthFailure(Throwable e) {
    for (Throwable cur = e; cur != null; cur = cur.getCause()) {
      if (cur instanceof CertificateException) {
        return true;
      }
      String message = cur.getMessage();
      if (cur instanceof SSLException && message != null && message.contains(FATAL_ALERT)) {
        return true;
      }
    }
    return false;
  }
}
