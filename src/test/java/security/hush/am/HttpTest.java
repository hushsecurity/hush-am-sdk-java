package security.hush.am;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.SocketException;
import java.security.cert.CertificateException;
import javax.net.ssl.SSLHandshakeException;
import org.junit.jupiter.api.Test;

// The chains are the ones the JDK's HttpClient throws against a Go TLS server, as simba is.
class HttpTest {
  private static <T extends Throwable> T causedBy(T e, Throwable cause) {
    e.initCause(cause);
    return e;
  }

  @Test
  void aServersAlertIsAnAuthFailure() {
    // JDK 17+ on TLS 1.3, after Go's server rejects the client's SVID.
    assertTrue(
        Http.isAuthFailure(
            new SSLHandshakeException("(bad_certificate) Received fatal alert: bad_certificate")));
    // JDK 11 wraps it in the HTTP client's own IOException.
    assertTrue(
        Http.isAuthFailure(
            causedBy(
                new IOException("HTTP/1.1 header parser received no bytes"),
                new SSLHandshakeException("Received fatal alert: bad_certificate"))));
  }

  @Test
  void aCertificateWeRefusedIsAnAuthFailure() {
    assertTrue(
        Http.isAuthFailure(
            causedBy(
                new SSLHandshakeException("PKIX path building failed"),
                new CertificateException("unable to find valid certification path"))));
  }

  @Test
  void aHandshakeCutShortIsNotAnAuthFailure() {
    assertFalse(
        Http.isAuthFailure(new SSLHandshakeException("Remote host terminated the handshake")));
    assertFalse(
        Http.isAuthFailure(
            causedBy(
                new IOException("HTTP/1.1 header parser received no bytes"),
                new SocketException("Connection reset"))));
  }
}
