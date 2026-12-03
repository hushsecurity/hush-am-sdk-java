package security.hush.am;

/**
 * The access manager could not be authenticated to, or did not authenticate: a failed TLS
 * handshake, a server with the wrong identity, or a refused or failed workload token.
 */
public class HushAuthException extends HushException {
  private static final long serialVersionUID = 1L;

  HushAuthException(String message) {
    super(message);
  }

  HushAuthException(String message, Throwable cause) {
    super(message, cause);
  }
}
