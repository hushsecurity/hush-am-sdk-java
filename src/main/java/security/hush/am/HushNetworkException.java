package security.hush.am;

/** A connection or timeout error reaching the access manager. */
public class HushNetworkException extends HushException {
  private static final long serialVersionUID = 1L;

  HushNetworkException(String message, Throwable cause) {
    super(message, cause);
  }
}
