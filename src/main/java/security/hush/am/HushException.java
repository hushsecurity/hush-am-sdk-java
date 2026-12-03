package security.hush.am;

/** Base class of every exception the SDK throws. */
public class HushException extends RuntimeException {
  private static final long serialVersionUID = 1L;

  HushException(String message) {
    super(message);
  }

  HushException(String message, Throwable cause) {
    super(message, cause);
  }
}
