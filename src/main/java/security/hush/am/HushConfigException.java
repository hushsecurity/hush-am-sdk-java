package security.hush.am;

/** Required configuration is missing or invalid: an environment variable or a builder setting. */
public class HushConfigException extends HushException {
  private static final long serialVersionUID = 1L;

  HushConfigException(String message) {
    super(message);
  }

  HushConfigException(String message, Throwable cause) {
    super(message, cause);
  }
}
