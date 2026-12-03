package security.hush.am;

/**
 * The access manager refused the request as malformed (400): a deployment misconfiguration, not
 * something the caller can recover from.
 */
public class HushBadRequestException extends HushException {
  private static final long serialVersionUID = 1L;

  HushBadRequestException(String message) {
    super(message);
  }
}
