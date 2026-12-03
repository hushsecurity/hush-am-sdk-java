package security.hush.am;

/** The workload's token is valid, but no access policy matches it (403). */
public class HushAccessDeniedException extends HushException {
  private static final long serialVersionUID = 1L;

  HushAccessDeniedException(String message) {
    super(message);
  }
}
