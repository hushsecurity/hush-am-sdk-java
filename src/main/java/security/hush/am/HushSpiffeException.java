package security.hush.am;

/**
 * No SVID from the SPIRE Workload API: the agent socket is missing, the workload is not registered,
 * or the agent is unreachable.
 */
public class HushSpiffeException extends HushException {
  private static final long serialVersionUID = 1L;

  HushSpiffeException(String message, Throwable cause) {
    super(message, cause);
  }
}
