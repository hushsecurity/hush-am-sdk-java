package security.hush.am;

/** The access manager answered with an unexpected status, typically a 5xx. */
public class HushServerException extends HushException {
  private static final long serialVersionUID = 1L;

  private final int statusCode;
  private final String serverMessage;

  HushServerException(int statusCode, String serverMessage) {
    this(statusCode, serverMessage, null);
  }

  HushServerException(int statusCode, String serverMessage, Throwable cause) {
    super(
        serverMessage.isEmpty()
            ? "access manager error " + statusCode
            : "access manager error " + statusCode + ": " + serverMessage,
        cause);
    this.statusCode = statusCode;
    this.serverMessage = serverMessage;
  }

  /** The HTTP status code. */
  public int getStatusCode() {
    return statusCode;
  }

  /** The message from the response body, at most 500 characters; empty if none. */
  public String getServerMessage() {
    return serverMessage;
  }
}
