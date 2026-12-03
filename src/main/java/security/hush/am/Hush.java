package security.hush.am;

import java.util.Map;
import java.util.function.Supplier;

/**
 * Static helpers on a process-wide client, built on first use from the environment. A failed build
 * is not remembered, and a client someone closed is replaced: the next call builds again.
 */
public final class Hush {
  private static final Object LOCK = new Object();
  private static volatile HushClient client;

  private Hush() {}

  /** The process-wide client, built on the first call. */
  public static HushClient getClient() {
    return getClient(HushClient::create);
  }

  static HushClient getClient(Supplier<HushClient> factory) {
    HushClient c = client;
    if (c == null || c.isClosed()) {
      synchronized (LOCK) {
        c = client;
        if (c == null || c.isClosed()) {
          c = factory.get();
          client = c;
        }
      }
    }
    return c;
  }

  // For tests: forget the client.
  static void reset() {
    synchronized (LOCK) {
      client = null;
    }
  }

  /** {@link HushClient#getSecret(String)} on the process-wide client. */
  public static Map<String, String> getSecret(String secretName) {
    return getClient().getSecret(secretName);
  }

  /** {@link HushClient#getSecret(String, String)} on the process-wide client. */
  public static Map<String, String> getSecret(String secretName, String userToken) {
    return getClient().getSecret(secretName, userToken);
  }

  /** {@link HushClient#getSecretField(String, String)} on the process-wide client. */
  public static String getSecretField(String secretName, String field) {
    return getClient().getSecretField(secretName, field);
  }

  /** {@link HushClient#getSecretField(String, String, String)} on the process-wide client. */
  public static String getSecretField(String secretName, String field, String userToken) {
    return getClient().getSecretField(secretName, field, userToken);
  }
}
