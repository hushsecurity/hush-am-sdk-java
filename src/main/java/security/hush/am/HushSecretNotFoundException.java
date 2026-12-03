package security.hush.am;

/**
 * No secret by this name (404). The access manager answers the same when no policy grants the
 * workload the secret.
 */
public class HushSecretNotFoundException extends HushException {
  private static final long serialVersionUID = 1L;

  private final String secretName;

  HushSecretNotFoundException(String secretName) {
    super("secret not found: '" + secretName + "'");
    this.secretName = secretName;
  }

  /** The secret's name as requested. */
  public String getSecretName() {
    return secretName;
  }
}
