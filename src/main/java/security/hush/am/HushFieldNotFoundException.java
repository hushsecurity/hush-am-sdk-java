package security.hush.am;

/** The secret exists but has no such field (404). */
public class HushFieldNotFoundException extends HushException {
  private static final long serialVersionUID = 1L;

  private final String secretName;
  private final String field;

  HushFieldNotFoundException(String secretName, String field) {
    super("field '" + field + "' not found on secret '" + secretName + "'");
    this.secretName = secretName;
    this.field = field;
  }

  /** The secret's name as requested. */
  public String getSecretName() {
    return secretName;
  }

  /** The field's name as requested. */
  public String getField() {
    return field;
  }
}
