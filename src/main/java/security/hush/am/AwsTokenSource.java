package security.hush.am;

import software.amazon.awssdk.services.sts.StsClient;

/**
 * A workload token from AWS STS GetWebIdentityToken (IAM outbound identity federation), signed for
 * the workload's IAM role. Needs sts:GetWebIdentityToken and the account's outbound federation
 * enabled; credentials and region come from the AWS SDK's default chains unless an StsClient is
 * given.
 */
public final class AwsTokenSource implements WorkloadTokenSource {
  /** The signing algorithm used unless another is set. */
  public static final String DEFAULT_SIGNING_ALGORITHM = "RS256";

  private final String audience;
  private final String signingAlgorithm;
  private final boolean ownsClient;
  private StsClient sts;
  private boolean closed;

  private AwsTokenSource(Builder b) {
    this.audience = b.audience;
    this.signingAlgorithm = b.signingAlgorithm;
    this.sts = b.sts;
    this.ownsClient = b.sts == null;
  }

  /** A source for this audience with the default signing algorithm and STS client. */
  public static AwsTokenSource forAudience(String audience) {
    return builder().audience(audience).build();
  }

  /** A builder for a source with other settings. */
  public static Builder builder() {
    return new Builder();
  }

  String audience() {
    return audience;
  }

  @Override
  public synchronized String getToken() {
    if (closed) {
      throw new IllegalStateException("the AWS token source is closed");
    }
    if (sts == null) {
      sts = StsClient.create();
    }
    String token =
        sts.getWebIdentityToken(r -> r.audience(audience).signingAlgorithm(signingAlgorithm))
            .webIdentityToken();
    if (token == null || token.isEmpty()) {
      throw new IllegalStateException("STS returned no web identity token");
    }
    return token;
  }

  /** Closes the STS client, unless it was given to the builder. */
  @Override
  public synchronized void close() {
    closed = true;
    if (ownsClient && sts != null) {
      sts.close();
      sts = null;
    }
  }

  /** Settings for an {@link AwsTokenSource}. */
  public static final class Builder {
    private String audience;
    private String signingAlgorithm = DEFAULT_SIGNING_ALGORITHM;
    private StsClient sts;

    private Builder() {}

    /** The audience of the OIDC provider in Hush. Required. */
    public Builder audience(String audience) {
      this.audience = audience;
      return this;
    }

    /** RS256 (the default) or ES384, as STS signs; the access manager accepts both. */
    public Builder signingAlgorithm(String signingAlgorithm) {
      this.signingAlgorithm = signingAlgorithm;
      return this;
    }

    /** An STS client to use instead of one built from the default chains; not closed by us. */
    public Builder stsClient(StsClient sts) {
      this.sts = sts;
      return this;
    }

    /**
     * The source.
     *
     * @throws HushConfigException if the audience is missing
     */
    public AwsTokenSource build() {
      if (audience == null || audience.trim().isEmpty()) {
        throw new HushConfigException("an audience is required for AWS workload tokens");
      }
      if (signingAlgorithm == null || signingAlgorithm.trim().isEmpty()) {
        throw new HushConfigException("a signing algorithm is required");
      }
      return new AwsTokenSource(this);
    }
  }
}
