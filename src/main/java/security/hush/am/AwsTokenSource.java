package security.hush.am;

import software.amazon.awssdk.core.exception.SdkClientException;
import software.amazon.awssdk.services.sts.StsClient;

/**
 * A workload token from AWS STS GetWebIdentityToken (IAM outbound identity federation), signed for
 * the workload's IAM role. Needs software.amazon.awssdk:sts 2.39.0 or later on the classpath,
 * sts:GetWebIdentityToken and the account's outbound federation enabled; credentials and region
 * come from the AWS SDK's default chains unless an StsClient is given.
 */
public final class AwsTokenSource implements WorkloadTokenSource {
  // Absent from sts before 2.39.0, so one check covers a missing sts and one too old.
  static final String STS_REQUEST_CLASS =
      "software.amazon.awssdk.services.sts.model.GetWebIdentityTokenRequest";
  // STS requires one; RS256 is the one every verifier takes.
  static final String SIGNING_ALGORITHM = "RS256";

  private final String audience;
  private final StsClient sts;
  private final boolean ownsClient;

  private AwsTokenSource(String audience, StsClient sts, boolean ownsClient) {
    this.audience = audience;
    this.sts = sts;
    this.ownsClient = ownsClient;
  }

  /** A source for this audience with an STS client built from the default chains. */
  public static AwsTokenSource forAudience(String audience) {
    return builder().audience(audience).build();
  }

  /** A builder for a source with other settings. */
  public static Builder builder() {
    return new Builder();
  }

  @Override
  public String getToken() {
    String token =
        sts.getWebIdentityToken(r -> r.audience(audience).signingAlgorithm(SIGNING_ALGORITHM))
            .webIdentityToken();
    if (token == null || token.isEmpty()) {
      throw new IllegalStateException("STS returned no web identity token");
    }
    return token;
  }

  /** Closes the STS client, unless it was given to the builder. */
  @Override
  public void close() {
    if (ownsClient) {
      sts.close();
    }
  }

  // sts is an optional dependency: name it rather than fail later with a linkage error.
  static void requireClass(String name) {
    try {
      Class.forName(name, false, AwsTokenSource.class.getClassLoader());
    } catch (ClassNotFoundException e) {
      throw new HushConfigException(
          "AWS workload tokens need software.amazon.awssdk:sts 2.39.0 or later on the classpath",
          e);
    }
  }

  /** Settings for an {@link AwsTokenSource}. */
  public static final class Builder {
    private String audience;
    private StsClient sts;

    private Builder() {}

    /** The audience of the OIDC provider in Hush. Required. */
    public Builder audience(String audience) {
      this.audience = audience;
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
     * @throws HushConfigException if the audience is missing, sts is not on the classpath, or no
     *     STS client can be built (no region, say)
     */
    public AwsTokenSource build() {
      if (audience == null || audience.trim().isEmpty()) {
        throw new HushConfigException("an audience is required for AWS workload tokens");
      }
      requireClass(STS_REQUEST_CLASS);
      if (sts != null) {
        return new AwsTokenSource(audience, sts, false);
      }
      return new AwsTokenSource(audience, DefaultSts.create(), true);
    }
  }

  // Apart from Builder, whose verification would otherwise load the AWS exception type.
  private static final class DefaultSts {
    static StsClient create() {
      try {
        return StsClient.create();
      } catch (SdkClientException e) {
        throw new HushConfigException("failed to build an STS client: " + e.getMessage(), e);
      }
    }
  }
}
