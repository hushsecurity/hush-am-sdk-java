package security.hush.am;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.sts.StsClient;
import software.amazon.awssdk.services.sts.model.GetWebIdentityTokenRequest;
import software.amazon.awssdk.services.sts.model.GetWebIdentityTokenResponse;

class AwsTokenSourceTest {
  /** Answers GetWebIdentityToken with a fixed token and records the request. */
  static final class FakeSts implements StsClient {
    final AtomicReference<GetWebIdentityTokenRequest> request = new AtomicReference<>();
    final AtomicBoolean closed = new AtomicBoolean();
    String token = "aws-jwt";

    @Override
    public GetWebIdentityTokenResponse getWebIdentityToken(GetWebIdentityTokenRequest r) {
      request.set(r);
      return GetWebIdentityTokenResponse.builder().webIdentityToken(token).build();
    }

    @Override
    public String serviceName() {
      return "sts";
    }

    @Override
    public void close() {
      closed.set(true);
    }
  }

  @Test
  void asksStsForTheAudienceWithRs256() {
    FakeSts sts = new FakeSts();
    AwsTokenSource source = AwsTokenSource.builder().audience("hush").stsClient(sts).build();
    assertEquals("aws-jwt", source.getToken());
    assertEquals(List.of("hush"), sts.request.get().audience());
    assertEquals("RS256", sts.request.get().signingAlgorithm());
  }

  @Test
  void anotherSigningAlgorithm() {
    FakeSts sts = new FakeSts();
    AwsTokenSource.builder()
        .audience("hush")
        .signingAlgorithm("ES384")
        .stsClient(sts)
        .build()
        .getToken();
    assertEquals("ES384", sts.request.get().signingAlgorithm());
  }

  @Test
  void anEmptyTokenIsAnError() {
    FakeSts sts = new FakeSts();
    sts.token = "";
    AwsTokenSource source = AwsTokenSource.builder().audience("hush").stsClient(sts).build();
    assertThrows(IllegalStateException.class, source::getToken);
  }

  @Test
  void anAudienceIsRequired() {
    assertThrows(HushConfigException.class, () -> AwsTokenSource.forAudience(" "));
  }

  @Test
  void aGivenStsClientIsNotClosed() {
    FakeSts sts = new FakeSts();
    AwsTokenSource.builder().audience("hush").stsClient(sts).build().close();
    assertFalse(sts.closed.get());
  }

  @Test
  void aClosedSourceGivesNoMoreTokens() {
    AwsTokenSource source =
        AwsTokenSource.builder().audience("hush").stsClient(new FakeSts()).build();
    source.close();
    assertThrows(IllegalStateException.class, source::getToken);
  }
}
