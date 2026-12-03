package security.hush.am;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import org.junit.jupiter.api.Test;

class ResponsesTest {
  @Test
  void badRequestCarriesTheServersMessage() {
    HushException e =
        Responses.errorFor(
            400, "{\"status\":400,\"message\":\"invalid policy snapshot header\"}", "db", null);
    assertInstanceOf(HushBadRequestException.class, e);
    assertEquals("invalid policy snapshot header", e.getMessage());
  }

  @Test
  void badRequestWithoutABody() {
    HushException e = Responses.errorFor(400, "", "db", null);
    assertInstanceOf(HushBadRequestException.class, e);
    assertEquals("bad request", e.getMessage());
  }

  @Test
  void unauthorizedIsAnAuthError() {
    HushException e =
        Responses.errorFor(401, "{\"message\":\"invalid session token\"}", "db", null);
    assertInstanceOf(HushAuthException.class, e);
    assertEquals(
        "access manager refused the request's credentials: invalid session token", e.getMessage());
  }

  @Test
  void anEmptyUnauthorizedBodyEndsTheMessage() {
    HushException e = Responses.errorFor(401, "", "db", null);
    assertInstanceOf(HushAuthException.class, e);
    assertEquals("access manager refused the request's credentials", e.getMessage());
  }

  @Test
  void forbiddenIsAccessDenied() {
    HushException e = Responses.errorFor(403, "{\"message\":\"no matching policy\"}", "db", null);
    assertInstanceOf(HushAccessDeniedException.class, e);
    assertEquals("no matching policy", e.getMessage());
  }

  @Test
  void notFoundForASecret() {
    HushException e = Responses.errorFor(404, "{\"message\":\"secret not found: db\"}", "db", null);
    assertEquals("db", assertInstanceOf(HushSecretNotFoundException.class, e).getSecretName());
  }

  @Test
  void notFoundForAField() {
    HushException e =
        Responses.errorFor(404, "{\"message\":\"secret key not found: host\"}", "db", "host");
    HushFieldNotFoundException f = assertInstanceOf(HushFieldNotFoundException.class, e);
    assertEquals("db", f.getSecretName());
    assertEquals("host", f.getField());
  }

  // A field request for a secret that does not exist is about the secret, not the field.
  @Test
  void notFoundForTheSecretOfAFieldRequest() {
    HushException e =
        Responses.errorFor(404, "{\"message\":\"secret not found: db\"}", "db", "host");
    assertInstanceOf(HushSecretNotFoundException.class, e);
  }

  @Test
  void otherStatusesAreServerErrorsWithTheRawBody() {
    HushException e = Responses.errorFor(502, "Bad Gateway", "db", null);
    HushServerException s = assertInstanceOf(HushServerException.class, e);
    assertEquals(502, s.getStatusCode());
    assertEquals("Bad Gateway", s.getServerMessage());
    assertEquals("access manager error 502: Bad Gateway", s.getMessage());
  }

  @Test
  void messageReadsEitherCase() {
    assertEquals("lower", Responses.message("{\"message\":\"lower\"}"));
    assertEquals("upper", Responses.message("{\"Message\":\"upper\"}"));
  }

  @Test
  void messageIsTruncatedWithoutSplittingASurrogatePair() {
    assertEquals(500, Responses.message("x".repeat(600)).length());
    String body = "x".repeat(499) + "😀" + "x".repeat(10);
    assertEquals("x".repeat(499), Responses.message(body));
  }
}
