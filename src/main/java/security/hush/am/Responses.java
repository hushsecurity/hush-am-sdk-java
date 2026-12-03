package security.hush.am;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;

/** Maps the access manager's error responses to exceptions. */
final class Responses {
  static final ObjectMapper JSON = new ObjectMapper();

  private static final int MAX_MESSAGE_LENGTH = 500;
  private static final String FIELD_NOT_FOUND = "secret key not found";

  private Responses() {}

  // field is null for a whole-secret request.
  static HushException errorFor(int status, String body, String secretName, String field) {
    String message = message(body);
    switch (status) {
      case 400:
        return new HushBadRequestException(message.isEmpty() ? "bad request" : message);
      case 401:
        String refused = "access manager refused the request's credentials";
        return new HushAuthException(message.isEmpty() ? refused : refused + ": " + message);
      case 403:
        return new HushAccessDeniedException(
            message.isEmpty() ? "no access policy matches this workload" : message);
      case 404:
        if (field != null && message.contains(FIELD_NOT_FOUND)) {
          return new HushFieldNotFoundException(secretName, field);
        }
        return new HushSecretNotFoundException(secretName);
      default:
        return new HushServerException(status, message);
    }
  }

  // The "message" of a JSON error body, else the body itself.
  static String message(String body) {
    String message = body;
    try {
      JsonNode node = JSON.readTree(body);
      if (node != null && node.isObject()) {
        JsonNode m = node.hasNonNull("message") ? node.get("message") : node.get("Message");
        if (m != null && m.isTextual()) {
          message = m.asText();
        }
      }
    } catch (IOException e) {
      // not JSON: keep the body
    }
    return truncate(message);
  }

  private static String truncate(String s) {
    if (s.length() <= MAX_MESSAGE_LENGTH) {
      return s;
    }
    int end = MAX_MESSAGE_LENGTH;
    if (Character.isHighSurrogate(s.charAt(end - 1))) {
      end--;
    }
    return s.substring(0, end);
  }
}
