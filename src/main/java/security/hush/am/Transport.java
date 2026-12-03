package security.hush.am;

import java.net.http.HttpClient;
import java.util.Map;

/** How a client reaches the access manager and proves who it is. */
abstract class Transport implements AutoCloseable {
  final String baseUrl;
  final HttpClient http;

  Transport(String baseUrl, HttpClient http) {
    this.baseUrl = baseUrl;
    this.http = http;
  }

  // The headers that identify the caller on a data call.
  abstract Map<String, String> headers(String userToken);

  // Called on a 401 for the headers sent; true when sending fresh headers may succeed.
  boolean renewAfterUnauthorized(Map<String, String> sent) {
    return false;
  }

  @Override
  public abstract void close();
}
