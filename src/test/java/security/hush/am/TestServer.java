package security.hush.am;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsExchange;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLPeerUnverifiedException;

/** An HTTPS server on 127.0.0.1 that records requests and answers from a route table. */
final class TestServer implements AutoCloseable {
  /** A recorded request. */
  static final class Request {
    final String method;
    final String path;
    final Map<String, List<String>> headers;
    final String body;
    final String clientSpiffeId;

    Request(String method, String path, Map<String, List<String>> headers, String body, String id) {
      this.method = method;
      this.path = path;
      this.headers = headers;
      this.body = body;
      this.clientSpiffeId = id;
    }

    String header(String name) {
      List<String> values = headers.get(name);
      return values == null ? null : values.get(0);
    }
  }

  /** Answers a request. */
  interface Route {
    Response answer(Request request) throws Exception;
  }

  /** A canned response. */
  static final class Response {
    final int status;
    final String body;

    Response(int status, String body) {
      this.status = status;
      this.body = body;
    }
  }

  final List<Request> requests = new CopyOnWriteArrayList<>();
  private final Map<String, Route> routes = new ConcurrentHashMap<>();
  private final HttpsServer server;

  TestServer(SSLContext ssl, boolean needClientAuth) throws IOException {
    server = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.setHttpsConfigurator(
        new HttpsConfigurator(ssl) {
          @Override
          public void configure(HttpsParameters params) {
            SSLParameters p = ssl.getDefaultSSLParameters();
            p.setNeedClientAuth(needClientAuth);
            params.setSSLParameters(p);
          }
        });
    server.setExecutor(Executors.newCachedThreadPool());
    server.createContext("/", this::handle);
    server.start();
  }

  String address() {
    return "127.0.0.1:" + server.getAddress().getPort();
  }

  TestServer route(String methodAndPath, Route route) {
    routes.put(methodAndPath, route);
    return this;
  }

  TestServer route(String methodAndPath, int status, String body) {
    return route(methodAndPath, r -> new Response(status, body));
  }

  private void handle(HttpExchange exchange) throws IOException {
    String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
    String path = exchange.getRequestURI().getRawPath();
    Request request =
        new Request(
            exchange.getRequestMethod(),
            path,
            exchange.getRequestHeaders(),
            body,
            clientSpiffeId((HttpsExchange) exchange));
    requests.add(request);
    Route route = routes.get(exchange.getRequestMethod() + " " + path);
    Response response;
    try {
      response =
          route == null ? new Response(404, "{\"message\":\"no route\"}") : route.answer(request);
    } catch (Exception e) {
      response = new Response(500, e.toString());
    }
    byte[] out = response.body.getBytes(StandardCharsets.UTF_8);
    exchange.sendResponseHeaders(response.status, out.length == 0 ? -1 : out.length);
    try (OutputStream os = exchange.getResponseBody()) {
      os.write(out);
    }
  }

  private static String clientSpiffeId(HttpsExchange exchange) {
    try {
      X509Certificate leaf = (X509Certificate) exchange.getSSLSession().getPeerCertificates()[0];
      for (List<?> san : leaf.getSubjectAlternativeNames()) {
        if (Integer.valueOf(6).equals(san.get(0))) {
          return (String) san.get(1);
        }
      }
      return null;
    } catch (SSLPeerUnverifiedException | java.security.cert.CertificateParsingException e) {
      return null;
    }
  }

  @Override
  public void close() {
    server.stop(0);
  }
}
