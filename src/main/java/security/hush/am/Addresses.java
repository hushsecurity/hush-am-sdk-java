package security.hush.am;

import java.net.URI;
import java.net.URISyntaxException;

final class Addresses {
  private Addresses() {}

  // https://<address> for a host[:port], or the address itself when it is an https URL.
  static String baseUrl(String address, String source) {
    String url = address.contains("://") ? address : "https://" + address;
    URI uri;
    try {
      uri = new URI(url);
    } catch (URISyntaxException e) {
      throw new HushConfigException(source + " is not a valid address: " + address, e);
    }
    if (!"https".equalsIgnoreCase(uri.getScheme())) {
      throw new HushConfigException(source + " must be a host, host:port or https URL: " + address);
    }
    if (uri.getHost() == null) {
      throw new HushConfigException(source + " has no valid host name: " + address);
    }
    if (uri.getRawQuery() != null || uri.getRawFragment() != null) {
      throw new HushConfigException(source + " must not have a query or fragment: " + address);
    }
    String path = uri.getRawPath() == null ? "" : uri.getRawPath();
    while (path.endsWith("/")) {
      path = path.substring(0, path.length() - 1);
    }
    return "https://" + uri.getRawAuthority() + path;
  }
}
