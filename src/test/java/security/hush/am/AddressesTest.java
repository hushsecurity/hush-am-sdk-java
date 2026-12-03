package security.hush.am;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class AddressesTest {
  private static String url(String address) {
    return Addresses.baseUrl(address, "the address");
  }

  private static String refused(String address) {
    return assertThrows(HushConfigException.class, () -> url(address)).getMessage();
  }

  @Test
  void aHostOrHostAndPortIsHttps() {
    assertEquals("https://am.example.com", url("am.example.com"));
    assertEquals("https://am.example.com:8744", url("am.example.com:8744"));
  }

  @Test
  void anHttpsUrlIsKeptWithoutTrailingSlashes() {
    assertEquals("https://am.example.com:8744/hush", url("HTTPS://am.example.com:8744/hush//"));
  }

  @Test
  void otherSchemesAreRefused() {
    assertTrue(refused("http://am.example.com").contains("must be a host"));
  }

  @Test
  void aQueryOrFragmentIsRefused() {
    assertTrue(refused("https://am.example.com/?env=prod").contains("query or fragment"));
    assertTrue(refused("https://am.example.com/#x").contains("query or fragment"));
  }

  @Test
  void aHostJavaCannotParseIsNamed() {
    assertTrue(refused("am_1.example.com").contains("no valid host name"));
  }
}
