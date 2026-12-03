# hush-am-sdk-java

Java SDK for fetching secrets from the Hush access manager.

A workload authenticates in one of two ways:

- **SPIFFE**: in a Kubernetes pod the Hush injector configured, with the pod's
  SVID from the SPIRE agent (mTLS).
- **JWT**: anywhere else, such as an EC2 instance, with a workload token from
  its OIDC provider, exchanged for a short-lived access-manager session. AWS
  (IAM outbound identity federation) is built in.

## Requirements

- Java 11 or later.
- The Hush access manager deployed, and a Hush access policy with an SDK
  delivery config that maps a secret to `<secret_name>` and the fields you
  read (e.g. `username`, `password`, `host`).
- SPIFFE: an attestation rule for the pod, so its workload identity is bound
  to the policy.
- JWT on AWS:
  - an OIDC provider in Hush of type `aws`, with the account's outbound
    federation issuer and an audience;
  - a JWT attestation rule on the policy matching the workload's IAM role
    (`sub` is the role ARN);
  - the account's IAM outbound identity federation enabled, and
    `sts:GetWebIdentityToken` allowed for the role;
  - the access manager's JWT endpoint reachable from the workload.

## Installation

Maven:

```xml
<dependency>
  <groupId>security.hush</groupId>
  <artifactId>hush-am-sdk</artifactId>
  <version>0.1.0</version>
</dependency>
```

Gradle:

```groovy
implementation 'security.hush:hush-am-sdk:0.1.0'
```

## Usage

`HushClient.create()` configures itself from the environment: SPIFFE in a pod
the Hush injector configured, JWT when `HUSH_AM_SERVER_ADDRESS` is set. The
same code runs in both.

```java
import java.util.Map;
import security.hush.am.HushClient;
import security.hush.am.HushException;

public class Main {
  public static void main(String[] args) {
    try (HushClient hush = HushClient.create()) {
      Map<String, String> secret = hush.getSecret("<secret_name>");
      System.out.println("username: " + secret.get("username"));
      System.out.println("password: " + secret.get("password"));

      // Or fetch a single field directly:
      String host = hush.getSecretField("<secret_name>", "host");
      System.out.println("host: " + host);
    } catch (HushException e) {
      System.err.println(e.getClass().getSimpleName() + ": " + e.getMessage());
      System.exit(1);
    }
  }
}
```

A `HushClient` is thread-safe; build one and share it. Close it when done.

### JWT settings

On AWS, setting two environment variables is enough:

| Variable | Meaning |
|---|---|
| `HUSH_AM_SERVER_ADDRESS` | The access manager's address: a host (port 443), `host:port` or an `https://` URL. Required. |
| `HUSH_AM_AUDIENCE` | The audience of the OIDC provider in Hush; the SDK fetches AWS tokens for it. |
| `HUSH_AM_CA_FILE` | Optional. A PEM file of CA certificates to trust instead of the JVM's default trust store, e.g. for a certificate from a private CA. |

Or set them in code, which takes precedence over the environment:

```java
try (HushClient hush = HushClient.jwtBuilder()
        .serverAddress("hush-am.example.com")
        .tokenSource(AwsTokenSource.forAudience("hush"))
        .caFile(Paths.get("/etc/hush/ca.pem"))   // optional
        .build()) {
    Map<String, String> secret = hush.getSecret("<secret_name>");
}
```

`AwsTokenSource.builder()` also takes an `StsClient` and the signing algorithm
(`RS256`, the default, or `ES384`). Without an `StsClient` it uses the AWS
SDK's default credentials and region chains, e.g. the instance profile on EC2.

### Other OIDC providers

A `WorkloadTokenSource` returns the workload's token for the provider's
audience. Any OIDC provider configured in Hush works with a lambda that
returns a current token:

```java
HushClient hush = HushClient.jwtBuilder()
    .serverAddress("hush-am.example.com")
    .tokenSource(() -> Files.readString(Paths.get("/var/run/secrets/tokens/hush")))
    .build();
```

The client calls it on each exchange, once every few minutes, and never caches
the workload token itself.

## Error handling

All SDK exceptions are unchecked and derive from `HushException`. Catch the
base class for a generic fallback, or a subclass where the caller can do
something useful:

| Exception | Cause |
|---|---|
| `HushConfigException` | A required environment variable or setting is missing or invalid. |
| `HushSpiffeException` | No SVID from the SPIRE agent. |
| `HushAuthException` | A failed TLS handshake, a server with the wrong identity, or a refused or failed workload token. |
| `HushAccessDeniedException` | JWT: the token is valid, but no access policy matches it. |
| `HushNetworkException` | A connection or timeout error. |
| `HushBadRequestException` | The access manager refused the request as malformed: a deployment misconfiguration. |
| `HushSecretNotFoundException` | No such secret, or no policy grants it to this workload. |
| `HushFieldNotFoundException` | The secret has no such field. |
| `HushServerException` | Any other error status; carries the status code. |

Misuse is reported with standard Java exceptions, not `HushException`:
`IllegalArgumentException` for an empty secret name or field, or a user token
with JWT authentication, and `IllegalStateException` for a closed client.

```java
try {
    Map<String, String> creds = hush.getSecret("<secret_name>");
} catch (HushSecretNotFoundException e) {
    // secret missing or no access
} catch (HushException e) {
    // any other SDK failure
}
```

## Additional features

### Bearer token for user-claims filtering

With SPIFFE, pass a user's token to scope the request to that user's claims:

```java
hush.getSecret("<secret_name>", userJwt);
hush.getSecretField("<secret_name>", "password", userJwt);
```

JWT authentication does not support it: passing one throws
`IllegalArgumentException`, since the access manager matches no user-claims
policy for a JWT caller.

### Static helpers

Static helpers on a process-wide client built from the environment are also
available, so you don't need to manage a `HushClient` yourself:

```java
import security.hush.am.Hush;

Map<String, String> creds = Hush.getSecret("<secret_name>");
String password = Hush.getSecretField("<secret_name>", "password");
```

The shared client is built on first use and kept for the process. If it fails
to build, or someone closes it, the next call builds it again.
