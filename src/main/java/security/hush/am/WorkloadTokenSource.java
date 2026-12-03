package security.hush.am;

/**
 * Supplies the workload's token (a JWT from its OIDC provider) that the client exchanges for an
 * access-manager session. The client calls it on every exchange, one call at a time, and closes it
 * when the client is closed.
 */
@FunctionalInterface
public interface WorkloadTokenSource extends AutoCloseable {
  /**
   * A current token whose audience is the OIDC provider's in Hush. Must not return an expired
   * token: the exchange is refused. Must return or throw within a bounded time: the client's other
   * calls wait while a session is being renewed.
   */
  String getToken() throws Exception;

  /** Releases the source's resources; nothing by default. */
  @Override
  default void close() {}
}
