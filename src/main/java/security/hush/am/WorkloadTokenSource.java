package security.hush.am;

/**
 * Supplies the workload's token (a JWT from its OIDC provider) that the client exchanges for an
 * access-manager session. The client calls it on every exchange, one call at a time, and closes it
 * when the client is closed.
 */
@FunctionalInterface
public interface WorkloadTokenSource extends AutoCloseable {
  /**
   * Returns a current, unexpired token for the provider's audience. Should not block indefinitely.
   */
  String getToken() throws Exception;

  /** Releases the source's resources; nothing by default. */
  @Override
  default void close() {}
}
