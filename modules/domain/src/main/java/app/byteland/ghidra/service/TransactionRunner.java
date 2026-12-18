package app.byteland.ghidra.service;

/**
 * Runs an operation inside a program transaction.
 */
@FunctionalInterface
public interface TransactionRunner {
  /**
   * Runs the given operation inside a transaction.
   *
   * @param operation operation to run
   * @param <T> result type
   * @return result of the operation
   */
  <T> T run(Operation<T> operation);

  /** Starts an explicit transaction that stays open across bridge requests. */
  default void begin() {
    throw new UnsupportedOperationException("explicit transactions are not supported");
  }

  /** Commits the active explicit transaction. */
  default void commit() {
    throw new UnsupportedOperationException("explicit transactions are not supported");
  }

  /** Aborts the active explicit transaction and rolls back its changes. */
  default void abort() {
    throw new UnsupportedOperationException("explicit transactions are not supported");
  }

  /** Returns true while an explicit transaction is active. */
  default boolean active() {
    return false;
  }

  /**
   * Represents an operation to run inside a program transaction.
   *
   * @param <T> result type
   */
  @FunctionalInterface
  interface Operation<T> {
    T execute() throws Exception;
  }
}
