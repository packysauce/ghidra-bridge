package app.byteland.ghidra.service.decompilation;

/**
 * Decompiles machine code to high-level representations.
 */
public interface DecompilationService extends AutoCloseable {
  int DEFAULT_TIMEOUT_MS = 30_000;
  int MIN_TIMEOUT_MS = 100;
  int MAX_TIMEOUT_MS = 300_000;

  /**
   * Decompiles the function whose entry point is the given address.
   *
   * @param rawAddress function entry point address
   * @param format output representation format
   * @param timeoutMs maximum time in milliseconds
   * @return decompilation output resource
   */
  DecompilationResource decompileFunction(
      String rawAddress, DecompilationResource.Format format, Integer timeoutMs,
      boolean includeComments);

  /**
   * Renames a decompiler high variable (including synthetic names such as iVar1
   * or uStack_10) and writes the name back to the Ghidra database.
   *
   * @param rawAddress function entry point address
   * @param name current high-variable name as shown in decompilation tokens
   * @param newName new name
   * @param timeoutMs maximum decompilation time in milliseconds
   * @return entry and new name
   */
  RenamedVariable renameVariable(
      String rawAddress, String name, String newName, Integer timeoutMs);

  /**
   * Closes active decompiler resources.
   */
  @Override
  void close();

  /** Result of renaming a decompiler high variable. */
  record RenamedVariable(String entry, String name) {}
}
