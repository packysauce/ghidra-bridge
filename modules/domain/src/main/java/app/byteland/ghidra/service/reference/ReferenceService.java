package app.byteland.ghidra.service.reference;

import app.byteland.ghidra.service.Page;

/**
 * Searches code and data references across the program.
 */
public interface ReferenceService {
  /**
   * Returns one page of memory references that match the filter criteria.
   */
  Page<ReferenceResource> listReferences(
      String fromRaw, String toRaw, String type, String direction, int limit, String cursor);

  /**
   * Creates a user-defined memory reference from one address to another.
   */
  ReferenceResource createReference(
      String fromRaw,
      String toRaw,
      Integer operandIndex,
      String type,
      String sourceType,
      Boolean primary);

  /**
   * Deletes a reference matching from/to/operand/type. Returns true if removed.
   */
  boolean deleteReference(String fromRaw, String toRaw, Integer operandIndex, String type);
}
