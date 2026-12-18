package app.byteland.ghidra.service.memory;

import app.byteland.ghidra.service.ByteSequence;
import app.byteland.ghidra.service.Page;

/**
 * Reads memory blocks, reads byte ranges, and patches program bytes.
 */
public interface MemoryService {
  int MAX_RANGE_LENGTH = 65_536;

  /**
   * Query parameters for memory block filters.
   */
  record MemoryBlockQuery(
      int limit, String cursor, Boolean execute, Boolean write, Boolean read, String name) {
    public MemoryBlockQuery {
      if (limit < 1 || limit > 1000) throw new IllegalArgumentException("limit must be in 1..1000");
    }
  }

  /**
   * Returns one page of memory blocks.
   */
  Page<MemoryBlockResource> listMemoryBlocks(MemoryBlockQuery query);

  /**
   * Returns memory block metadata by block name.
   */
  MemoryBlockResource getMemoryBlockByName(String rawName);

  /**
   * Reads raw bytes from a specified memory range.
   */
  MemoryResource readMemoryRange(String startRaw, int length, ByteSequence.Encoding encoding);

  /**
   * Patches program memory with the specified byte sequence.
   */
  void patchMemory(String startRaw, ByteSequence bytes);

  /**
   * Creates a memory block and applies permissions/properties.
   */
  MemoryBlockResource createMemoryBlock(
      String name,
      String startRaw,
      long size,
      boolean initialized,
      boolean overlay,
      Boolean read,
      Boolean write,
      Boolean execute,
      Boolean isVolatile,
      String comment);

  /** Deletes a memory block by name. */
  void deleteMemoryBlock(String name);

  /** Splits a memory block at an address; returns the original (first) block. */
  MemoryBlockResource splitMemoryBlock(String name, String atRaw);

  /** Joins two adjacent memory blocks; returns the joined block. */
  MemoryBlockResource mergeMemoryBlocks(String firstName, String secondName);

  /** Renames a memory block. */
  MemoryBlockResource renameMemoryBlock(String name, String newName);

  /** Updates permissions/initialized/volatile/comment of a memory block. */
  MemoryBlockResource updateMemoryBlock(
      String name,
      Boolean initialized,
      Boolean read,
      Boolean write,
      Boolean execute,
      Boolean isVolatile,
      String comment);
}
