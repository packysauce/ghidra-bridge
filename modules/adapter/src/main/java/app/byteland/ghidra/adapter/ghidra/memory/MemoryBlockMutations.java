package app.byteland.ghidra.adapter.ghidra.memory;

import app.byteland.ghidra.adapter.ghidra.GhidraSession;
import app.byteland.ghidra.service.memory.MemoryBlockResource;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockException;
import ghidra.util.task.TaskMonitor;
import java.util.NoSuchElementException;

final class MemoryBlockMutations {
  private final GhidraSession context;

  MemoryBlockMutations(GhidraSession context) {
    this.context = context;
  }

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
      String comment) {
    if (size < 1) throw new IllegalArgumentException("length must be a positive integer");
    Memory memory = context.currentProgram().getMemory();
    Address start = context.parseAddress(startRaw);
    try {
      MemoryBlock block =
          initialized
              ? memory.createInitializedBlock(
                  name, start, size, (byte) 0, TaskMonitor.DUMMY, overlay)
              : memory.createUninitializedBlock(name, start, size, overlay);
      applyProperties(block, read, write, execute, isVolatile, comment);
      return MemoryBlockQueries.describeMemoryBlock(block);
    } catch (RuntimeException error) {
      throw new IllegalArgumentException(
          "unable to create memory block " + name + ": " + error.getMessage(), error);
    } catch (Exception error) {
      throw new IllegalArgumentException(
          "unable to create memory block " + name + ": " + error.getMessage(), error);
    }
  }

  void deleteMemoryBlock(String name) {
    Memory memory = context.currentProgram().getMemory();
    MemoryBlock block = requireBlock(memory, name);
    try {
      memory.removeBlock(block, TaskMonitor.DUMMY);
    } catch (Exception error) {
      throw new IllegalArgumentException(
          "unable to remove memory block " + name + ": " + error.getMessage(), error);
    }
  }

  MemoryBlockResource splitMemoryBlock(String name, String atRaw) {
    Memory memory = context.currentProgram().getMemory();
    MemoryBlock block = requireBlock(memory, name);
    Address at = context.parseAddress(atRaw);
    if (!block.contains(at) || at.equals(block.getStart())) {
      throw new IllegalArgumentException(
          "split address must be inside block " + name + " after its start");
    }
    try {
      memory.split(block, at);
    } catch (MemoryBlockException | RuntimeException error) {
      throw new IllegalArgumentException(
          "unable to split memory block " + name + ": " + error.getMessage(), error);
    } catch (Exception error) {
      throw new IllegalArgumentException(
          "unable to split memory block " + name + ": " + error.getMessage(), error);
    }
    return MemoryBlockQueries.describeMemoryBlock(requireBlock(memory, name));
  }

  MemoryBlockResource mergeMemoryBlocks(String firstName, String secondName) {
    Memory memory = context.currentProgram().getMemory();
    MemoryBlock first = requireBlock(memory, firstName);
    MemoryBlock second = requireBlock(memory, secondName);
    try {
      MemoryBlock joined = memory.join(first, second);
      return MemoryBlockQueries.describeMemoryBlock(joined);
    } catch (MemoryBlockException | RuntimeException error) {
      throw new IllegalArgumentException(
          "unable to merge memory blocks " + firstName + " and " + secondName + ": "
              + error.getMessage(),
          error);
    } catch (Exception error) {
      throw new IllegalArgumentException(
          "unable to merge memory blocks " + firstName + " and " + secondName + ": "
              + error.getMessage(),
          error);
    }
  }

  MemoryBlockResource renameMemoryBlock(String name, String newName) {
    Memory memory = context.currentProgram().getMemory();
    MemoryBlock block = requireBlock(memory, name);
    try {
      block.setName(newName);
    } catch (Exception error) {
      throw new IllegalArgumentException(
          "unable to rename memory block " + name + " to " + newName + ": " + error.getMessage(),
          error);
    }
    return MemoryBlockQueries.describeMemoryBlock(block);
  }

  MemoryBlockResource updateMemoryBlock(
      String name,
      Boolean initialized,
      Boolean read,
      Boolean write,
      Boolean execute,
      Boolean isVolatile,
      String comment) {
    Memory memory = context.currentProgram().getMemory();
    MemoryBlock block = requireBlock(memory, name);
    if (initialized != null && initialized != block.isInitialized()) {
      try {
        block =
            initialized
                ? memory.convertToInitialized(block, (byte) 0)
                : memory.convertToUninitialized(block);
      } catch (Exception error) {
        throw new IllegalArgumentException(
            "unable to change initialized state of " + name + ": " + error.getMessage(), error);
      }
    }
    applyProperties(block, read, write, execute, isVolatile, comment);
    return MemoryBlockQueries.describeMemoryBlock(block);
  }

  private static void applyProperties(
      MemoryBlock block,
      Boolean read,
      Boolean write,
      Boolean execute,
      Boolean isVolatile,
      String comment) {
    if (read != null || write != null || execute != null) {
      block.setPermissions(
          read == null ? block.isRead() : read,
          write == null ? block.isWrite() : write,
          execute == null ? block.isExecute() : execute);
    }
    if (isVolatile != null) block.setVolatile(isVolatile);
    if (comment != null) block.setComment(comment);
  }

  private static MemoryBlock requireBlock(Memory memory, String name) {
    MemoryBlock block = memory.getBlock(name);
    if (block == null) throw new NoSuchElementException("memory block not found: " + name);
    return block;
  }
}
