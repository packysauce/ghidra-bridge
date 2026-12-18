package app.byteland.ghidra.adapter.ghidra.listing;

import app.byteland.ghidra.adapter.ghidra.GhidraSession;
import app.byteland.ghidra.service.ByteSequence;
import app.byteland.ghidra.service.listing.InstructionResource;
import ghidra.app.plugin.assembler.Assembler;
import ghidra.app.plugin.assembler.Assemblers;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Locale;

final class ListingInstructionMutations {
  private final GhidraSession context;

  ListingInstructionMutations(GhidraSession context) {
    this.context = context;
  }

  InstructionResource assembleInstruction(String rawAddress, String assembly) {
    if (assembly == null || assembly.trim().isEmpty()) {
      throw new IllegalArgumentException("assembly must not be blank");
    }
    Address address = context.parseAddress(rawAddress);
    Program program = context.currentProgram();
    try {
      Assembler assembler = Assemblers.getAssembler(program);
      byte[] bytes = assembler.assembleLine(address, assembly);
      assembler.patchProgram(bytes, address);
    } catch (Exception error) {
      throw new IllegalArgumentException(
          "unable to assemble '" + assembly + "' at " + rawAddress + ": " + error.getMessage(),
          error);
    }
    Instruction instruction = program.getListing().getInstructionAt(address);
    if (instruction == null) {
      throw new IllegalStateException("assembled bytes did not create an instruction at " + rawAddress);
    }
    return ListingDescriptions.toInstructionItem(instruction, context);
  }

  InstructionResource patchInstruction(String rawAddress, ByteSequence sequence) {
    Address address = context.parseAddress(rawAddress);
    Program program = context.currentProgram();
    byte[] bytes = decode(sequence);
    if (bytes.length == 0) {
      throw new IllegalArgumentException("bytes must not be empty");
    }
    try {
      program
          .getListing()
          .clearCodeUnits(address, address.add(bytes.length - 1), false);
      program.getMemory().setBytes(address, bytes);
      context.script().disassemble(address);
    } catch (Exception error) {
      throw new IllegalArgumentException(
          "unable to patch instruction at " + rawAddress + ": " + error.getMessage(), error);
    }
    Instruction instruction = program.getListing().getInstructionAt(address);
    if (instruction == null) {
      throw new IllegalStateException("patched bytes did not disassemble at " + rawAddress);
    }
    return ListingDescriptions.toInstructionItem(instruction, context);
  }

  private static byte[] decode(ByteSequence sequence) {
    String encoding = sequence.encoding().name().toLowerCase(Locale.ROOT);
    if ("base64".equals(encoding)) {
      return Base64.getDecoder().decode(sequence.data());
    }
    String hex = sequence.data() == null ? "" : sequence.data().trim();
    return HexFormat.of().parseHex(hex);
  }
}
