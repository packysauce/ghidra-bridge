package app.byteland.ghidra.adapter.ghidra.reference;

import app.byteland.ghidra.adapter.ghidra.AddressUtil;
import app.byteland.ghidra.adapter.ghidra.GhidraSession;
import app.byteland.ghidra.service.reference.ReferenceResource;
import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import java.util.Locale;

final class ReferenceMutations {
  private final GhidraSession context;

  ReferenceMutations(GhidraSession context) {
    this.context = context;
  }

  ReferenceResource createReference(
      String fromRaw,
      String toRaw,
      Integer operandIndex,
      String type,
      String sourceType,
      Boolean primary) {
    Address from = context.parseAddress(fromRaw);
    Address to = context.parseAddress(toRaw);
    RefType refType = refType(type);
    SourceType source = sourceType(sourceType);
    int operand = operandIndex == null ? Reference.MNEMONIC : operandIndex;
    ReferenceManager manager = context.currentProgram().getReferenceManager();
    Reference reference = manager.addMemoryReference(from, to, refType, source, operand);
    if (reference == null) {
      throw new IllegalArgumentException(
          "unable to create reference from " + fromRaw + " to " + toRaw);
    }
    if (primary != null) {
      manager.setPrimary(reference, primary);
      if (primary) {
        reference = manager.getReference(from, to, operand);
      }
    }
    String canonicalFrom = AddressUtil.canonicalAddress(from);
    return ReferenceDescriptions.describe(reference, from, canonicalFrom);
  }

  boolean deleteReference(
      String fromRaw, String toRaw, Integer operandIndex, String type) {
    Address from = context.parseAddress(fromRaw);
    Address to = context.parseAddress(toRaw);
    ReferenceManager manager = context.currentProgram().getReferenceManager();
    RefType expectedType = type == null || type.isBlank() ? null : refType(type);
    Reference target = null;
    int operand = operandIndex == null ? Reference.MNEMONIC : operandIndex;
    Reference[] candidates = manager.getReferencesFrom(from);
    if (candidates != null) {
      for (Reference candidate : candidates) {
        if (!candidate.getToAddress().equals(to)) continue;
        if (operandIndex != null && candidate.getOperandIndex() != operand) continue;
        if (expectedType != null && !candidate.getReferenceType().equals(expectedType)) continue;
        target = candidate;
        break;
      }
    }
    if (target == null) {
      return false;
    }
    manager.delete(target);
    return true;
  }

  private static RefType refType(String raw) {
    String key = raw == null || raw.isBlank() ? "data" : raw.trim().toLowerCase(Locale.ROOT);
    return switch (key) {
      case "data" -> RefType.DATA;
      case "param" -> RefType.PARAM;
      case "read" -> RefType.READ;
      case "write" -> RefType.WRITE;
      case "read_write", "readwrite" -> RefType.READ_WRITE;
      case "read_ind" -> RefType.READ_IND;
      case "write_ind" -> RefType.WRITE_IND;
      case "read_write_ind" -> RefType.READ_WRITE_IND;
      case "thunk" -> RefType.THUNK;
      case "external", "external_ref" -> RefType.EXTERNAL_REF;
      default -> throw new IllegalArgumentException("unsupported reference type: " + raw);
    };
  }

  private static SourceType sourceType(String raw) {
    if (raw == null || raw.isBlank()) {
      return SourceType.USER_DEFINED;
    }
    String normalized = raw.trim().toUpperCase(Locale.ROOT).replace('-', '_');
    try {
      SourceType source = SourceType.valueOf(normalized);
      if (source == SourceType.DEFAULT) {
        return SourceType.USER_DEFINED;
      }
      return source;
    } catch (IllegalArgumentException unknown) {
      throw new IllegalArgumentException("unsupported source_type: " + raw);
    }
  }
}
