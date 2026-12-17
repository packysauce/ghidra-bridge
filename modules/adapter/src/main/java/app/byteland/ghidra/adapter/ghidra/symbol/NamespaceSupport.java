package app.byteland.ghidra.adapter.ghidra.symbol;

import app.byteland.ghidra.service.symbol.NamespaceResource;
import ghidra.program.model.listing.GhidraClass;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import java.util.NoSuchElementException;

final class NamespaceSupport {
  private NamespaceSupport() {}

  static Namespace resolve(Program program, String rawPath) {
    SymbolTable table = program.getSymbolTable();
    if (rawPath == null || rawPath.isBlank()) {
      return program.getGlobalNamespace();
    }
    String trimmed = rawPath.trim();
    if (trimmed.equals("/") || trimmed.equalsIgnoreCase("Global") || trimmed.equals("/Global")) {
      return program.getGlobalNamespace();
    }
    String normalized = trimmed.replace("::", "/");
    while (normalized.startsWith("/")) normalized = normalized.substring(1);
    while (normalized.endsWith("/")) normalized = normalized.substring(0, normalized.length() - 1);
    if (normalized.isBlank()) return program.getGlobalNamespace();
    Namespace current = program.getGlobalNamespace();
    for (String segment : normalized.split("/")) {
      if (segment.isBlank()) continue;
      Namespace next = table.getNamespace(segment, current);
      if (next == null) {
        throw new NoSuchElementException("namespace not found: " + rawPath);
      }
      current = next;
    }
    return current;
  }

  static String pathOf(Namespace namespace) {
    if (namespace == null || namespace.isGlobal()) return "/";
    Namespace parent = namespace.getParentNamespace();
    String parentPath = pathOf(parent);
    return (parentPath.equals("/") ? "/" : parentPath + "/") + namespace.getName();
  }

  static String parentPathOf(Namespace namespace) {
    if (namespace == null || namespace.isGlobal()) return "/";
    return pathOf(namespace.getParentNamespace());
  }

  static NamespaceResource describe(Namespace namespace, Program program) {
    Symbol symbol = namespace.getSymbol();
    String kind =
        namespace instanceof GhidraClass
            ? "class"
            : namespace.isLibrary() ? "library" : "namespace";
    return new NamespaceResource(
        symbol == null ? String.valueOf(namespace.getID()) : String.valueOf(symbol.getID()),
        namespace.getName(),
        pathOf(namespace),
        parentPathOf(namespace),
        kind,
        symbol == null ? null : String.valueOf(symbol.getSource()));
  }
}
