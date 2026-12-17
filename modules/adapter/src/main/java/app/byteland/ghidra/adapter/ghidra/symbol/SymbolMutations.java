package app.byteland.ghidra.adapter.ghidra.symbol;

import app.byteland.ghidra.adapter.ghidra.GhidraSession;
import app.byteland.ghidra.adapter.ghidra.ScriptSymbolRenamer;
import app.byteland.ghidra.service.symbol.NamespaceResource;
import app.byteland.ghidra.service.symbol.SymbolResource;
import app.byteland.ghidra.service.symbol.SymbolService.CreateSymbol;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CircularDependencyException;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import java.util.NoSuchElementException;

final class SymbolMutations {
  private SymbolMutations() {}

  static void renameSymbol(GhidraSession context, Symbol symbol, String newName) {
    ScriptSymbolRenamer.rename(context, symbol, newName);
  }

  static void moveSymbol(GhidraSession context, Symbol symbol, String namespacePath) {
    if (namespacePath == null || namespacePath.isBlank()) {
      throw new IllegalArgumentException("namespace path is required");
    }
    Namespace target = NamespaceSupport.resolve(context.currentProgram(), namespacePath);
    try {
      symbol.setNamespace(target);
    } catch (DuplicateNameException | InvalidInputException | CircularDependencyException error) {
      throw new IllegalArgumentException(
          "unable to move symbol " + symbol.getName() + ": " + error.getMessage(), error);
    }
    symbol.setSource(SourceType.USER_DEFINED);
  }

  static SymbolResource createSymbol(GhidraSession context, CreateSymbol request) {
    Address address = context.parseAddress(request.address());
    SymbolTable table = context.currentProgram().getSymbolTable();
    Namespace parent = NamespaceSupport.resolve(context.currentProgram(), request.namespace());
    String kind = request.kind().trim().toLowerCase(java.util.Locale.ROOT);
    Symbol symbol;
    try {
      symbol =
          switch (kind) {
            case "label" -> table.createLabel(address, request.name(), parent, SourceType.USER_DEFINED);
            case "class" -> table.createClass(parent, request.name(), SourceType.USER_DEFINED).getSymbol();
            case "namespace" ->
                table.createNameSpace(parent, request.name(), SourceType.USER_DEFINED).getSymbol();
            case "function" -> {
              Function function =
                  context.currentProgram().getFunctionManager().getFunctionAt(address);
              if (function == null) {
                throw new NoSuchElementException(
                    "function does not exist at " + request.address() + "; use function.create first");
              }
              yield function.getSymbol();
            }
            default ->
                throw new IllegalArgumentException(
                    "unsupported symbol kind: " + request.kind() + " (use label, function, class, namespace)");
          };
    } catch (DuplicateNameException | InvalidInputException error) {
      throw new IllegalArgumentException(
          "unable to create symbol: " + error.getMessage(), error);
    }
    if (request.primary() && !symbol.isPrimary() && !symbol.setPrimary()) {
      throw new IllegalArgumentException("unable to make symbol primary: " + request.name());
    }
    Symbol refreshed = table.getSymbol(symbol.getID());
    return SymbolDescriptions.describe(refreshed == null ? symbol : refreshed);
  }

  static void deleteSymbol(GhidraSession context, long symbolId) {
    Symbol symbol = SymbolQueries.getSymbolById(context, symbolId);
    if (SymbolType.FUNCTION.equals(symbol.getSymbolType())) {
      throw new IllegalArgumentException("function symbols are removed with function.delete");
    }
    if (symbol.isDeleted()) return;
    if (!symbol.delete()) {
      throw new IllegalArgumentException("unable to delete symbol: " + symbol.getName());
    }
  }

  static NamespaceResource createNamespace(GhidraSession context, String parentPath, String name) {
    if (name == null || name.isBlank()) {
      throw new IllegalArgumentException("namespace name must not be blank");
    }
    Namespace parent = NamespaceSupport.resolve(context.currentProgram(), parentPath);
    SymbolTable table = context.currentProgram().getSymbolTable();
    if (table.getNamespace(name, parent) != null) {
      throw new IllegalArgumentException(
          "namespace already exists: " + NamespaceSupport.pathOf(parent) + "/" + name);
    }
    try {
      Namespace created = table.createNameSpace(parent, name, SourceType.USER_DEFINED);
      return NamespaceSupport.describe(created, context.currentProgram());
    } catch (DuplicateNameException | InvalidInputException error) {
      throw new IllegalArgumentException(
          "unable to create namespace: " + error.getMessage(), error);
    }
  }

  static void deleteNamespace(GhidraSession context, String path) {
    Namespace namespace = NamespaceSupport.resolve(context.currentProgram(), path);
    if (namespace.isGlobal()) {
      throw new IllegalArgumentException("the global namespace cannot be deleted");
    }
    Symbol symbol = namespace.getSymbol();
    if (symbol == null || !symbol.delete()) {
      throw new IllegalArgumentException("unable to delete namespace: " + path);
    }
  }
}
