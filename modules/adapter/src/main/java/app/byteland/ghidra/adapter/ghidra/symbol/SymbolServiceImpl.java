package app.byteland.ghidra.adapter.ghidra.symbol;

import app.byteland.ghidra.adapter.ghidra.GhidraSession;
import app.byteland.ghidra.service.Page;
import app.byteland.ghidra.service.symbol.NamespaceResource;
import app.byteland.ghidra.service.symbol.SymbolResource;
import app.byteland.ghidra.service.symbol.SymbolService;

public final class SymbolServiceImpl implements SymbolService {
  private final GhidraSession context;

  public SymbolServiceImpl(GhidraSession context) {
    this.context = context;
  }

  @Override
  public Page<SymbolResource> listSymbols(SymbolQuery query) {
    return SymbolQueries.listSymbols(context, query);
  }

  @Override
  public SymbolResource getSymbol(long symbolId) {
    return SymbolDescriptions.describe(SymbolQueries.getSymbolById(context, symbolId));
  }


  @Override
  public void renameSymbol(long symbolId, String newName) {
    SymbolMutations.renameSymbol(context, SymbolQueries.getSymbolById(context, symbolId), newName);
  }

  @Override
  public void moveSymbol(long symbolId, String namespacePath) {
    SymbolMutations.moveSymbol(
        context, SymbolQueries.getSymbolById(context, symbolId), namespacePath);
  }

  @Override
  public SymbolResource createSymbol(CreateSymbol request) {
    return SymbolMutations.createSymbol(context, request);
  }

  @Override
  public void deleteSymbol(long symbolId) {
    SymbolMutations.deleteSymbol(context, symbolId);
  }

  @Override
  public Page<NamespaceResource> listNamespaces(NamespaceQuery query) {
    return NamespaceQueries.listNamespaces(context, query);
  }

  @Override
  public NamespaceResource createNamespace(String parentPath, String name) {
    return SymbolMutations.createNamespace(context, parentPath, name);
  }

  @Override
  public void deleteNamespace(String path) {
    SymbolMutations.deleteNamespace(context, path);
  }

  @Override
  public DemangleResult demangleSymbols() {
    return SymbolDemangling.apply(context);
  }
}
