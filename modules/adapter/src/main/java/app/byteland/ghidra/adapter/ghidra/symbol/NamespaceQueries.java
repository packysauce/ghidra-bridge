package app.byteland.ghidra.adapter.ghidra.symbol;

import app.byteland.ghidra.adapter.ghidra.GhidraSession;
import app.byteland.ghidra.service.Page;
import app.byteland.ghidra.service.symbol.NamespaceResource;
import app.byteland.ghidra.service.symbol.SymbolService.NamespaceQuery;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolType;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

final class NamespaceQueries {
  private NamespaceQueries() {}

  static Page<NamespaceResource> listNamespaces(GhidraSession context, NamespaceQuery query) {
    Program program = context.currentProgram();
    String parentFilter = null;
    if (query.parentPath() != null && !query.parentPath().isBlank()) {
      parentFilter = NamespaceSupport.pathOf(NamespaceSupport.resolve(program, query.parentPath()));
    }
    String search =
        query.query() == null ? null : query.query().trim().toLowerCase(Locale.ROOT);
    Map<String, NamespaceResource> byPath = new TreeMap<>();
    SymbolIterator symbols = program.getSymbolTable().getDefinedSymbols();
    while (symbols.hasNext()) {
      Symbol symbol = symbols.next();
      SymbolType type = symbol.getSymbolType();
      if (!SymbolType.NAMESPACE.equals(type)
          && !SymbolType.CLASS.equals(type)
          && !SymbolType.LIBRARY.equals(type)) {
        continue;
      }
      if (!(symbol.getObject() instanceof Namespace namespace) || namespace.isGlobal()) continue;
      NamespaceResource resource = NamespaceSupport.describe(namespace, program);
      if (parentFilter != null && !parentFilter.equals(resource.parentPath())) continue;
      if (search != null
          && !resource.name().toLowerCase(Locale.ROOT).contains(search)
          && !resource.path().toLowerCase(Locale.ROOT).contains(search)) {
        continue;
      }
      byPath.putIfAbsent(resource.path(), resource);
    }
    List<NamespaceResource> items = new ArrayList<>(byPath.values());
    return Page.paginate(items, query.limit(), query.cursor(), NamespaceResource::path);
  }
}
