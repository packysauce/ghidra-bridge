package app.byteland.ghidra.service.symbol;

import app.byteland.ghidra.service.AddressScanOptions;
import app.byteland.ghidra.service.Page;
import java.util.List;

/**
 * Lists, reads, and renames program symbols.
 */
public interface SymbolService {
  /**
   * Search criteria and filters for symbol queries.
   */
  record SymbolQuery(
      AddressScanOptions scan,
      String name,
      String address,
      String type,
      String namespace,
      String sourceType,
      boolean caseSensitive,
      int limit,
      String cursor) {
    public SymbolQuery {
      if (scan == null) throw new IllegalArgumentException("scan is required");
      if (limit < 1 || limit > 1000) throw new IllegalArgumentException("limit must be in 1..1000");
    }
  }

  /**
   * Returns one page of symbols that match the query.
   */
  Page<SymbolResource> listSymbols(SymbolQuery query);

  /**
   * Returns symbol details by unique symbol identifier.
   */
  SymbolResource getSymbol(long symbolId);

  /**
   * Renames a symbol by its unique identifier.
   */
  void renameSymbol(long symbolId, String newName);

  /**
   * Moves a symbol into another namespace (path "/" or "/net/inner").
   */
  default void moveSymbol(long symbolId, String namespacePath) {
    throw new UnsupportedOperationException("moveSymbol");
  }

  /**
   * Creates a label, class, namespace, or function symbol.
   */
  SymbolResource createSymbol(CreateSymbol request);

  /**
   * Deletes a symbol by its unique identifier.
   */
  void deleteSymbol(long symbolId);

  /**
   * Returns one page of program namespaces and classes.
   */
  Page<NamespaceResource> listNamespaces(NamespaceQuery query);

  /**
   * Creates a namespace under an existing parent path.
   */
  NamespaceResource createNamespace(String parentPath, String name);

  /**
   * Deletes a non-global namespace by its path.
   */
  void deleteNamespace(String path);

  /**
   * Parameters for creating a symbol at an address.
   */
  record CreateSymbol(
      String address, String name, String kind, String namespace, boolean primary) {
    public CreateSymbol {
      if (address == null || address.isBlank()) {
        throw new IllegalArgumentException("address is required");
      }
      if (name == null || name.isBlank()) {
        throw new IllegalArgumentException("name must not be blank");
      }
      if (kind == null || kind.isBlank()) kind = "label";
    }
  }

  /**
   * Filter and paging options for namespace listings.
   */
  record NamespaceQuery(String parentPath, String query, int limit, String cursor) {
    public NamespaceQuery {
      if (limit < 1 || limit > 1000) {
        throw new IllegalArgumentException("limit must be in 1..1000");
      }
    }
  }

  /** Applies native C++ names without function or data type changes. */
  DemangleResult demangleSymbols();

  record DemangleResult(int renamed, int failed, List<String> failures) {
    public DemangleResult {
      failures = List.copyOf(failures);
    }
  }
}
