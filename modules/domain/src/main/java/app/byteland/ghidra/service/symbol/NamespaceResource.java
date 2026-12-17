package app.byteland.ghidra.service.symbol;

/**
 * Describes one namespace or class in the program symbol table.
 */
public record NamespaceResource(
    String id,
    String name,
    String path,
    String parentPath,
    String kind,
    String sourceType) {}
