package app.byteland.ghidra.service.script;

/** One enabled Ghidra script source directory. */
public record ScriptDirectoryResource(String path, String name, boolean system) {}
