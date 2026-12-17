package app.byteland.ghidra.service.script;

/** One script visible to Ghidra's script manager. */
public record ScriptResource(
    String name,
    String path,
    String directory,
    String language,
    String description,
    String category,
    boolean system) {}
