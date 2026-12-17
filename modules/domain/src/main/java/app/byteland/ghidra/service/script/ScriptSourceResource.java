package app.byteland.ghidra.service.script;

/** Script metadata plus its UTF-8 source text. */
public record ScriptSourceResource(
    String name,
    String path,
    String directory,
    String language,
    String description,
    String category,
    boolean system,
    String source) {}
