package app.byteland.ghidra.service.script;

import java.util.List;

/** Snapshot of one asynchronous script run (stdout + stderr combined in output). */
public record ScriptRunResource(
    String id,
    String path,
    String name,
    String status,
    String output,
    String error,
    int exitCode,
    List<String> args,
    long startedAt,
    long finishedAt) {
  public ScriptRunResource {
    args = args == null ? List.of() : List.copyOf(args);
  }
}
