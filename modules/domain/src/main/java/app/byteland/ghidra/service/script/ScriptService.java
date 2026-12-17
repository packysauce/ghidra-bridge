package app.byteland.ghidra.service.script;

import app.byteland.ghidra.service.Page;
import java.util.List;

/** Lists, reads, runs, and cancels Ghidra scripts. */
public interface ScriptService {
  record ScriptQuery(String directory, String query, int limit, String cursor) {
    public ScriptQuery {
      if (limit < 1 || limit > 1000) {
        throw new IllegalArgumentException("limit must be in 1..1000");
      }
    }
  }

  Page<ScriptResource> listScripts(ScriptQuery query);

  Page<ScriptDirectoryResource> listDirectories(int limit, String cursor);

  ScriptSourceResource readScript(String path);

  ScriptRunResource runScriptAsync(String path, List<String> args);

  ScriptRunResource getScriptRun(String id);

  ScriptRunResource cancelScript(String id);

  /** Placeholder used by metadata-only catalogs and older test fixtures. */
  static ScriptService unsupported() {
    return new ScriptService() {
      @Override
      public Page<ScriptResource> listScripts(ScriptQuery query) {
        throw new UnsupportedOperationException("listScripts");
      }

      @Override
      public Page<ScriptDirectoryResource> listDirectories(int limit, String cursor) {
        throw new UnsupportedOperationException("listDirectories");
      }

      @Override
      public ScriptSourceResource readScript(String path) {
        throw new UnsupportedOperationException("readScript");
      }

      @Override
      public ScriptRunResource runScriptAsync(String path, List<String> args) {
        throw new UnsupportedOperationException("runScriptAsync");
      }

      @Override
      public ScriptRunResource getScriptRun(String id) {
        throw new UnsupportedOperationException("getScriptRun");
      }

      @Override
      public ScriptRunResource cancelScript(String id) {
        throw new UnsupportedOperationException("cancelScript");
      }
    };
  }
}
