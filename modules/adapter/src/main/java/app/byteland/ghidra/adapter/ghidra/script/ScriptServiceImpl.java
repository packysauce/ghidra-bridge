package app.byteland.ghidra.adapter.ghidra.script;

import app.byteland.ghidra.adapter.ghidra.GhidraSession;
import app.byteland.ghidra.service.Page;
import app.byteland.ghidra.service.script.ScriptDirectoryResource;
import app.byteland.ghidra.service.script.ScriptResource;
import app.byteland.ghidra.service.script.ScriptRunResource;
import app.byteland.ghidra.service.script.ScriptService;
import app.byteland.ghidra.service.script.ScriptSourceResource;
import generic.jar.ResourceFile;
import ghidra.app.script.GhidraScript;
import ghidra.app.script.GhidraScriptProvider;
import ghidra.app.script.GhidraScriptUtil;
import ghidra.app.script.GhidraState;
import ghidra.app.script.ScriptInfo;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitorAdapter;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/** Adapter implementation of B10: Ghidra script listing, reading, async run, cancel. */
public final class ScriptServiceImpl implements ScriptService {
  private static final int MAX_WALK_DEPTH = 6;
  private static final int MAX_WALK_FILES = 5000;
  private static final int MAX_OUTPUT_CHARS = 512_000;

  private final GhidraSession session;
  private final Map<String, RunState> runs = new ConcurrentHashMap<>();
  private final AtomicLong runIds = new AtomicLong();

  public ScriptServiceImpl(GhidraSession session) {
    this.session = Objects.requireNonNull(session, "session");
  }

  @Override
  public Page<ScriptResource> listScripts(ScriptQuery query) {
    String directory = normalizeFilterDirectory(query == null ? null : query.directory());
    String needle = query == null || query.query() == null ? "" : query.query().trim().toLowerCase();
    int limit = query == null ? Page.MAX_LIMIT : Page.clampLimit(query.limit());
    String cursor = query == null ? null : query.cursor();
    List<ScriptResource> all = new ArrayList<>();
    for (ResourceFile dir : scriptDirectories()) {
      String dirPath = canonicalPath(dir);
      if (directory != null && !dirPath.equals(directory) && !dirPath.startsWith(directory + "/")) {
        continue;
      }
      boolean system = GhidraScriptUtil.isSystemScript(dir);
      walk(dir, dirPath, system, needle, all, 0, new int[] {0});
      if (all.size() >= MAX_WALK_FILES) break;
    }
    all.sort(Comparator.comparing(ScriptResource::path));
    return Page.paginate(all, limit, cursor, ScriptResource::path);
  }

  @Override
  public Page<ScriptDirectoryResource> listDirectories(int limit, String cursor) {
    List<ScriptDirectoryResource> dirs = new ArrayList<>();
    for (ResourceFile dir : scriptDirectories()) {
      dirs.add(new ScriptDirectoryResource(canonicalPath(dir), dir.getName(), GhidraScriptUtil.isSystemScript(dir)));
    }
    dirs.sort(Comparator.comparing(ScriptDirectoryResource::path));
    return Page.paginate(dirs, limit, cursor, ScriptDirectoryResource::path);
  }

  @Override
  public ScriptSourceResource readScript(String rawPath) {
    ResourceFile file = resolveScript(rawPath);
    ScriptResource meta = describe(file);
    try (var in = file.getInputStream()) {
      String source = new String(in.readAllBytes(), StandardCharsets.UTF_8);
      return new ScriptSourceResource(
          meta.name(),
          meta.path(),
          meta.directory(),
          meta.language(),
          meta.description(),
          meta.category(),
          meta.system(),
          source);
    } catch (IOException error) {
      throw new IllegalStateException("Unable to read script " + rawPath + ": " + error.getMessage(), error);
    }
  }

  @Override
  public ScriptRunResource runScriptAsync(String rawPath, List<String> args) {
    ResourceFile file = resolveScript(rawPath);
    ScriptResource meta = describe(file);
    List<String> safeArgs = args == null ? List.of() : List.copyOf(args);
    String id = "script-" + runIds.incrementAndGet();
    RunState run = new RunState(id, meta.path(), meta.name(), safeArgs);
    runs.put(id, run);
    Thread worker = new Thread(() -> execute(run, file), "ghidra-script-" + id);
    worker.setDaemon(true);
    worker.start();
    return run.snapshot();
  }

  @Override
  public ScriptRunResource getScriptRun(String id) {
    RunState run = runs.get(id);
    if (run == null) throw new NoSuchElementException("No script run: " + id);
    return run.snapshot();
  }

  @Override
  public ScriptRunResource cancelScript(String id) {
    RunState run = runs.get(id);
    if (run == null) throw new NoSuchElementException("No script run: " + id);
    if (run.isActive()) {
      run.status = "cancelling";
      run.monitor.cancel();
    }
    return run.snapshot();
  }

  @SuppressWarnings("deprecation")
  private void execute(RunState run, ResourceFile file) {
    PrintWriter writer = new PrintWriter(new OutputStreamWriter(new java.io.OutputStream() {
      @Override
      public void write(int b) {
        run.append(String.valueOf((char) (b & 0xff)));
      }

      @Override
      public void write(byte[] b, int off, int len) {
        run.append(new String(b, off, len, StandardCharsets.UTF_8));
      }
    }, StandardCharsets.UTF_8), true);
    try {
      GhidraScriptProvider provider = GhidraScriptUtil.getProvider(file);
      if (provider == null) {
        throw new IllegalArgumentException("Unsupported script provider for " + file.getName());
      }
      GhidraScript script = provider.getScriptInstance(file, writer);
      script.setScriptArgs(run.args.toArray(String[]::new));
      Program program = session.currentProgramOrNull();
      GhidraState state = new GhidraState(null, null, program, null, null, null);
      script.set(state, run.monitor, writer);
      script.execute(state, run.monitor, writer);
      if (run.monitor.isCancelled()) {
        run.finish("cancelled", "Cancelled", 130);
      } else {
        run.finish("done", null, 0);
      }
    } catch (Throwable error) {
      if (run.monitor.isCancelled() || error instanceof CancelledException || hasCancelledCause(error)) {
        run.finish("cancelled", "Cancelled", 130);
      } else {
        String detail = errorDetail(error);
        run.append("\nERROR: " + detail + "\n");
        run.finish("failed", detail, 1);
      }
    } finally {
      writer.flush();
    }
  }

  private static boolean hasCancelledCause(Throwable error) {
    Throwable cursor = error;
    while (cursor != null) {
      if (cursor instanceof CancelledException) return true;
      cursor = cursor.getCause();
    }
    return false;
  }

  private static String errorDetail(Throwable error) {
    String message = error.getMessage();
    if (message == null || message.isBlank()) return error.getClass().getSimpleName();
    return error.getClass().getSimpleName() + ": " + message;
  }

  private List<ResourceFile> scriptDirectories() {
    List<ResourceFile> dirs = new ArrayList<>();
    try {
      for (ResourceFile rf : GhidraScriptUtil.getEnabledScriptSourceDirectories()) {
        if (rf != null && rf.isDirectory()) dirs.add(rf);
      }
    } catch (Throwable ignored) {
      // Headless test contexts may not initialize Ghidra's bundle host.
    }
    if (dirs.isEmpty()) {
      try {
        ResourceFile user = GhidraScriptUtil.getUserScriptDirectory();
        if (user != null && user.isDirectory()) dirs.add(user);
      } catch (Throwable ignored) {
        // No script directories available in this context.
      }
    }
    return dirs;
  }

  private static String normalizeFilterDirectory(String raw) {
    if (raw == null || raw.isBlank()) return null;
    try {
      return Path.of(raw).toAbsolutePath().normalize().toString();
    } catch (Exception ignored) {
      return raw;
    }
  }

  private void walk(
      ResourceFile dir,
      String rootPath,
      boolean system,
      String needle,
      List<ScriptResource> out,
      int depth,
      int[] fileCount) {
    if (depth > MAX_WALK_DEPTH || fileCount[0] >= MAX_WALK_FILES) return;
    ResourceFile[] children = dir.listFiles();
    if (children == null) return;
    for (ResourceFile child : children) {
      if (fileCount[0] >= MAX_WALK_FILES) return;
      if (child.isDirectory()) {
        walk(child, rootPath, system, needle, out, depth + 1, fileCount);
        continue;
      }
      if (!GhidraScriptUtil.hasScriptProvider(child)) continue;
      ScriptResource resource = describe(child, system, rootPath);
      fileCount[0]++;
      if (!needle.isEmpty()) {
        String haystack =
            (resource.name() + " " + resource.path() + " " + resource.description() + " " + resource.category())
                .toLowerCase();
        if (!haystack.contains(needle)) continue;
      }
      out.add(resource);
    }
  }

  private static ScriptResource describe(ResourceFile file) {
    for (ResourceFile dir : GhidraScriptUtil.getEnabledScriptSourceDirectories()) {
      if (dir != null && dir.isDirectory()) {
        String dirPath = canonicalPath(dir);
        String filePath = canonicalPath(file);
        if (filePath.equals(dirPath) || filePath.startsWith(dirPath + "/")) {
          return describe(file, GhidraScriptUtil.isSystemScript(dir), dirPath);
        }
      }
    }
    return describe(file, false, parentDir(file));
  }

  private static ScriptResource describe(ResourceFile file, boolean system, String directory) {
    String name = GhidraScriptUtil.getBaseName(file);
    String language = "unknown";
    String description = "";
    String category = "";
    GhidraScriptProvider provider = GhidraScriptUtil.getProvider(file);
    if (provider != null) {
      language = provider.getExtension();
    }
    try {
      ScriptInfo info = GhidraScriptUtil.newScriptInfo(file);
      if (info != null) {
        if (info.getName() != null && !info.getName().isBlank()) name = info.getName();
        if (info.getDescription() != null) description = info.getDescription();
        if (info.getCategory() != null) category = String.join("/", info.getCategory());
      }
    } catch (Throwable ignored) {
      // Metadata is best-effort; some providers throw for uncompiled scripts.
    }
    return new ScriptResource(name, canonicalPath(file), directory, language, description, category, system);
  }

  private ResourceFile resolveScript(String rawPath) {
    if (rawPath == null || rawPath.isBlank()) {
      throw new IllegalArgumentException("path is required");
    }
    Path candidate;
    try {
      candidate = Path.of(rawPath).toAbsolutePath().normalize();
    } catch (Exception error) {
      throw new IllegalArgumentException("Invalid script path: " + rawPath);
    }
    boolean underDir = false;
    for (ResourceFile dir : scriptDirectories()) {
      Path root = Path.of(canonicalPath(dir));
      if (candidate.startsWith(root)) {
        underDir = true;
        break;
      }
    }
    if (!underDir) {
      throw new IllegalArgumentException("Script path is outside enabled script directories: " + rawPath);
    }
    ResourceFile file = new ResourceFile(candidate.toFile());
    if (!file.isFile() || !GhidraScriptUtil.hasScriptProvider(file)) {
      throw new NoSuchElementException("No script at: " + rawPath);
    }
    return file;
  }

  private static String parentDir(ResourceFile file) {
    ResourceFile parent = file.getParentFile();
    return parent == null ? "" : canonicalPath(parent);
  }

  private static String canonicalPath(ResourceFile file) {
    try {
      return file.getCanonicalPath();
    } catch (IOException error) {
      return file.getAbsolutePath();
    }
  }

  private final class RunState {
    final String id;
    final String path;
    final String name;
    final List<String> args;
    final long startedAt;
    final TaskMonitorAdapter monitor = new TaskMonitorAdapter();
    final StringBuffer output = new StringBuffer();
    volatile String status = "running";
    volatile String error;
    // The wire schema allows exit_code >= 0 while a run is still active; -1 is
    // outside the contract (and made script.run_async fail output validation).
    volatile int exitCode = 0;
    volatile long finishedAt;

    RunState(String id, String path, String name, List<String> args) {
      this.id = id;
      this.path = path;
      this.name = name;
      this.args = args;
      this.startedAt = System.currentTimeMillis();
    }

    boolean isActive() {
      return "running".equals(status) || "cancelling".equals(status);
    }

    synchronized void append(String text) {
      if (text == null || text.isEmpty()) return;
      int room = MAX_OUTPUT_CHARS - output.length();
      if (room <= 0) return;
      if (text.length() > room) text = text.substring(0, room) + "\n…[output truncated]\n";
      output.append(text);
    }

    synchronized void finish(String status, String error, int exitCode) {
      this.status = status;
      this.error = error;
      this.exitCode = exitCode;
      this.finishedAt = System.currentTimeMillis();
    }

    synchronized ScriptRunResource snapshot() {
      String text = output.toString();
      return new ScriptRunResource(
          id, path, name, status, text, error, exitCode, args, startedAt, finishedAt);
    }
  }
}
