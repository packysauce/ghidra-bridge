package app.byteland.ghidra.adapter.ghidra.analysis;

import app.byteland.ghidra.ExecutorShutdown;
import app.byteland.ghidra.adapter.ghidra.GhidraSession;
import app.byteland.ghidra.service.analysis.AnalysisResource;
import app.byteland.ghidra.service.analysis.AnalysisService;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.services.Analyzer;
import ghidra.program.model.listing.Program;
import ghidra.program.util.GhidraProgramUtilities;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class AnalysisServiceImpl implements AnalysisService {
  private final GhidraSession context;
  private final Program program;
  private final AutoAnalysisManager manager;
  private final ExecutorService executor;
  private final Object lock = new Object();
  private AnalysisTask currentTask;
  private boolean closed;

  public AnalysisServiceImpl(GhidraSession context) {
    this.context = Objects.requireNonNull(context, "context");
    this.program = context.currentProgram();
    this.manager = AutoAnalysisManager.getAnalysisManager(program);
    this.executor = Executors.newSingleThreadExecutor(new AnalysisThreadFactory(program.getName()));
  }

  @Override
  public AnalysisResource startAnalysis(List<String> analyzers) {
    synchronized (lock) {
      boolean bridgeRunning = currentTask != null && currentTask.isRunning();
      switch (AnalysisStatusPolicy.start(closed, bridgeRunning, manager.isAnalyzing())) {
        case REJECT_CLOSED -> throw new IllegalStateException("analysis service is closed");
        case RETURN_BRIDGE -> {
          return currentTask.snapshot();
        }
        case RETURN_GHIDRA -> {
          return globalStatus(AnalysisResource.Status.RUNNING);
        }
        case START_BRIDGE -> {
          AnalyzerSelection selection = AnalyzerSelection.from(analyzers);
          AnalysisTask task = new AnalysisTask(context, manager, selection);
          executor.execute(task::run);
          currentTask = task;
          return currentTask.snapshot();
        }
      }
      throw new AssertionError("unreachable analysis start decision");
    }
  }

  @Override
  public AnalysisResource getStatus() {
    synchronized (lock) {
      boolean bridgeRunning = currentTask != null && currentTask.isRunning();
      boolean ghidraRunning = manager.isAnalyzing();
      return switch (AnalysisStatusPolicy.status(
          currentTask != null, bridgeRunning, ghidraRunning)) {
        case BRIDGE -> currentTask.snapshot();
        case GHIDRA ->
            globalStatus(
                ghidraRunning ? AnalysisResource.Status.RUNNING : AnalysisResource.Status.IDLE);
      };
    }
  }

  @Override
  public AnalysisResource cancelAnalysis() {
    synchronized (lock) {
      if (closed) {
        throw new IllegalStateException("analysis service is closed");
      }
      if (currentTask != null && currentTask.isRunning()) {
        currentTask.cancel();
      }
      manager.cancelQueuedTasks();
      return getStatus();
    }
  }

  @Override
  public List<AnalyzerResource> listAnalyzers() {
    synchronized (lock) {
      Map<String, String> current =
          context.script().getCurrentAnalysisOptionsAndValues(program);
      List<AnalyzerResource> result = new ArrayList<>();
      for (Map.Entry<String, String> entry : current.entrySet()) {
        Analyzer analyzer = manager.getAnalyzer(entry.getKey());
        if (analyzer == null) continue;
        boolean enabled =
            entry.getValue() == null
                ? analyzer.getDefaultEnablement(program)
                : Boolean.parseBoolean(entry.getValue());
        result.add(
            new AnalyzerResource(
                analyzer.getName(),
                enabled,
                analyzer.getDefaultEnablement(program),
                analyzer.canAnalyze(program),
                analyzer.getDescription()));
      }
      result.sort(Comparator.comparing(AnalyzerResource::name));
      return result;
    }
  }

  @Override
  public Map<String, String> getOptions() {
    synchronized (lock) {
      return context.script().getCurrentAnalysisOptionsAndValues(program);
    }
  }

  @Override
  public Map<String, String> setOptions(Map<String, String> options) {
    if (options == null || options.isEmpty()) {
      throw new IllegalArgumentException("options must not be empty");
    }
    synchronized (lock) {
      if (closed) {
        throw new IllegalStateException("analysis service is closed");
      }
      if (manager.isAnalyzing()) {
        throw new IllegalStateException("analysis is already running");
      }
      for (String key : options.keySet()) {
        if (manager.getAnalyzer(key) == null) {
          throw new IllegalArgumentException("unknown analyzer option: " + key);
        }
      }
      context.script().setAnalysisOptions(program, options);
      manager.initializeOptions();
      return context.script().getCurrentAnalysisOptionsAndValues(program);
    }
  }

  /**
   * Cancels the active analysis and waits until it stops.
   *
   * <p>The session ends when its connection closes or the host process stops. An
   * analysis can run for hours, so close must not wait for it to complete. The program keeps the
   * analysis results that exist when the analysis stops.
   */
  @Override
  public void close() {
    AnalysisTask task;
    synchronized (lock) {
      closed = true;
      task = currentTask;
    }
    if (task != null) {
      task.cancel();
    }
    manager.cancelQueuedTasks();
    ExecutorShutdown.shutdownAndAwait(executor);
    AnalysisManagerWait.awaitIdle(manager);
  }

  private AnalysisResource globalStatus(AnalysisResource.Status state) {
    return new AnalysisResource(
        AnalysisResource.Kind.GHIDRA,
        state,
        GhidraProgramUtilities.isAnalyzed(program),
        null,
        null,
        null,
        null);
  }
}
