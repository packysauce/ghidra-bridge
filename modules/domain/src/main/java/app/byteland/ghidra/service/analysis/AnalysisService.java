package app.byteland.ghidra.service.analysis;

import java.util.List;
import java.util.Map;

/**
 * Controls Ghidra background auto-analysis tasks.
 */
public interface AnalysisService extends AutoCloseable {
  /**
   * Starts background analysis with selected analyzers.
   *
   * @param analyzers analyzer names to run, or null for the default analyzers. The list must not be empty
   * @return snapshot of the active analysis task
   */
  AnalysisResource startAnalysis(List<String> analyzers);

  /**
   * Returns current background analysis status.
   *
   * @return analysis progress and state
   */
  AnalysisResource getStatus();

  /**
   * Requests cancellation of the active analysis. The task ends with the
   * cancelled status on the next status poll.
   *
   * @return current analysis snapshot
   */
  AnalysisResource cancelAnalysis();

  /**
   * Lists the analyzers available for the current program with their enabled
   * state from the current analysis options.
   *
   * @return analyzer descriptors sorted by name
   */
  List<AnalyzerResource> listAnalyzers();

  /**
   * Returns the current analysis option values.
   *
   * @return option name to value map
   */
  Map<String, String> getOptions();

  /**
   * Updates analysis options (typically analyzer enablement) and reinitializes
   * analysis options on the analysis manager.
   *
   * @param options option name to value updates
   * @return updated option values
   */
  Map<String, String> setOptions(Map<String, String> options);

  /**
   * Rejects new analysis requests and waits until the active analysis finishes.
   */
  @Override
  void close();

  /** Analyzer metadata with its current enablement. */
  record AnalyzerResource(
      String name,
      boolean enabled,
      boolean defaultEnabled,
      boolean canAnalyze,
      String description) {}
}
