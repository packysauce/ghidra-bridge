package app.byteland.ghidra.api;

import static app.byteland.ghidra.api.ApiRegistry.ANALYSIS_START_METHOD;
import static app.byteland.ghidra.api.ApiRegistry.stringList;

import app.byteland.ghidra.api.ApiMethod.MethodEffects;
import app.byteland.ghidra.service.Page;
import app.byteland.ghidra.service.analysis.AnalysisResource;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

final class AnalysisMethods implements ApiMethodProvider {
  private final ApiRegistry registry;

  AnalysisMethods(ApiRegistry registry) {
    this.registry = registry;
  }

  @Override
  public void register() {
    Map<String, Object> fields = ApiRegistry.fieldsSchema();
    Set<String> analysisFields =
        Set.of(
            ApiVocabulary.KIND,
            "status",
            "analyzed",
            "task_id",
            "started_at",
            "finished_at",
            "progress");
    registry.read(
        "analysis.get",
        ApiSchemaCatalog.input(ApiSchemaCatalog.props(ApiVocabulary.FIELDS, fields)),
        analysisFields,
        List.of(ApiVocabulary.KIND),
        request -> registry.services().analysisService().getStatus());
    registry.writeResult(
        ANALYSIS_START_METHOD,
        MethodEffects.mutationWithoutTransaction(false, false),
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                "analyzers",
                WireSchema.array(
                    WireSchema.nonBlankString(), 1, ApiSchemaCatalog.MAX_NESTED_ITEMS))),
        ApiSchemaCatalog.resourceSchema(analysisFields, List.of(ApiVocabulary.KIND)),
        request ->
            registry
                .services()
                .analysisService()
                .startAnalysis(stringList(request.get("analyzers"))));
    registry.writeResult(
        "analysis.cancel",
        MethodEffects.lifecycle(false, true),
        "Request cancellation of the active analysis. Poll analysis.get until status is cancelled.",
        ApiSchemaCatalog.input(ApiSchemaCatalog.props(ApiVocabulary.FIELDS, fields)),
        ApiSchemaCatalog.resourceSchema(analysisFields, List.of(ApiVocabulary.KIND)),
        request -> registry.services().analysisService().cancelAnalysis());
    Set<String> analyzerFields =
        Set.of(
            ApiVocabulary.NAME,
            "enabled",
            "default_enabled",
            "can_analyze",
            "description");
    registry.writeListResult(
        "analysis.list_analyzers",
        MethodEffects.readOnlyMethod(),
        "List analyzers available for the active program with enabled/default state.",
        ApiSchemaCatalog.input(ApiSchemaCatalog.props(ApiVocabulary.FIELDS, fields)),
        analyzerFields,
        List.of(ApiVocabulary.NAME),
        request -> {
          var analyzers = registry.services().analysisService().listAnalyzers();
          return Page.of(analyzers, Math.max(1, analyzers.size()), null);
        });
    registry.writeResult(
        "analysis.set_options",
        MethodEffects.mutationWithoutTransaction(false, false),
        "Update analysis options such as analyzer enablement and return the resulting options.",
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props("options", WireSchema.openObject()), "options"),
        WireSchema.object(
            Map.of("options", WireSchema.openObject()), "options"),
        request -> {
          Object raw = request.get("options");
          if (!(raw instanceof Map<?, ?> map)) {
            throw new IllegalArgumentException("options must be an object of name/value pairs");
          }
          Map<String, String> updates = new LinkedHashMap<>();
          for (Map.Entry<?, ?> entry : map.entrySet()) {
            if (entry.getValue() == null) continue;
            updates.put(String.valueOf(entry.getKey()), String.valueOf(entry.getValue()));
          }
          Map<String, String> options =
              registry.services().analysisService().setOptions(updates);
          return Map.of("options", options);
        });
  }
}
