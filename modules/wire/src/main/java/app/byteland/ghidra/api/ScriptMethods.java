package app.byteland.ghidra.api;

import static app.byteland.ghidra.api.ApiRegistry.filter;
import static app.byteland.ghidra.api.ApiRegistry.optionalText;
import static app.byteland.ghidra.api.ApiRegistry.selector;
import static app.byteland.ghidra.api.ApiRegistry.stringList;
import static app.byteland.ghidra.api.ApiRegistry.text;

import app.byteland.ghidra.api.ApiMethod.MethodEffects;
import app.byteland.ghidra.service.Page;
import app.byteland.ghidra.service.script.ScriptService.ScriptQuery;
import java.util.List;
import java.util.Map;
import java.util.Set;

final class ScriptMethods implements ApiMethodProvider {
  private static final Set<String> SCRIPT_FIELDS =
      Set.of("name", "path", "directory", "language", "description", "category", "system");
  private static final Set<String> DIRECTORY_FIELDS = Set.of("path", "name", "system");
  private static final Set<String> SOURCE_FIELDS =
      Set.of("name", "path", "directory", "language", "description", "category", "system", "source");
  private static final Set<String> RUN_FIELDS =
      Set.of(
          "id",
          "path",
          "name",
          "status",
          "output",
          "error",
          "exit_code",
          "args",
          "started_at",
          "finished_at");

  private final ApiRegistry registry;

  ScriptMethods(ApiRegistry registry) {
    this.registry = registry;
  }

  @Override
  public void register() {
    Map<String, Object> scriptFilter =
        WireSchema.object(
            ApiSchemaCatalog.props(
                "directory", WireSchema.string(),
                "query", WireSchema.string()));
    registry.list(
        "script.list",
        "List Ghidra scripts in enabled script directories. Filter by directory or query.",
        ApiSchemaCatalog.listInput(scriptFilter),
        SCRIPT_FIELDS,
        List.of("path"),
        (request, page) -> {
          Map<String, Object> filter = filter(request);
          return registry
              .services()
              .scriptService()
              .listScripts(
                  new ScriptQuery(
                      optionalText(filter, "directory"),
                      optionalText(filter, "query"),
                      page.limit(),
                      page.cursor()));
        });

    registry.list(
        "script.directories",
        "List enabled Ghidra script source directories.",
        ApiSchemaCatalog.listInput(WireSchema.object(Map.of())),
        DIRECTORY_FIELDS,
        List.of("path"),
        (request, page) ->
            registry.services().scriptService().listDirectories(page.limit(), page.cursor()));

    Map<String, Object> pathSelector = ApiRegistry.selectorSchema("path");
    registry.read(
        "script.read",
        "Read a script's metadata and UTF-8 source text.",
        ApiSchemaCatalog.selectorInput(pathSelector),
        SOURCE_FIELDS,
        List.of("path"),
        request ->
            registry
                .services()
                .scriptService()
                .readScript(text(selector(request), "path")));

    Map<String, Object> runInput =
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                "path", WireSchema.nonBlankString(),
                "args", WireSchema.array(WireSchema.string(), 0, 256)),
            "path");
    registry.writeResult(
        "script.run_async",
        MethodEffects.mutationWithoutTransaction(false, false),
        "Start a script asynchronously with optional arguments. Poll with script.get_run.",
        runInput,
        ApiSchemaCatalog.resourceSchema(RUN_FIELDS, List.of("id")),
        request ->
            registry
                .services()
                .scriptService()
                .runScriptAsync(
                    text(request, "path"),
                    stringList(request.get("args"))));

    Map<String, Object> runSelector = ApiRegistry.selectorSchema(ApiVocabulary.ID);
    registry.read(
        "script.get_run",
        "Get one script run's status, output, error and exit code.",
        ApiSchemaCatalog.selectorInput(runSelector),
        RUN_FIELDS,
        List.of("id"),
        request ->
            registry
                .services()
                .scriptService()
                .getScriptRun(text(selector(request), "id")));

    registry.writeResult(
        "script.cancel",
        MethodEffects.mutationWithoutTransaction(true, false),
        "Request cancellation of a running script and return its run snapshot.",
        ApiSchemaCatalog.selectorInput(runSelector),
        ApiSchemaCatalog.resourceSchema(RUN_FIELDS, List.of("id")),
        request ->
            registry
                .services()
                .scriptService()
                .cancelScript(text(selector(request), "id")));
  }
}
