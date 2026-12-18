package app.byteland.ghidra.api;

import static app.byteland.ghidra.api.ApiRegistry.bool;
import static app.byteland.ghidra.api.ApiRegistry.integer;
import static app.byteland.ghidra.api.ApiRegistry.optionalText;
import static app.byteland.ghidra.api.ApiRegistry.selector;
import static app.byteland.ghidra.api.ApiRegistry.text;

import app.byteland.ghidra.api.ApiMethod.MethodEffects;
import app.byteland.ghidra.service.decompilation.DecompilationResource;
import app.byteland.ghidra.service.decompilation.DecompilationService;
import java.util.List;
import java.util.Map;
import java.util.Set;

final class DecompilationMethods implements ApiMethodProvider {
  private final ApiRegistry registry;

  DecompilationMethods(ApiRegistry registry) {
    this.registry = registry;
  }

  @Override
  public void register() {
    Map<String, Object> fields = ApiRegistry.fieldsSchema();
    Map<String, Object> entrySelector = ApiRegistry.selectorSchema(ApiVocabulary.ENTRY);
    registry.read(
        "decompilation.get",
        "Decompile the function at an entry point. Set scan.timeout_ms between 100 and 300000."
            + " The default is 30000 milliseconds; Ghidra rounds up to whole seconds."
            + " Format document returns GUI lines and cursor addresses from one decompilation."
            + " By default, only pre comments and the plate comment at the entry show."
            + " Set include_comments to show all comments and to return repeatable comments;"
            + " then check comments_complete and warnings.",
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.SELECTOR,
                entrySelector,
                "format",
                WireSchema.stringEnum(ApiVocabulary.TEXT, "tokens", "document"),
                "include_comments",
                WireSchema.bool(),
                "timeout_ms",
                ApiSchemaCatalog.integerWithDefault(
                    DecompilationService.MIN_TIMEOUT_MS,
                    DecompilationService.MAX_TIMEOUT_MS,
                    DecompilationService.DEFAULT_TIMEOUT_MS),
                ApiVocabulary.FIELDS,
                fields),
            ApiVocabulary.SELECTOR),
        Set.of(
            ApiVocabulary.ENTRY,
            ApiVocabulary.NAME,
            "format",
            "completed",
            "c",
            "tokens",
            "lines",
            "comments",
            "comments_complete",
            "warnings",
            "elapsed_ms"),
        List.of(ApiVocabulary.ENTRY),
        request ->
            registry
                .services()
                .decompilationService()
                .decompileFunction(
                    text(selector(request), ApiVocabulary.ENTRY),
                    switch (optionalText(request, "format", ApiVocabulary.TEXT)) {
                      case "tokens" -> DecompilationResource.Format.TOKENS;
                      case "document" -> DecompilationResource.Format.DOCUMENT;
                      default -> DecompilationResource.Format.TEXT;
                    },
                    integer(request, "timeout_ms", DecompilationService.DEFAULT_TIMEOUT_MS),
                    bool(request, "include_comments").orElse(false)));
    Map<String, Object> renameInput =
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.SELECTOR,
                entrySelector,
                ApiVocabulary.NAME,
                WireSchema.nonBlankString(),
                "new_name",
                WireSchema.nonBlankString(),
                "timeout_ms",
                ApiSchemaCatalog.integerWithDefault(
                    DecompilationService.MIN_TIMEOUT_MS,
                    DecompilationService.MAX_TIMEOUT_MS,
                    DecompilationService.DEFAULT_TIMEOUT_MS)),
            ApiVocabulary.SELECTOR,
            ApiVocabulary.NAME,
            "new_name");
    registry.writeResource(
        "decompilation.rename_variable",
        MethodEffects.mutation(false, false),
        "Rename a decompiler high variable (including synthetic names such as iVar1"
            + " or uStack_10) and write the name back to Ghidra. Set timeout_ms between"
            + " 100 and 300000 if needed.",
        renameInput,
        Set.of(ApiVocabulary.ENTRY, ApiVocabulary.NAME),
        List.of(ApiVocabulary.ENTRY, ApiVocabulary.NAME),
        request -> {
          var renamed =
              registry
                  .services()
                  .decompilationService()
                  .renameVariable(
                      text(selector(request), ApiVocabulary.ENTRY),
                      text(request, ApiVocabulary.NAME),
                      text(request, "new_name"),
                      integer(
                          request, "timeout_ms", DecompilationService.DEFAULT_TIMEOUT_MS));
          return Map.of(
              ApiVocabulary.ENTRY, renamed.entry(), ApiVocabulary.NAME, renamed.name());
        });
  }
}
