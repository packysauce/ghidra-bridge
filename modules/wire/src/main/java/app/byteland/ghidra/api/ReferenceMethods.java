package app.byteland.ghidra.api;

import static app.byteland.ghidra.api.ApiRegistry.bool;
import static app.byteland.ghidra.api.ApiRegistry.filter;
import static app.byteland.ghidra.api.ApiRegistry.optionalInteger;
import static app.byteland.ghidra.api.ApiRegistry.optionalText;
import static app.byteland.ghidra.api.ApiRegistry.text;

import app.byteland.ghidra.api.ApiMethod.MethodEffects;
import java.util.List;
import java.util.Map;
import java.util.Set;

final class ReferenceMethods implements ApiMethodProvider {
  private final ApiRegistry registry;

  ReferenceMethods(ApiRegistry registry) {
    this.registry = registry;
  }

  @Override
  public void register() {
    Map<String, Object> referenceFilter =
        WireSchema.object(
            ApiSchemaCatalog.props(
                ApiVocabulary.FROM,
                WireSchema.string(),
                "to",
                WireSchema.string(),
                ApiVocabulary.TYPE,
                WireSchema.string(),
                ApiVocabulary.DIRECTION,
                WireSchema.stringEnum(ApiVocabulary.FROM, "to")),
            ApiVocabulary.DIRECTION);
    registry.list(
        "reference.list",
        "List references from or to an address. Set filter.direction.",
        ApiSchemaCatalog.requiredListInput(referenceFilter),
        Set.of(
            ApiVocabulary.FROM,
            "to",
            ApiVocabulary.TYPE,
            ApiVocabulary.SOURCE_TYPE,
            "operand_index",
            "primary"),
        List.of(ApiVocabulary.FROM, "to", ApiVocabulary.TYPE, "operand_index"),
        (request, page) -> {
          Map<String, Object> filter = filter(request);
          return registry
              .services()
              .referenceService()
              .listReferences(
                  optionalText(filter, ApiVocabulary.FROM),
                  optionalText(filter, "to"),
                  optionalText(filter, ApiVocabulary.TYPE),
                  referenceDirection(filter),
                  page.limit(),
                  page.cursor());
        });
    Set<String> referenceFields =
        Set.of(
            ApiVocabulary.FROM,
            "to",
            ApiVocabulary.TYPE,
            ApiVocabulary.SOURCE_TYPE,
            "operand_index",
            "primary");
    registry.writeResource(
        "reference.create",
        MethodEffects.mutation(false, false),
        "Create a user-defined memory reference from one address to another.",
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.FROM, WireSchema.nonBlankString(),
                "to", WireSchema.nonBlankString(),
                "operand_index", WireSchema.integer(-1, 256),
                ApiVocabulary.TYPE,
                    WireSchema.stringEnum(
                        "data", "param", "read", "write", "read_write",
                        "read_ind", "write_ind", "read_write_ind", "thunk", "external"),
                ApiVocabulary.SOURCE_TYPE,
                    WireSchema.stringEnum(
                        "user_defined", "analysis", "ai", "imported"),
                "primary", WireSchema.bool()),
            ApiVocabulary.FROM,
            "to"),
        referenceFields,
        List.of(ApiVocabulary.FROM, "to"),
        request ->
            registry
                .services()
                .referenceService()
                .createReference(
                    text(request, ApiVocabulary.FROM),
                    text(request, "to"),
                    optionalInteger(request, "operand_index"),
                    optionalText(request, ApiVocabulary.TYPE),
                    optionalText(request, ApiVocabulary.SOURCE_TYPE),
                    bool(request, ApiVocabulary.PRIMARY).orElse(null)));
    registry.writeResult(
        "reference.delete",
        MethodEffects.mutation(true, true),
        "Delete a reference matching from/to/operand/type. Returns deleted=false when absent.",
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.FROM, WireSchema.nonBlankString(),
                "to", WireSchema.nonBlankString(),
                "operand_index", WireSchema.integer(-1, 256),
                ApiVocabulary.TYPE, WireSchema.string()),
            ApiVocabulary.FROM,
            "to"),
        ApiSchemaCatalog.DELETED_RECEIPT_SCHEMA,
        request ->
            Map.of(
                ApiVocabulary.DELETED,
                registry
                    .services()
                    .referenceService()
                    .deleteReference(
                        text(request, ApiVocabulary.FROM),
                        text(request, "to"),
                        optionalInteger(request, "operand_index"),
                        optionalText(request, ApiVocabulary.TYPE))));
  }

  private static String referenceDirection(Map<String, Object> filter) {
    return text(filter, ApiVocabulary.DIRECTION);
  }
}
