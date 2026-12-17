package app.byteland.ghidra.api;

import static app.byteland.ghidra.api.ApiRegistry.filter;
import static app.byteland.ghidra.api.ApiRegistry.optionalText;
import static app.byteland.ghidra.api.ApiRegistry.resource;
import static app.byteland.ghidra.api.ApiRegistry.selector;
import static app.byteland.ghidra.api.ApiRegistry.text;

import app.byteland.ghidra.api.ApiMethod.MethodEffects;
import app.byteland.ghidra.service.symbol.SymbolService.NamespaceQuery;
import java.util.List;
import java.util.Map;
import java.util.Set;

final class NamespaceMethods implements ApiMethodProvider {
  private final ApiRegistry registry;

  NamespaceMethods(ApiRegistry registry) {
    this.registry = registry;
  }

  @Override
  public void register() {
    Set<String> fields = Set.of("id", "name", "path", "parent_path", "kind", "source_type");
    Map<String, Object> namespaceFilter =
        WireSchema.object(
            ApiSchemaCatalog.props(
                ApiVocabulary.PARENT_PATH, WireSchema.string(),
                "query", WireSchema.string()));
    registry.list(
        "namespace.list",
        "List namespaces and classes. Filter by parent_path or name query.",
        ApiSchemaCatalog.listInput(namespaceFilter),
        fields,
        List.of("path"),
        (request, page) -> {
          Map<String, Object> filter = filter(request);
          return registry
              .services()
              .symbolService()
              .listNamespaces(
                  new NamespaceQuery(
                      optionalText(filter, ApiVocabulary.PARENT_PATH),
                      optionalText(filter, "query"),
                      page.limit(),
                      page.cursor()));
        });
    Map<String, Object> namespaceResource =
        WireSchema.object(
            ApiSchemaCatalog.props(
                ApiVocabulary.PARENT_PATH, WireSchema.string(),
                ApiVocabulary.NAME, WireSchema.nonBlankString()),
            ApiVocabulary.NAME);
    registry.writeResource(
        "namespace.create",
        MethodEffects.mutation(false, false),
        "Create a namespace under parent_path (default /).",
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(ApiVocabulary.RESOURCE, namespaceResource),
            ApiVocabulary.RESOURCE),
        fields,
        List.of("path"),
        request -> {
          Map<String, Object> resource = resource(request);
          return registry
              .services()
              .symbolService()
              .createNamespace(
                  optionalText(resource, ApiVocabulary.PARENT_PATH, "/"),
                  text(resource, ApiVocabulary.NAME));
        });
    Map<String, Object> pathSelector = ApiRegistry.selectorSchema(ApiVocabulary.PATH);
    registry.writeResult(
        "namespace.delete",
        MethodEffects.mutation(true, true),
        "Delete a non-global namespace by path.",
        ApiSchemaCatalog.selectorOnlyInput(pathSelector),
        ApiSchemaCatalog.DELETED_RECEIPT_SCHEMA,
        request -> {
          registry.services().symbolService().deleteNamespace(text(selector(request), ApiVocabulary.PATH));
          return Map.of(ApiVocabulary.DELETED, true);
        });
  }
}
