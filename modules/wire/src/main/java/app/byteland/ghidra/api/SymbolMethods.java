package app.byteland.ghidra.api;

import static app.byteland.ghidra.api.ApiRegistry.addressScan;
import static app.byteland.ghidra.api.ApiRegistry.bool;
import static app.byteland.ghidra.api.ApiRegistry.filter;
import static app.byteland.ghidra.api.ApiRegistry.longId;
import static app.byteland.ghidra.api.ApiRegistry.optionalText;
import static app.byteland.ghidra.api.ApiRegistry.patch;
import static app.byteland.ghidra.api.ApiRegistry.resource;
import static app.byteland.ghidra.api.ApiRegistry.selector;
import static app.byteland.ghidra.api.ApiRegistry.text;

import app.byteland.ghidra.api.ApiMethod.MethodEffects;
import app.byteland.ghidra.service.symbol.SymbolService;
import app.byteland.ghidra.service.symbol.SymbolService.CreateSymbol;
import java.util.List;
import java.util.Map;

final class SymbolMethods implements ApiMethodProvider {
  private final ApiRegistry registry;

  SymbolMethods(ApiRegistry registry) {
    this.registry = registry;
  }

  @Override
  public void register() {
    Map<String, Object> idSelector = ApiRegistry.selectorSchema("id");
    registry.writeResult(
        "symbol.demangle",
        MethodEffects.mutation(false, true),
        "Apply native C++ names to primary symbols. Keep other names and current types.",
        ApiSchemaCatalog.input(Map.of()),
        WireSchema.object(
            ApiSchemaCatalog.props(
                "renamed", WireSchema.integer(0, Integer.MAX_VALUE),
                "failed", WireSchema.integer(0, Integer.MAX_VALUE),
                "failures", WireSchema.array(WireSchema.string(), 0, 20)),
            "renamed", "failed", "failures"),
        request -> registry.services().symbolService().demangleSymbols());
    registry.read(
        "symbol.get",
        ApiSchemaCatalog.selectorInput(idSelector),
        ApiSchemaCatalog.symbolFields(),
        List.of("id"),
        request -> registry.services().symbolService().getSymbol(longId(selector(request), "id")));
    Map<String, Object> symbolFilter =
        WireSchema.object(
            ApiSchemaCatalog.props(
                ApiVocabulary.NAME, WireSchema.string(),
                ApiVocabulary.ADDRESS, WireSchema.string(),
                ApiVocabulary.TYPE, WireSchema.string(),
                ApiVocabulary.NAMESPACE, WireSchema.string(),
                ApiVocabulary.SOURCE_TYPE, WireSchema.string(),
                ApiVocabulary.CASE_SENSITIVE, WireSchema.bool()));
    registry.scanList(
        "symbol.list",
        ApiSchemaCatalog.scanListInput(symbolFilter),
        ApiSchemaCatalog.symbolFields(),
        List.of(ApiVocabulary.ADDRESS, "id"),
        (request, page) -> {
          Map<String, Object> filter = filter(request);
          return registry
              .services()
              .symbolService()
              .listSymbols(
                  new SymbolService.SymbolQuery(
                      addressScan(request),
                      optionalText(filter, ApiVocabulary.NAME),
                      optionalText(filter, ApiVocabulary.ADDRESS),
                      optionalText(filter, ApiVocabulary.TYPE),
                      optionalText(filter, ApiVocabulary.NAMESPACE),
                      optionalText(filter, ApiVocabulary.SOURCE_TYPE),
                      Boolean.TRUE.equals(bool(filter, ApiVocabulary.CASE_SENSITIVE).orElse(null)),
                      page.limit(),
                      page.cursor()));
        });
    Map<String, Object> createResource =
        WireSchema.object(
            ApiSchemaCatalog.props(
                ApiVocabulary.NAME, WireSchema.nonBlankString(),
                ApiVocabulary.KIND, WireSchema.stringEnum("label", "function", "class", "namespace"),
                ApiVocabulary.NAMESPACE, WireSchema.string(),
                ApiVocabulary.PRIMARY, WireSchema.bool()),
            ApiVocabulary.NAME);
    registry.writeResource(
        "symbol.create",
        MethodEffects.mutation(false, false),
        "Create a label, class, namespace, or function symbol at an address.",
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.SELECTOR, ApiRegistry.addressSelector(),
                ApiVocabulary.RESOURCE, createResource),
            ApiVocabulary.SELECTOR,
            ApiVocabulary.RESOURCE),
        ApiSchemaCatalog.symbolFields(),
        List.of("id"),
        request -> {
          Map<String, Object> resource = resource(request);
          return registry
              .services()
              .symbolService()
              .createSymbol(
                  new CreateSymbol(
                      text(selector(request), ApiVocabulary.ADDRESS),
                      text(resource, ApiVocabulary.NAME),
                      optionalText(resource, ApiVocabulary.KIND, "label"),
                      optionalText(resource, ApiVocabulary.NAMESPACE),
                      Boolean.TRUE.equals(bool(resource, ApiVocabulary.PRIMARY).orElse(false))));
        });
    registry.writeResult(
        "symbol.delete",
        MethodEffects.mutation(true, true),
        "Delete a symbol by id. Use function.delete for function symbols.",
        ApiSchemaCatalog.selectorOnlyInput(idSelector),
        ApiSchemaCatalog.DELETED_RECEIPT_SCHEMA,
        request -> {
          registry.services().symbolService().deleteSymbol(longId(selector(request), "id"));
          return Map.of(ApiVocabulary.DELETED, true);
        });
    registry.writeResource(
        "symbol.patch",
        MethodEffects.mutation(true, true),
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.SELECTOR,
                idSelector,
                ApiVocabulary.PATCH,
                WireSchema.object(
                    ApiSchemaCatalog.props(
                        ApiVocabulary.NAME, WireSchema.nonBlankString(),
                        ApiVocabulary.NAMESPACE, WireSchema.nonBlankString()),
                    ApiVocabulary.NAME)),
            ApiVocabulary.SELECTOR,
            ApiVocabulary.PATCH),
        ApiSchemaCatalog.symbolFields(),
        List.of("id"),
        request -> {
          long id = longId(selector(request), "id");
          Map<String, Object> patch = patch(request);
          registry
              .services()
              .symbolService()
              .renameSymbol(id, text(patch, ApiVocabulary.NAME));
          String namespace = optionalText(patch, ApiVocabulary.NAMESPACE);
          if (namespace != null) {
            registry.services().symbolService().moveSymbol(id, namespace);
          }
          return registry.services().symbolService().getSymbol(id);
        });
  }
}
