package app.byteland.ghidra.api;

import static app.byteland.ghidra.api.ApiRegistry.addressScan;
import static app.byteland.ghidra.api.ApiRegistry.dataType;
import static app.byteland.ghidra.api.ApiRegistry.filter;
import static app.byteland.ghidra.api.ApiRegistry.optionalInteger;
import static app.byteland.ghidra.api.ApiRegistry.optionalText;
import static app.byteland.ghidra.api.ApiRegistry.resource;
import static app.byteland.ghidra.api.ApiRegistry.selector;
import static app.byteland.ghidra.api.ApiRegistry.text;

import app.byteland.ghidra.api.ApiMethod.MethodEffects;
import java.util.List;
import java.util.Map;
import java.util.Set;

final class CodeUnitMethods implements ApiMethodProvider {
  private final ApiRegistry registry;

  CodeUnitMethods(ApiRegistry registry) {
    this.registry = registry;
  }

  @Override
  public void register() {
    Map<String, Object> listingFilter =
        WireSchema.object(
            ApiSchemaCatalog.props(
                ApiVocabulary.KIND,
                WireSchema.stringEnum("all", "instruction", ApiVocabulary.DATA)));
    registry.scanList(
        "code_unit.list",
        ApiSchemaCatalog.scanListInput(listingFilter),
        Set.of(
            ApiVocabulary.ADDRESS,
            ApiVocabulary.KIND,
            ApiVocabulary.LENGTH,
            ApiVocabulary.BYTES,
            ApiVocabulary.TEXT,
            "mnemonic",
            "operands",
            ApiVocabulary.DATA_TYPE),
        List.of(ApiVocabulary.ADDRESS),
        (request, page) ->
            registry
                .services()
                .listingService()
                .listCodeUnits(
                    addressScan(request),
                    page.limit(),
                    optionalText(filter(request), ApiVocabulary.KIND, "all"),
                    page.cursor()));
    Set<String> dataUnitFields =
        Set.of(
            ApiVocabulary.ADDRESS,
            ApiVocabulary.LENGTH,
            ApiVocabulary.DATA_TYPE,
            "value",
            "representation",
            ApiVocabulary.BYTES);
    registry.scanList(
        "data_unit.list",
        ApiSchemaCatalog.scanListInput(WireSchema.object(Map.of())),
        dataUnitFields,
        List.of(ApiVocabulary.ADDRESS),
        (request, page) ->
            registry
                .services()
                .listingService()
                .listDataUnits(
                    addressScan(request),
                    page.limit(),
                    page.cursor()));
    Map<String, Object> addressSelector = ApiRegistry.addressSelector();
    registry.writeResource(
        "data_unit.create",
        MethodEffects.mutation(false, false),
        "Create a data unit at an address from a data type.",
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.SELECTOR, addressSelector,
                ApiVocabulary.LENGTH, WireSchema.integer(1, Integer.MAX_VALUE),
                ApiVocabulary.RESOURCE,
                WireSchema.object(
                    ApiSchemaCatalog.props(
                        ApiVocabulary.DATA_TYPE, WireSchema.dataTypeReference()),
                    ApiVocabulary.DATA_TYPE)),
            ApiVocabulary.SELECTOR,
            ApiVocabulary.RESOURCE),
        dataUnitFields,
        List.of(ApiVocabulary.ADDRESS),
        request -> {
          Map<String, Object> resource = resource(request);
          return registry
              .services()
              .listingService()
              .createDataUnit(
                  text(selector(request), ApiVocabulary.ADDRESS),
                  dataType(resource.get(ApiVocabulary.DATA_TYPE), "/resource/data_type"),
                  optionalInteger(request, ApiVocabulary.LENGTH),
                  null,
                  null,
                  false);
        });
    Map<String, Object> clearSelector =
        WireSchema.oneOf(
            WireSchema.object(
                ApiSchemaCatalog.props(
                    ApiVocabulary.KIND, WireSchema.stringEnum(ApiVocabulary.ADDRESS),
                    ApiVocabulary.ADDRESS, WireSchema.nonBlankString()),
                ApiVocabulary.KIND,
                ApiVocabulary.ADDRESS),
            WireSchema.object(
                ApiSchemaCatalog.props(
                    ApiVocabulary.KIND, WireSchema.stringEnum("range"),
                    ApiVocabulary.START, WireSchema.nonBlankString(),
                    ApiVocabulary.END, WireSchema.nonBlankString()),
                ApiVocabulary.KIND,
                ApiVocabulary.START,
                ApiVocabulary.END));
    registry.writeResult(
        "data_unit.clear",
        MethodEffects.mutation(true, true),
        "Clear data/code units at an address, a length, or an address range.",
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.SELECTOR, clearSelector,
                ApiVocabulary.LENGTH, WireSchema.integer(1, Integer.MAX_VALUE)),
            ApiVocabulary.SELECTOR),
        ApiSchemaCatalog.CLEARED_RECEIPT_SCHEMA,
        request -> {
          Map<String, Object> selected = selector(request);
          if (ApiVocabulary.ADDRESS.equals(text(selected, ApiVocabulary.KIND))) {
            registry
                .services()
                .listingService()
                .clearDataUnits(
                    text(selected, ApiVocabulary.ADDRESS),
                    null,
                    optionalInteger(request, ApiVocabulary.LENGTH));
          } else {
            registry
                .services()
                .listingService()
                .clearDataUnits(
                    text(selected, ApiVocabulary.START), text(selected, ApiVocabulary.END), null);
          }
          return Map.of(ApiVocabulary.CLEARED, true);
        });
    registry.writeResult(
        "code_unit.clear",
        MethodEffects.mutation(true, true),
        "Clear code units at an address, a length, or an address range (alias of data_unit.clear).",
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.SELECTOR, clearSelector,
                ApiVocabulary.LENGTH, WireSchema.integer(1, Integer.MAX_VALUE)),
            ApiVocabulary.SELECTOR),
        ApiSchemaCatalog.CLEARED_RECEIPT_SCHEMA,
        request -> {
          Map<String, Object> selected = selector(request);
          if (ApiVocabulary.ADDRESS.equals(text(selected, ApiVocabulary.KIND))) {
            registry
                .services()
                .listingService()
                .clearDataUnits(
                    text(selected, ApiVocabulary.ADDRESS),
                    null,
                    optionalInteger(request, ApiVocabulary.LENGTH));
          } else {
            registry
                .services()
                .listingService()
                .clearDataUnits(
                    text(selected, ApiVocabulary.START), text(selected, ApiVocabulary.END), null);
          }
          return Map.of(ApiVocabulary.CLEARED, true);
        });
  }
}
