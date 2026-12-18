package app.byteland.ghidra.api;

import static app.byteland.ghidra.api.ApiRegistry.bool;
import static app.byteland.ghidra.api.ApiRegistry.byteEncoding;
import static app.byteland.ghidra.api.ApiRegistry.filter;
import static app.byteland.ghidra.api.ApiRegistry.integer;
import static app.byteland.ghidra.api.ApiRegistry.object;
import static app.byteland.ghidra.api.ApiRegistry.optionalText;
import static app.byteland.ghidra.api.ApiRegistry.patch;
import static app.byteland.ghidra.api.ApiRegistry.selector;
import static app.byteland.ghidra.api.ApiRegistry.text;
import static app.byteland.ghidra.api.ApiRegistry.validateByteLength;

import app.byteland.ghidra.api.ApiMethod.MethodEffects;
import app.byteland.ghidra.service.ByteSequence;
import app.byteland.ghidra.service.memory.MemoryService;
import java.util.List;
import java.util.Map;
import java.util.Set;

final class MemoryMethods implements ApiMethodProvider {
  private final ApiRegistry registry;

  MemoryMethods(ApiRegistry registry) {
    this.registry = registry;
  }

  @Override
  public void register() {
    Map<String, Object> fields = ApiRegistry.fieldsSchema();
    Map<String, Object> addressSelector = ApiRegistry.addressSelector();
    Map<String, Object> nameSelector = ApiRegistry.selectorSchema(ApiVocabulary.NAME);
    registry.read(
        "memory_block.get",
        ApiSchemaCatalog.selectorInput(nameSelector),
        ApiSchemaCatalog.memoryBlockFields(),
        List.of(ApiVocabulary.NAME),
        request ->
            registry
                .services()
                .memoryService()
                .getMemoryBlockByName(text(selector(request), ApiVocabulary.NAME)));
    registry.list(
        "memory_block.list",
        ApiSchemaCatalog.listInput(
            WireSchema.object(
                ApiSchemaCatalog.props(
                    ApiVocabulary.NAME,
                    WireSchema.string(),
                    "read",
                    WireSchema.bool(),
                    "write",
                    WireSchema.bool(),
                    "execute",
                    WireSchema.bool()))),
        ApiSchemaCatalog.memoryBlockFields(),
        List.of(ApiVocabulary.NAME),
        (request, page) -> {
          Map<String, Object> filter = filter(request);
          return registry
              .services()
              .memoryService()
              .listMemoryBlocks(
                  new MemoryService.MemoryBlockQuery(
                      page.limit(),
                      page.cursor(),
                      bool(filter, "execute").orElse(null),
                      bool(filter, "write").orElse(null),
                      bool(filter, "read").orElse(null),
                      optionalText(filter, ApiVocabulary.NAME)));
        });

    Set<String> blockFields = ApiSchemaCatalog.memoryBlockFields();
    registry.writeResource(
        "memory_block.create",
        MethodEffects.mutation(false, false),
        "Create a memory block and apply permissions/properties.",
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.NAME, WireSchema.nonBlankString(),
                ApiVocabulary.START, WireSchema.nonBlankString(),
                ApiVocabulary.LENGTH, WireSchema.integer(1, Integer.MAX_VALUE),
                "initialized", WireSchema.bool(),
                "overlay", WireSchema.bool(),
                "read", WireSchema.bool(),
                "write", WireSchema.bool(),
                "execute", WireSchema.bool(),
                "volatile", WireSchema.bool(),
                ApiVocabulary.COMMENT, WireSchema.string()),
            ApiVocabulary.NAME,
            ApiVocabulary.START,
            ApiVocabulary.LENGTH),
        blockFields,
        List.of(ApiVocabulary.NAME),
        request ->
            registry
                .services()
                .memoryService()
                .createMemoryBlock(
                    text(request, ApiVocabulary.NAME),
                    text(request, ApiVocabulary.START),
                    integer(request, ApiVocabulary.LENGTH, 1),
                    bool(request, "initialized").orElse(true),
                    bool(request, "overlay").orElse(false),
                    bool(request, "read").orElse(null),
                    bool(request, "write").orElse(null),
                    bool(request, "execute").orElse(null),
                    bool(request, "volatile").orElse(null),
                    optionalText(request, ApiVocabulary.COMMENT)));
    registry.writeResult(
        "memory_block.delete",
        MethodEffects.mutation(true, true),
        "Delete a memory block by name.",
        ApiSchemaCatalog.selectorOnlyInput(nameSelector),
        ApiSchemaCatalog.DELETED_RECEIPT_SCHEMA,
        request -> {
          registry
              .services()
              .memoryService()
              .deleteMemoryBlock(text(selector(request), ApiVocabulary.NAME));
          return Map.of(ApiVocabulary.DELETED, true);
        });
    registry.writeResource(
        "memory_block.rename",
        MethodEffects.mutation(false, false),
        "Rename a memory block.",
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.SELECTOR, nameSelector,
                ApiVocabulary.PATCH,
                WireSchema.object(
                    ApiSchemaCatalog.props(ApiVocabulary.NAME, WireSchema.nonBlankString()),
                    ApiVocabulary.NAME)),
            ApiVocabulary.SELECTOR,
            ApiVocabulary.PATCH),
        blockFields,
        List.of(ApiVocabulary.NAME),
        request ->
            registry
                .services()
                .memoryService()
                .renameMemoryBlock(
                    text(selector(request), ApiVocabulary.NAME),
                    text(patch(request), ApiVocabulary.NAME)));
    registry.writeResource(
        "memory_block.update",
        MethodEffects.mutation(false, false),
        "Update memory block permissions, initialized state, volatile flag or comment.",
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.SELECTOR, nameSelector,
                ApiVocabulary.PATCH,
                ApiSchemaCatalog.nonEmptyObject(
                    ApiSchemaCatalog.props(
                        "initialized", WireSchema.bool(),
                        "read", WireSchema.bool(),
                        "write", WireSchema.bool(),
                        "execute", WireSchema.bool(),
                        "volatile", WireSchema.bool(),
                        ApiVocabulary.COMMENT, WireSchema.string()))),
            ApiVocabulary.SELECTOR,
            ApiVocabulary.PATCH),
        blockFields,
        List.of(ApiVocabulary.NAME),
        request -> {
          Map<String, Object> change = patch(request);
          return registry
              .services()
              .memoryService()
              .updateMemoryBlock(
                  text(selector(request), ApiVocabulary.NAME),
                  bool(change, "initialized").orElse(null),
                  bool(change, "read").orElse(null),
                  bool(change, "write").orElse(null),
                  bool(change, "execute").orElse(null),
                  bool(change, "volatile").orElse(null),
                  optionalText(change, ApiVocabulary.COMMENT));
        });
    registry.writeResource(
        "memory_block.split",
        MethodEffects.mutation(false, false),
        "Split a memory block at an address inside it; returns the first (original) block.",
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.SELECTOR, nameSelector,
                ApiVocabulary.ADDRESS, WireSchema.nonBlankString()),
            ApiVocabulary.SELECTOR,
            ApiVocabulary.ADDRESS),
        blockFields,
        List.of(ApiVocabulary.NAME),
        request ->
            registry
                .services()
                .memoryService()
                .splitMemoryBlock(
                    text(selector(request), ApiVocabulary.NAME),
                    text(request, ApiVocabulary.ADDRESS)));
    registry.writeResource(
        "memory_block.merge",
        MethodEffects.mutation(false, false),
        "Join two adjacent memory blocks into one; returns the joined block.",
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                "first", WireSchema.nonBlankString(),
                "second", WireSchema.nonBlankString()),
            "first",
            "second"),
        blockFields,
        List.of(ApiVocabulary.NAME),
        request ->
            registry
                .services()
                .memoryService()
                .mergeMemoryBlocks(
                    text(request, "first"),
                    text(request, "second")));

    Set<String> memoryFields =
        Set.of(
            ApiVocabulary.ADDRESS,
            ApiVocabulary.BYTES,
            "bytes.encoding",
            "bytes.data",
            "bytes.length");
    registry.readWith(
        "memory.read",
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.SELECTOR,
                addressSelector,
                ApiVocabulary.LENGTH,
                WireSchema.integer(1, MemoryService.MAX_RANGE_LENGTH),
                ApiVocabulary.ENCODING,
                WireSchema.stringEnum(ApiVocabulary.HEX, "base64"),
                ApiVocabulary.FIELDS,
                fields),
            ApiVocabulary.SELECTOR),
        ApiSchemaCatalog.resourceSchema(memoryFields),
        memoryFields,
        List.of(ApiVocabulary.ADDRESS),
        request ->
            WireValues.resource(
                registry
                    .services()
                    .memoryService()
                    .readMemoryRange(
                        text(selector(request), ApiVocabulary.ADDRESS),
                        integer(request, ApiVocabulary.LENGTH, 256),
                        byteEncoding(
                            optionalText(request, ApiVocabulary.ENCODING, ApiVocabulary.HEX)))));
    registry.writeResult(
        "memory.write",
        MethodEffects.mutation(true, true),
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.SELECTOR,
                addressSelector,
                ApiVocabulary.PATCH,
                WireSchema.object(
                    Map.of(ApiVocabulary.BYTES, ApiSchemaCatalog.byteSequenceSchema()),
                    ApiVocabulary.BYTES)),
            ApiVocabulary.SELECTOR,
            ApiVocabulary.PATCH),
        ApiSchemaCatalog.MEMORY_WRITE_RECEIPT_SCHEMA,
        request -> {
          Map<String, Object> bytes = object(patch(request), ApiVocabulary.BYTES);
          validateByteLength(bytes, "/patch/bytes");
          String start = text(selector(request), ApiVocabulary.ADDRESS);
          registry
              .services()
              .memoryService()
              .patchMemory(
                  start,
                  new ByteSequence(
                      byteEncoding(text(bytes, ApiVocabulary.ENCODING)),
                      text(bytes, ApiVocabulary.DATA),
                      integer(bytes, ApiVocabulary.LENGTH, -1)));
          return Map.of(
              ApiVocabulary.START,
              registry.services().addressService().resolveAddress(start).address(),
              ApiVocabulary.LENGTH,
              integer(bytes, ApiVocabulary.LENGTH, -1));
        });
  }
}
