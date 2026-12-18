package app.byteland.ghidra.api;

import static app.byteland.ghidra.api.ApiRegistry.filter;
import static app.byteland.ghidra.api.ApiRegistry.optionalText;
import static app.byteland.ghidra.api.ApiRegistry.resource;
import static app.byteland.ghidra.api.ApiRegistry.selector;
import static app.byteland.ghidra.api.ApiRegistry.text;

import app.byteland.ghidra.api.ApiMethod.MethodEffects;
import app.byteland.ghidra.service.bookmark.BookmarkService.BookmarkQuery;
import java.util.List;
import java.util.Map;
import java.util.Set;

final class BookmarkMethods implements ApiMethodProvider {
  private static final Set<String> FIELDS =
      Set.of("id", "address", "type", "category", "comment");
  private static final List<String> IDENTITY = List.of("address", "type", "category");

  private final ApiRegistry registry;

  BookmarkMethods(ApiRegistry registry) {
    this.registry = registry;
  }

  @Override
  public void register() {
    Map<String, Object> typeSchema =
        WireSchema.stringEnum("Note", "Info", "Warning", "Error");
    Map<String, Object> filter =
        WireSchema.object(
            ApiSchemaCatalog.props(
                ApiVocabulary.ADDRESS, WireSchema.string(),
                ApiVocabulary.TYPE, typeSchema,
                ApiVocabulary.CATEGORY, WireSchema.string()));
    registry.list(
        "bookmark.list",
        "List Ghidra bookmarks sorted by address, type, and category. Filter by address, type, or category.",
        ApiSchemaCatalog.listInput(filter),
        FIELDS,
        IDENTITY,
        (request, page) -> {
          Map<String, Object> query = filter(request);
          return registry
              .services()
              .bookmarkService()
              .listBookmarks(
                  new BookmarkQuery(
                      optionalText(query, ApiVocabulary.ADDRESS),
                      optionalText(query, ApiVocabulary.TYPE),
                      optionalText(query, ApiVocabulary.CATEGORY),
                      page.limit(),
                      page.cursor()));
        });

    Map<String, Object> bookmarkSelector =
        WireSchema.object(
            ApiSchemaCatalog.props(
                ApiVocabulary.ADDRESS, WireSchema.nonBlankString(),
                ApiVocabulary.TYPE, typeSchema,
                ApiVocabulary.CATEGORY, WireSchema.nonBlankString()),
            ApiVocabulary.ADDRESS,
            ApiVocabulary.TYPE,
            ApiVocabulary.CATEGORY);
    Map<String, Object> bookmarkResource =
        WireSchema.object(
            ApiSchemaCatalog.props(
                ApiVocabulary.ID, WireSchema.nonBlankString(),
                ApiVocabulary.ADDRESS, WireSchema.nonBlankString(),
                ApiVocabulary.TYPE, typeSchema,
                ApiVocabulary.CATEGORY, WireSchema.nonBlankString(),
                ApiVocabulary.COMMENT, WireSchema.string()),
            ApiVocabulary.ADDRESS,
            ApiVocabulary.TYPE,
            ApiVocabulary.CATEGORY);
    Map<String, Object> upsertInput =
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(ApiVocabulary.RESOURCE, bookmarkResource),
            ApiVocabulary.RESOURCE);
    registry.writeResource(
        "bookmark.upsert",
        MethodEffects.mutation(false, true),
        "Create or replace a bookmark at an address, type, and category.",
        upsertInput,
        FIELDS,
        IDENTITY,
        request -> {
          Map<String, Object> bookmark = resource(request);
          return registry
              .services()
              .bookmarkService()
              .upsertBookmark(
                  text(bookmark, ApiVocabulary.ADDRESS),
                  text(bookmark, ApiVocabulary.TYPE),
                  text(bookmark, ApiVocabulary.CATEGORY),
                  optionalText(bookmark, ApiVocabulary.COMMENT, ""));
        });
    registry.writeResult(
        "bookmark.delete",
        MethodEffects.mutation(true, true),
        "Delete a bookmark by address, type, and category. Returns deleted=false when absent.",
        ApiSchemaCatalog.selectorOnlyInput(bookmarkSelector),
        ApiSchemaCatalog.DELETED_RECEIPT_SCHEMA,
        request -> {
          Map<String, Object> selected = selector(request);
          boolean deleted =
              registry
                  .services()
                  .bookmarkService()
                  .deleteBookmark(
                      text(selected, ApiVocabulary.ADDRESS),
                      text(selected, ApiVocabulary.TYPE),
                      text(selected, ApiVocabulary.CATEGORY));
          return Map.of("deleted", deleted);
        });
  }
}
