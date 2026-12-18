package app.byteland.ghidra.api;

import static app.byteland.ghidra.api.ApiRegistry.filter;
import static app.byteland.ghidra.api.ApiRegistry.optionalText;
import static app.byteland.ghidra.api.ApiRegistry.stringList;
import static app.byteland.ghidra.api.ApiRegistry.text;

import app.byteland.ghidra.service.search.SearchService.SearchQuery;
import java.util.List;
import java.util.Map;
import java.util.Set;

final class SearchMethods implements ApiMethodProvider {
  private static final Set<String> FIELDS = Set.of("kind", "address", "snippet", "length");

  private final ApiRegistry registry;

  SearchMethods(ApiRegistry registry) {
    this.registry = registry;
  }

  @Override
  public void register() {
    Map<String, Object> range =
        WireSchema.object(
            ApiSchemaCatalog.props(
                ApiVocabulary.START, WireSchema.nonBlankString(),
                ApiVocabulary.END, WireSchema.nonBlankString()));
    Map<String, Object> searchFilter =
        WireSchema.object(
            ApiSchemaCatalog.props(
                "query", WireSchema.nonBlankString(),
                "regex", WireSchema.bool(),
                "case_sensitive", WireSchema.bool(),
                "range", range,
                "scopes",
                    WireSchema.array(
                        WireSchema.stringEnum("instructions", "comments", "symbols", "strings"),
                        1,
                        4)),
            "query");
    Map<String, Object> input = ApiSchemaCatalog.requiredListInput(searchFilter);
    registry.list(
        "search.text",
        "Search listing text, comments, symbols, and strings with a literal or regex query.",
        input,
        FIELDS,
        List.of("address"),
        (request, page) ->
            registry
                .services()
                .searchService()
                .searchText(query(filter(request), page.limit(), page.cursor())));
    registry.list(
        "search.instructions",
        "Search disassembled instructions with a literal or regex query.",
        input,
        FIELDS,
        List.of("address"),
        (request, page) ->
            registry
                .services()
                .searchService()
                .searchInstructions(query(filter(request), page.limit(), page.cursor())));
    registry.list(
        "search.memory",
        "Search initialized memory for a literal byte/string pattern or regex.",
        input,
        FIELDS,
        List.of("address"),
        (request, page) ->
            registry
                .services()
                .searchService()
                .searchMemory(query(filter(request), page.limit(), page.cursor())));
  }

  private static SearchQuery query(Map<String, Object> filter, int limit, String cursor) {
    Map<String, Object> range = filter.get("range") instanceof Map<?, ?> map ? cast(map) : null;
    return new SearchQuery(
        text(filter, "query"),
        Boolean.TRUE.equals(filter.get("regex")),
        Boolean.TRUE.equals(filter.get("case_sensitive")),
        range == null ? null : optionalText(range, ApiVocabulary.START),
        range == null ? null : optionalText(range, ApiVocabulary.END),
        stringList(filter.get("scopes")),
        limit,
        cursor);
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> cast(Map<?, ?> map) {
    return (Map<String, Object>) map;
  }
}
