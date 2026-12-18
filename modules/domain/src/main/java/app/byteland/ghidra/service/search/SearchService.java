package app.byteland.ghidra.service.search;

import app.byteland.ghidra.service.Page;
import java.util.List;

/** Server-side program search over listing text, instructions, and memory (B4). */
public interface SearchService {
  record SearchQuery(
      String query,
      boolean regex,
      boolean caseSensitive,
      String start,
      String end,
      List<String> scopes,
      int limit,
      String cursor) {
    public SearchQuery {
      if (query == null || query.isBlank()) {
        throw new IllegalArgumentException("query must not be blank");
      }
      if (limit < 1 || limit > 1000) {
        throw new IllegalArgumentException("limit must be in 1..1000");
      }
      scopes = scopes == null ? List.of() : List.copyOf(scopes);
    }
  }

  Page<SearchResource> searchText(SearchQuery query);

  Page<SearchResource> searchInstructions(SearchQuery query);

  Page<SearchResource> searchMemory(SearchQuery query);

  static SearchService unsupported() {
    return new SearchService() {
      @Override
      public Page<SearchResource> searchText(SearchQuery query) {
        throw new UnsupportedOperationException("searchText");
      }

      @Override
      public Page<SearchResource> searchInstructions(SearchQuery query) {
        throw new UnsupportedOperationException("searchInstructions");
      }

      @Override
      public Page<SearchResource> searchMemory(SearchQuery query) {
        throw new UnsupportedOperationException("searchMemory");
      }
    };
  }
}
