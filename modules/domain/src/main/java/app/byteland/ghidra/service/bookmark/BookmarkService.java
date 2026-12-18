package app.byteland.ghidra.service.bookmark;

import app.byteland.ghidra.service.Page;

/** Lists, upserts, and deletes Ghidra program bookmarks. */
public interface BookmarkService {
  record BookmarkQuery(String address, String type, String category, int limit, String cursor) {
    public BookmarkQuery {
      if (limit < 1 || limit > 1000) {
        throw new IllegalArgumentException("limit must be in 1..1000");
      }
    }
  }

  Page<BookmarkResource> listBookmarks(BookmarkQuery query);

  BookmarkResource upsertBookmark(
      String address, String type, String category, String comment);

  boolean deleteBookmark(String address, String type, String category);

  /** Placeholder used by metadata-only catalogs and older test fixtures. */
  static BookmarkService unsupported() {
    return new BookmarkService() {
      @Override
      public Page<BookmarkResource> listBookmarks(BookmarkQuery query) {
        throw new UnsupportedOperationException("listBookmarks");
      }

      @Override
      public BookmarkResource upsertBookmark(
          String address, String type, String category, String comment) {
        throw new UnsupportedOperationException("upsertBookmark");
      }

      @Override
      public boolean deleteBookmark(String address, String type, String category) {
        throw new UnsupportedOperationException("deleteBookmark");
      }
    };
  }
}
