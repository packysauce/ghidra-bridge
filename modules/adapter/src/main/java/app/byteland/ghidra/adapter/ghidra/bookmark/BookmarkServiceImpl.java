package app.byteland.ghidra.adapter.ghidra.bookmark;

import app.byteland.ghidra.adapter.ghidra.AddressUtil;
import app.byteland.ghidra.adapter.ghidra.GhidraSession;
import app.byteland.ghidra.service.Page;
import app.byteland.ghidra.service.bookmark.BookmarkResource;
import app.byteland.ghidra.service.bookmark.BookmarkService;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.BookmarkType;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;

/** Ghidra BookmarkManager backed implementation of the B5 bookmark domain. */
public final class BookmarkServiceImpl implements BookmarkService {
  private static final List<String> TYPES =
      List.of(BookmarkType.NOTE, BookmarkType.INFO, BookmarkType.WARNING, BookmarkType.ERROR);

  private final GhidraSession context;

  public BookmarkServiceImpl(GhidraSession context) {
    this.context = context;
  }

  @Override
  public Page<BookmarkResource> listBookmarks(BookmarkQuery query) {
    BookmarkManager manager = context.currentProgram().getBookmarkManager();
    Address address = query.address() == null ? null : context.parseAddress(query.address());
    String type = query.type() == null ? null : canonicalType(query.type());
    String category = query.category();
    List<BookmarkResource> all = new ArrayList<>();
    Iterator<Bookmark> iterator = manager.getBookmarksIterator();
    while (iterator.hasNext()) {
      Bookmark bookmark = iterator.next();
      if (bookmark == null || bookmark.isDeleted()) {
        continue;
      }
      if (address != null && !address.equals(bookmark.getAddress())) {
        continue;
      }
      if (type != null && !type.equals(canonicalType(bookmark.getTypeString()))) {
        continue;
      }
      if (category != null && !category.equals(bookmark.getCategory())) {
        continue;
      }
      all.add(toResource(bookmark));
    }
    all.sort(
        Comparator.comparing(BookmarkResource::address)
            .thenComparing(BookmarkResource::type)
            .thenComparing(BookmarkResource::category));
    return Page.paginate(all, query.limit(), query.cursor(), BookmarkServiceImpl::key);
  }

  @Override
  public BookmarkResource upsertBookmark(
      String addressRaw, String typeRaw, String categoryRaw, String comment) {
    Address address = context.parseAddress(addressRaw);
    String type = canonicalType(typeRaw);
    String category = categoryRaw == null ? "" : categoryRaw;
    String text = comment == null ? "" : comment;
    BookmarkManager manager = context.currentProgram().getBookmarkManager();
    manager.setBookmark(address, type, category, text);
    Bookmark bookmark = manager.getBookmark(address, type, category);
    if (bookmark == null) {
      throw new IllegalStateException("bookmark readback did not find the saved bookmark");
    }
    BookmarkResource saved = toResource(bookmark);
    if (!saved.address().equals(AddressUtil.canonicalAddress(address))
        || !saved.category().equals(category)
        || !saved.comment().equals(text)) {
      throw new IllegalStateException("bookmark readback did not match the requested value");
    }
    return saved;
  }

  @Override
  public boolean deleteBookmark(String addressRaw, String typeRaw, String categoryRaw) {
    Address address = context.parseAddress(addressRaw);
    String type = canonicalType(typeRaw);
    String category = categoryRaw == null ? "" : categoryRaw;
    BookmarkManager manager = context.currentProgram().getBookmarkManager();
    Bookmark bookmark = manager.getBookmark(address, type, category);
    if (bookmark == null) {
      return false;
    }
    manager.removeBookmark(bookmark);
    return true;
  }

  private static BookmarkResource toResource(Bookmark bookmark) {
    return new BookmarkResource(
        Long.toString(bookmark.getId()),
        AddressUtil.canonicalAddress(bookmark.getAddress()),
        canonicalType(bookmark.getTypeString()),
        bookmark.getCategory() == null ? "" : bookmark.getCategory(),
        bookmark.getComment() == null ? "" : bookmark.getComment());
  }

  private static String canonicalType(String raw) {
    if (raw != null) {
      String trimmed = raw.trim();
      for (String type : TYPES) {
        if (type.equalsIgnoreCase(trimmed)) {
          return type;
        }
      }
    }
    throw new IllegalArgumentException(
        "bookmark type must be one of "
            + String.join(", ", TYPES)
            + " (got "
            + (raw == null ? "null" : raw.toLowerCase(Locale.ROOT))
            + ")");
  }

  private static String key(BookmarkResource bookmark) {
    return bookmark.address() + "|" + bookmark.type() + "|" + bookmark.category();
  }
}
