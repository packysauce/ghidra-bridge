package app.byteland.ghidra.service.bookmark;

/** One Ghidra bookmark (Note/Info/Warning/Error) at an address. */
public record BookmarkResource(
    String id, String address, String type, String category, String comment) {}
