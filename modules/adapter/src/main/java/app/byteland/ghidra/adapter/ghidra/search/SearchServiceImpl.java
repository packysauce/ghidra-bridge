package app.byteland.ghidra.adapter.ghidra.search;

import app.byteland.ghidra.adapter.ghidra.AddressUtil;
import app.byteland.ghidra.adapter.ghidra.GhidraSession;
import app.byteland.ghidra.service.Page;
import app.byteland.ghidra.service.search.SearchResource;
import app.byteland.ghidra.service.search.SearchService;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CodeUnitIterator;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/** Ghidra-level implementation of the B4 text, instruction, and memory searches. */
public final class SearchServiceImpl implements SearchService {
  private static final int MAX_HITS = 4000;
  private static final int MAX_MEMORY_BYTES = 8_000_000;
  private static final int CHUNK_BYTES = 65_536;
  private static final int REGEX_OVERLAP = 256;

  private final GhidraSession context;

  public SearchServiceImpl(GhidraSession context) {
    this.context = context;
  }

  @Override
  public Page<SearchResource> searchText(SearchQuery query) {
    Pattern pattern = pattern(query);
    Set<String> scopes = scopes(query.scopes(), Set.of("instructions", "comments", "symbols", "strings"));
    Listing listing = context.currentProgram().getListing();
    Range range = range(query);
    List<KeyedHit> hits = new ArrayList<>();
    long seq = 0;
    if (scopes.contains("instructions")) {
      CodeUnitIterator units = listing.getCodeUnits(true);
      while (units.hasNext() && hits.size() < MAX_HITS) {
        CodeUnit unit = units.next();
        if (!inRange(unit.getAddress(), range)) continue;
        String text = unit.toString();
        if (matches(pattern, text)) {
          hits.add(new KeyedHit(unit.getAddress(), ++seq, new SearchResource("instruction", canonical(unit.getAddress()), snippet(text, 0, text.length()), text.length())));
        }
      }
    }
    if (scopes.contains("comments")) {
      CodeUnitIterator units = listing.getCodeUnits(true);
      while (units.hasNext() && hits.size() < MAX_HITS) {
        CodeUnit unit = units.next();
        if (!inRange(unit.getAddress(), range)) continue;
        for (CommentType type : CommentType.values()) {
          String comment = listing.getComment(type, unit.getAddress());
          if (comment == null) continue;
          for (String line : comment.split("\\R")) {
            if (matches(pattern, line)) {
              hits.add(new KeyedHit(unit.getAddress(), ++seq, new SearchResource("comment", canonical(unit.getAddress()), snippet(line, 0, line.length()), line.length())));
            }
          }
        }
      }
    }
    if (scopes.contains("symbols")) {
      SymbolTable symbols = context.currentProgram().getSymbolTable();
      SymbolIterator iterator = symbols.getAllSymbols(true);
      while (iterator.hasNext() && hits.size() < MAX_HITS) {
        Symbol symbol = iterator.next();
        Address address = symbol.getAddress();
        if (address == null || !inRange(address, range)) continue;
        String name = symbol.getName();
        if (matches(pattern, name)) {
          hits.add(new KeyedHit(address, ++seq, new SearchResource("symbol", canonical(address), snippet(name, 0, name.length()), name.length())));
        }
      }
    }
    if (scopes.contains("strings")) {
      DataIterator dataIterator = listing.getData(true);
      while (dataIterator.hasNext() && hits.size() < MAX_HITS) {
        Data data = dataIterator.next();
        if (!inRange(data.getAddress(), range)) continue;
        String text = null;
        if (data.hasStringValue()) {
          Object value = data.getValue();
          text = value == null ? null : String.valueOf(value);
        } else {
          DataType type = data.getDataType();
          if (type != null && type.getName().toLowerCase(Locale.ROOT).contains("string")) {
            text = data.getDefaultValueRepresentation();
          }
        }
        if (text == null) continue;
        if (matches(pattern, text)) {
          hits.add(new KeyedHit(data.getAddress(), ++seq, new SearchResource("string", canonical(data.getAddress()), snippet(text, 0, text.length()), data.getLength())));
        }
      }
    }
    return page(hits, query.limit(), query.cursor());
  }

  @Override
  public Page<SearchResource> searchInstructions(SearchQuery query) {
    Pattern pattern = pattern(query);
    Listing listing = context.currentProgram().getListing();
    Range range = range(query);
    InstructionIterator instructions = listing.getInstructions(true);
    List<KeyedHit> hits = new ArrayList<>();
    long seq = 0;
    while (instructions.hasNext() && hits.size() < MAX_HITS) {
      Instruction instruction = instructions.next();
      if (!inRange(instruction.getAddress(), range)) continue;
      String text = instruction.toString();
      if (matches(pattern, text)) {
        hits.add(new KeyedHit(instruction.getAddress(), ++seq, new SearchResource("instruction", canonical(instruction.getAddress()), snippet(text, 0, text.length()), instruction.getLength())));
      }
    }
    return page(hits, query.limit(), query.cursor());
  }

  @Override
  public Page<SearchResource> searchMemory(SearchQuery query) {
    Pattern pattern = query.regex() ? pattern(query) : null;
    byte[] literal = query.regex()
        ? null
        : query.query().getBytes(StandardCharsets.UTF_8);
    if (!query.regex() && literal.length == 0) {
      throw new IllegalArgumentException("query must not be blank");
    }
    Memory memory = context.currentProgram().getMemory();
    AddressSetView initialized = memory.getAllInitializedAddressSet();
    Range range = range(query);
    if (range != null) {
      initialized = initialized.intersectRange(range.min(), range.max());
    }
    List<KeyedHit> hits = new ArrayList<>();
    long seq = 0;
    long scanned = 0;
    Set<Long> seen = new LinkedHashSet<>();
    for (ghidra.program.model.address.AddressRange blockRange : initialized) {
      Address cursor = blockRange.getMinAddress();
      long remaining = blockRange.getLength();
      byte[] previousTail = null;
      while (remaining > 0 && hits.size() < MAX_HITS && scanned < MAX_MEMORY_BYTES) {
        int chunk = (int) Math.min(CHUNK_BYTES, remaining);
        byte[] bytes = new byte[chunk];
        try {
          memory.getBytes(cursor, bytes, 0, chunk);
        } catch (Exception error) {
          break;
        }
        if (query.regex()) {
          int overlap = previousTail == null ? 0 : Math.min(REGEX_OVERLAP, previousTail.length);
          byte[] combined = new byte[overlap + chunk];
          if (overlap > 0) System.arraycopy(previousTail, previousTail.length - overlap, combined, 0, overlap);
          System.arraycopy(bytes, 0, combined, overlap, chunk);
          long combinedStart = cursor.getOffset() - overlap;
          String decoded = new String(combined, StandardCharsets.ISO_8859_1);
          Matcher matcher = pattern.matcher(decoded);
          while (matcher.find() && hits.size() < MAX_HITS) {
            long absolute = combinedStart + matcher.start();
            if (absolute < blockRange.getMinAddress().getOffset()) continue;
            if (!seen.add(absolute)) continue;
            Address hitAddress = cursor.getAddressSpace().getAddress(absolute);
            if (!inRange(hitAddress, range)) continue;
            String text = matcher.group();
            hits.add(new KeyedHit(hitAddress, ++seq, new SearchResource("memory", canonical(hitAddress), snippet(text, 0, text.length()), matcher.end() - matcher.start())));
          }
          int keep = Math.min(REGEX_OVERLAP, chunk);
          previousTail = new byte[keep];
          System.arraycopy(bytes, chunk - keep, previousTail, 0, keep);
        } else {
          int overlap = previousTail == null ? 0 : Math.min(literal.length - 1, previousTail.length);
          byte[] combined = new byte[overlap + chunk];
          if (overlap > 0) System.arraycopy(previousTail, previousTail.length - overlap, combined, 0, overlap);
          System.arraycopy(bytes, 0, combined, overlap, chunk);
          long combinedStart = cursor.getOffset() - overlap;
          for (int i = 0; i + literal.length <= combined.length && hits.size() < MAX_HITS; i++) {
            if (!matchLiteral(combined, i, literal, query.caseSensitive())) continue;
            long absolute = combinedStart + i;
            if (absolute < blockRange.getMinAddress().getOffset()) continue;
            if (!seen.add(absolute)) continue;
            Address hitAddress = cursor.add(absolute - cursor.getOffset());
            if (!inRange(hitAddress, range)) continue;
            String text = new String(literal, StandardCharsets.UTF_8);
            hits.add(new KeyedHit(hitAddress, ++seq, new SearchResource("memory", canonical(hitAddress), snippet(text, 0, text.length()), literal.length)));
            i += literal.length - 1;
          }
          int keep = Math.min(Math.max(0, literal.length - 1), chunk);
          previousTail = new byte[keep];
          if (keep > 0) System.arraycopy(bytes, chunk - keep, previousTail, 0, keep);
        }
        cursor = cursor.add(chunk);
        remaining -= chunk;
        scanned += chunk;
      }
    }
    return page(hits, query.limit(), query.cursor());
  }

  private static boolean matchLiteral(byte[] data, int offset, byte[] pattern, boolean caseSensitive) {
    for (int i = 0; i < pattern.length; i++) {
      int left = data[offset + i] & 0xff;
      int right = pattern[i] & 0xff;
      if (!caseSensitive) {
        if (left >= 'A' && left <= 'Z') left += 32;
        if (right >= 'A' && right <= 'Z') right += 32;
      }
      if (left != right) return false;
    }
    return true;
  }

  private Range range(SearchQuery query) {
    Address start = query.start() == null || query.start().isBlank() ? null : context.parseAddress(query.start());
    Address end = query.end() == null || query.end().isBlank() ? null : context.parseAddress(query.end());
    if (start == null && end == null) return null;
    if (start == null) start = context.currentProgram().getMinAddress();
    if (end == null) end = context.currentProgram().getMaxAddress();
    if (start.compareTo(end) > 0) {
      throw new IllegalArgumentException("range start must not be after range end");
    }
    return new Range(start, end);
  }

  private static boolean inRange(Address address, Range range) {
    return range == null || range.contains(address);
  }

  private static Pattern pattern(SearchQuery query) {
    if (query.query() == null || query.query().isBlank()) {
      throw new IllegalArgumentException("query must not be blank");
    }
    int flags = query.caseSensitive() ? 0 : Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE;
    try {
      return query.regex()
          ? Pattern.compile(query.query(), flags)
          : Pattern.compile(Pattern.quote(query.query()), flags);
    } catch (PatternSyntaxException error) {
      throw new IllegalArgumentException("invalid regex: " + error.getDescription());
    }
  }

  private static boolean matches(Pattern pattern, String text) {
    return text != null && pattern.matcher(text).find();
  }

  private static Set<String> scopes(List<String> requested, Set<String> allowed) {
    if (requested == null || requested.isEmpty()) return allowed;
    Set<String> result = new LinkedHashSet<>();
    for (String scope : requested) {
      if (scope == null) continue;
      String normalized = scope.trim().toLowerCase(Locale.ROOT);
      if (!allowed.contains(normalized)) {
        throw new IllegalArgumentException(
            "unknown scope `" + scope + "`; expected one of " + String.join(", ", allowed));
      }
      result.add(normalized);
    }
    return result.isEmpty() ? allowed : result;
  }

  private static String canonical(Address address) {
    return AddressUtil.canonicalAddress(address);
  }

  private static String snippet(String text, int start, int end) {
    if (text == null) return "";
    String value = text.substring(Math.max(0, start), Math.min(text.length(), end));
    StringBuilder out = new StringBuilder();
    for (int i = 0; i < value.length() && out.length() < 160; i++) {
      char c = value.charAt(i);
      out.append(Character.isISOControl(c) ? '.' : c);
    }
    return out.toString();
  }

  private static Page<SearchResource> page(List<KeyedHit> hits, int limit, String cursor) {
    hits.sort(
        Comparator.comparing((KeyedHit hit) -> hit.address.getOffset())
            .thenComparing(hit -> hit.hit.kind())
            .thenComparingLong(hit -> hit.seq));
    List<KeyedHit> keyed = new ArrayList<>(hits.size());
    for (int i = 0; i < hits.size(); i++) {
      KeyedHit hit = hits.get(i);
      String key = String.format("%016x|%s|%08d", hit.address.getOffset(), hit.hit.kind(), i);
      keyed.add(new KeyedHit(hit.address, hit.seq, hit.hit, key));
    }
    Page<KeyedHit> selected = Page.paginate(keyed, limit, cursor, item -> item.key);
    List<SearchResource> items = selected.items().stream().map(item -> item.hit).toList();
    return Page.of(items, limit, selected.nextCursor());
  }

  private record KeyedHit(Address address, long seq, SearchResource hit, String key) {
    KeyedHit(Address address, long seq, SearchResource hit) {
      this(address, seq, hit, "");
    }
  }

  private record Range(Address min, Address max) {
    Range {
      if (min.compareTo(max) > 0) throw new IllegalArgumentException("invalid range");
    }
    boolean contains(Address address) {
      return address.compareTo(min) >= 0 && address.compareTo(max) <= 0;
    }
  }

}
