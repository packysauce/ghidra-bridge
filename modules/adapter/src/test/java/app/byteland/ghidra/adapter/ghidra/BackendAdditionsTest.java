package app.byteland.ghidra.adapter.ghidra;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import app.byteland.ghidra.adapter.ghidra.GhidraTestSupport.ProgramHolder;
import app.byteland.ghidra.adapter.ghidra.bookmark.BookmarkServiceImpl;
import app.byteland.ghidra.adapter.ghidra.function.FunctionServiceImpl;
import app.byteland.ghidra.adapter.ghidra.listing.ListingServiceImpl;
import app.byteland.ghidra.adapter.ghidra.symbol.SymbolServiceImpl;
import app.byteland.ghidra.adapter.ghidra.script.ScriptServiceImpl;
import app.byteland.ghidra.adapter.ghidra.search.SearchServiceImpl;
import app.byteland.ghidra.service.script.ScriptService;
import app.byteland.ghidra.service.search.SearchResource;
import app.byteland.ghidra.service.search.SearchService;
import app.byteland.ghidra.service.Page;
import app.byteland.ghidra.service.bookmark.BookmarkResource;
import app.byteland.ghidra.service.bookmark.BookmarkService;
import app.byteland.ghidra.service.datatype.DataTypeReference;
import app.byteland.ghidra.service.function.FunctionService;
import app.byteland.ghidra.service.function.VariableStorageReference;
import app.byteland.ghidra.service.listing.DataUnitResource;
import app.byteland.ghidra.service.symbol.NamespaceResource;
import app.byteland.ghidra.service.symbol.SymbolResource;
import app.byteland.ghidra.service.symbol.SymbolService;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.UniversalIdGenerator;
import ghidra.util.task.TaskMonitor;
import java.io.ByteArrayInputStream;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Adapter tests for the B1-B3 bridge additions: symbols/namespaces, data typing, locals. */
class BackendAdditionsTest {
  static {
    UniversalIdGenerator.initialize();
  }

  @Test
  void createsListsAndDeletesSymbolsAndNamespaces() {
    try (ProgramHolder holder = GhidraTestSupport.createX64Program("symbols_b1")) {
      holder.inTransaction(
          program -> {
            byte[] bytes = new byte[0x40];
            Address base = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x1000L);
            program
                .getMemory()
                .createInitializedBlock(
                    ".text",
                    base,
                    new ByteArrayInputStream(bytes),
                    bytes.length,
                    TaskMonitor.DUMMY,
                    false);
            GhidraSession session = GhidraTestSupport.sessionFor(program);
            SymbolService symbols = new SymbolServiceImpl(session);

            SymbolResource label =
                symbols.createSymbol(
                    new SymbolService.CreateSymbol("ram:1000", "g_ticks", "label", null, false));
            assertEquals("g_ticks", label.name());
            assertEquals("ram:00001000", label.address());

            SymbolResource primary =
                symbols.createSymbol(
                    new SymbolService.CreateSymbol("ram:1000", "g_primary", "label", null, true));
            assertTrue(primary.primary());

            NamespaceResource net = symbols.createNamespace("/", "net");
            assertEquals("/net", net.path());
            assertEquals("/", net.parentPath());
            NamespaceResource inner = symbols.createNamespace("/net", "inner");
            assertEquals("/net/inner", inner.path());
            assertEquals("/net", inner.parentPath());
            symbols.moveSymbol(Long.parseLong(label.id()), "/net");
            var moved =
                program.getSymbolTable().getSymbol(Long.parseLong(label.id()));
            assertNotNull(moved);
            assertEquals("net", moved.getParentNamespace().getName());
            SymbolResource cls =
                symbols.createSymbol(
                    new SymbolService.CreateSymbol("ram:1000", "Packet", "class", "/net", false));
            assertEquals("class", cls.type().toLowerCase());

            Page<NamespaceResource> root = symbols.listNamespaces(
                new SymbolService.NamespaceQuery("/", null, 100, null));
            assertEquals(1, root.items().size());
            assertEquals("/net", root.items().getFirst().path());
            Page<NamespaceResource> nested = symbols.listNamespaces(
                new SymbolService.NamespaceQuery("/net", null, 100, null));
            assertEquals(2, nested.items().size());
            assertEquals(
                java.util.List.of("/net/Packet", "/net/inner"),
                nested.items().stream().map(NamespaceResource::path).toList());
            Page<NamespaceResource> firstPage = symbols.listNamespaces(
                new SymbolService.NamespaceQuery(null, null, 1, null));
            assertEquals(1, firstPage.items().size());
            assertNotNull(firstPage.nextCursor());

            symbols.deleteSymbol(Long.parseLong(label.id()));
            assertNull(program.getSymbolTable().getSymbol(Long.parseLong(label.id())));
            symbols.deleteNamespace("/net/inner");
            assertThrows(
                java.util.NoSuchElementException.class,
                () -> symbols.listNamespaces(
                    new SymbolService.NamespaceQuery("/net/inner", null, 100, null)));
            assertThrows(
                IllegalArgumentException.class, () -> symbols.deleteNamespace("/"));
          });
    }
  }

  @Test
  void appliesDataTypeCreatesAndClearsDataUnits() {
    try (ProgramHolder holder = GhidraTestSupport.createX64Program("data_b2")) {
      holder.inTransaction(
          program -> {
            byte[] bytes = new byte[0x40];
            Address base = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x2000L);
            program
                .getMemory()
                .createInitializedBlock(
                    ".data",
                    base,
                    new ByteArrayInputStream(bytes),
                    bytes.length,
                    TaskMonitor.DUMMY,
                    false);
            GhidraSession session = GhidraTestSupport.sessionFor(program);
            ListingServiceImpl listing = new ListingServiceImpl(session);
            program
                .getDataTypeManager()
                .addDataType(
                    new ghidra.program.model.data.StructureDataType(
                        ghidra.program.model.data.CategoryPath.ROOT, "data4", 4),
                    ghidra.program.model.data.DataTypeConflictHandler.REPLACE_HANDLER);

            DataUnitResource applied =
                listing.createDataUnit(
                    "ram:2000",
                    DataTypeReference.named("/data4"),
                    null,
                    "g_value",
                    true,
                    true);
            assertEquals("ram:00002000", applied.address());
            assertEquals(4, applied.length());
            var primary = program.getSymbolTable().getPrimarySymbol(base);
            assertNotNull(primary);
            assertEquals("g_value", primary.getName());
            assertNotNull(program.getListing().getDefinedDataAt(base));

            listing.clearDataUnits("ram:2000", null, null);
            assertNull(program.getListing().getDefinedDataAt(base));

            DataUnitResource created =
                listing.createDataUnit(
                    "ram:2004", DataTypeReference.named("/data4"), 4, null, null, false);
            assertEquals("ram:00002004", created.address());
            assertEquals(4, created.length());
            listing.clearDataUnits("ram:2004", "ram:2007", null);
            assertNull(program.getListing().getDefinedDataAt(base.add(4)));
          });
    }
  }

  @Test
  void createsAndDeletesFunctionLocalVariables() throws Exception {
    try (ProgramHolder holder = GhidraTestSupport.createX64Program("locals_b3")) {
      holder.inTransaction(
          program -> {
            Address entry =
                program.getAddressFactory().getDefaultAddressSpace().getAddress(0x10000L);
            byte[] code = {(byte) 0x90, (byte) 0xc3};
            program
                .getMemory()
                .createInitializedBlock(
                    ".text",
                    entry,
                    new ByteArrayInputStream(code),
                    code.length,
                    TaskMonitor.DUMMY,
                    false);
            Function function =
                program
                    .getFunctionManager()
                    .createFunction(
                        "locals_fn",
                        entry,
                        new AddressSet(entry, entry.add(1)),
                        SourceType.USER_DEFINED);
            program
                .getDataTypeManager()
                .addDataType(
                    new ghidra.program.model.data.StructureDataType(
                        ghidra.program.model.data.CategoryPath.ROOT, "local4", 4),
                    ghidra.program.model.data.DataTypeConflictHandler.REPLACE_HANDLER);
            program
                .getDataTypeManager()
                .addDataType(
                    new ghidra.program.model.data.StructureDataType(
                        ghidra.program.model.data.CategoryPath.ROOT, "local8", 8),
                    ghidra.program.model.data.DataTypeConflictHandler.REPLACE_HANDLER);
            GhidraSession session = GhidraTestSupport.sessionFor(program);
            FunctionService functions = new FunctionServiceImpl(session);

            functions.createLocalVariable(
                "ram:10000", "i", DataTypeReference.named("/local4"), null);
            Variable stackLocal = findLocal(function, "i");
            assertNotNull(stackLocal);
            assertTrue(stackLocal.hasStackStorage());
            assertEquals(-4, stackLocal.getStackOffset());

            functions.createLocalVariable(
                "ram:10000",
                "reg_local",
                DataTypeReference.named("/local8"),
                VariableStorageReference.register("R8"));
            Variable regLocal = findLocal(function, "reg_local");
            assertNotNull(regLocal);
            assertTrue(regLocal.isRegisterVariable());
            assertEquals("R8", regLocal.getRegister().getName());

            functions.createLocalVariable(
                "ram:10000",
                "second_stack",
                DataTypeReference.named("/local4"),
                null);
            Variable second = findLocal(function, "second_stack");
            assertNotNull(second);
            assertEquals(-8, second.getStackOffset());
            assertThrows(
                IllegalArgumentException.class,
                () ->
                    functions.createLocalVariable(
                        "ram:10000", "i", DataTypeReference.named("/local4"), null));

            functions.deleteLocalVariable("ram:10000", "i");
            assertNull(findLocal(function, "i"));
            assertThrows(
                java.util.NoSuchElementException.class,
                () -> functions.deleteLocalVariable("ram:10000", "i"));
          });
    }
  }

  private static Variable findLocal(Function function, String name) {
    return Arrays.stream(function.getLocalVariables())
        .filter(variable -> variable.getName().equals(name))
        .findFirst()
        .orElse(null);
  }
  @Test
  void scriptServiceListsDirectoriesAndRejectsPathsOutsideScriptDirs() {
    try (ProgramHolder holder = GhidraTestSupport.createX64Program("scripts_b10")) {
      {
        GhidraSession session = GhidraTestSupport.sessionFor(holder.program());
        ScriptService scripts = new ScriptServiceImpl(session);
        var dirs = scripts.listDirectories(100, null);
        assertNotNull(dirs.items());
        // Listing never throws even when no script directories are configured.
        var listed = scripts.listScripts(new ScriptService.ScriptQuery(null, null, 100, null));
        assertNotNull(listed.items());
        // Arbitrary host paths cannot be read through script.read.
        assertThrows(
            IllegalArgumentException.class,
            () -> scripts.readScript("/etc/passwd"));
        assertThrows(
            IllegalArgumentException.class,
            () -> scripts.readScript("/tmp/does-not-exist.java"));
        assertThrows(
            java.util.NoSuchElementException.class,
            () -> scripts.getScriptRun("missing-run"));
      }
    }
  }

  @Test
  void bookmarkServiceUpsertsListsFiltersPagesAndDeletes() {
    try (ProgramHolder holder = GhidraTestSupport.createX64Program("bookmarks_b5")) {
      holder.inTransaction(
          program -> {
            byte[] bytes = new byte[0x40];
            Address base = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x1000L);
            program
                .getMemory()
                .createInitializedBlock(
                    ".text",
                    base,
                    new ByteArrayInputStream(bytes),
                    bytes.length,
                    TaskMonitor.DUMMY,
                    false);
            GhidraSession session = GhidraTestSupport.sessionFor(program);
            BookmarkService bookmarks = new BookmarkServiceImpl(session);
            assertTrue(
                bookmarks
                    .listBookmarks(new BookmarkService.BookmarkQuery(null, null, null, 100, null))
                    .items()
                    .isEmpty());

            BookmarkResource note =
                bookmarks.upsertBookmark("ram:1000", "note", "Analysis", "first note");
            assertEquals("Note", note.type());
            assertEquals("ram:00001000", note.address());
            assertEquals("first note", note.comment());
            assertTrue(Long.parseLong(note.id()) > 0);
            bookmarks.upsertBookmark("ram:1004", "INFO", "Analysis", "info note");
            bookmarks.upsertBookmark("ram:1008", "Warning", "Other", "warning note");
            BookmarkResource updated =
                bookmarks.upsertBookmark("ram:1000", "Note", "Analysis", "updated note");
            assertEquals(note.id(), updated.id(), "upsert replaces the same bookmark");
            assertEquals("updated note", updated.comment());

            var all = bookmarks.listBookmarks(
                new BookmarkService.BookmarkQuery(null, null, null, 100, null));
            assertEquals(3, all.items().size());
            assertEquals("ram:00001000", all.items().getFirst().address());
            var filteredType = bookmarks.listBookmarks(
                new BookmarkService.BookmarkQuery(null, "warning", null, 100, null));
            assertEquals(1, filteredType.items().size());
            assertEquals("ram:00001008", filteredType.items().getFirst().address());
            var filteredAddress = bookmarks.listBookmarks(
                new BookmarkService.BookmarkQuery("ram:1004", null, null, 100, null));
            assertEquals(1, filteredAddress.items().size());
            assertEquals("Info", filteredAddress.items().getFirst().type());
            var filteredCategory = bookmarks.listBookmarks(
                new BookmarkService.BookmarkQuery(null, null, "Other", 100, null));
            assertEquals(1, filteredCategory.items().size());

            var firstPage = bookmarks.listBookmarks(
                new BookmarkService.BookmarkQuery(null, null, null, 1, null));
            assertEquals(1, firstPage.items().size());
            assertNotNull(firstPage.nextCursor());
            var secondPage = bookmarks.listBookmarks(
                new BookmarkService.BookmarkQuery(null, null, null, 1, firstPage.nextCursor()));
            assertEquals(1, secondPage.items().size());
            assertEquals("ram:00001004", secondPage.items().getFirst().address());

            assertThrows(
                IllegalArgumentException.class,
                () -> bookmarks.upsertBookmark("ram:1000", "bad", "Analysis", "no"));
            assertThrows(
                IllegalArgumentException.class,
                () -> bookmarks.upsertBookmark("not-an-address", "Note", "Analysis", "no"));

            assertTrue(bookmarks.deleteBookmark("ram:1000", "Note", "Analysis"));
            assertFalse(bookmarks.deleteBookmark("ram:1000", "Note", "Analysis"));
            assertEquals(
                2,
                bookmarks
                    .listBookmarks(new BookmarkService.BookmarkQuery(null, null, null, 100, null))
                    .items()
                    .size());
          });
    }
  }

  @Test
  void searchServiceSearchesTextSymbolsCommentsInstructionsAndMemory() {
    try (ProgramHolder holder = GhidraTestSupport.createX64Program("search_b4")) {
      holder.inTransaction(
          program -> {
            byte[] bytes = "MZ hello search world".getBytes(java.nio.charset.StandardCharsets.UTF_8);
            Address base = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x1000L);
            program
                .getMemory()
                .createInitializedBlock(
                    ".text",
                    base,
                    new ByteArrayInputStream(bytes),
                    bytes.length,
                    TaskMonitor.DUMMY,
                    false);
            program.getSymbolTable().createLabel(base, "needle_symbol", SourceType.USER_DEFINED);
            program.getListing().setComment(base, ghidra.program.model.listing.CommentType.EOL, "needle comment");
            GhidraSession session = GhidraTestSupport.sessionFor(program);
            SearchService search = new SearchServiceImpl(session);

            SearchService.SearchQuery memoryQuery =
                new SearchService.SearchQuery("hello", false, false, "ram:1000", "ram:1030", null, 100, null);
            var memoryHits = search.searchMemory(memoryQuery);
            assertEquals(1, memoryHits.items().size());
            assertEquals("memory", memoryHits.items().getFirst().kind());
            assertEquals("ram:00001003", memoryHits.items().getFirst().address());
            assertEquals("hello", memoryHits.items().getFirst().snippet());
            assertEquals(5, memoryHits.items().getFirst().length());

            var caseInsensitive = search.searchMemory(
                new SearchService.SearchQuery("HELLO", false, false, null, null, null, 100, null));
            assertEquals(1, caseInsensitive.items().size());
            var caseSensitive = search.searchMemory(
                new SearchService.SearchQuery("HELLO", false, true, null, null, null, 100, null));
            assertTrue(caseSensitive.items().isEmpty());
            var regexHits = search.searchMemory(
                new SearchService.SearchQuery("s[ae]arch", true, false, null, null, null, 100, null));
            assertEquals(1, regexHits.items().size());
            assertEquals("ram:00001009", regexHits.items().getFirst().address());

            var symbolHits = search.searchText(
                new SearchService.SearchQuery("needle", false, false, null, null, List.of("symbols"), 100, null));
            assertEquals(1, symbolHits.items().size());
            assertEquals("symbol", symbolHits.items().getFirst().kind());
            assertEquals("needle_symbol", symbolHits.items().getFirst().snippet());
            var commentHits = search.searchText(
                new SearchService.SearchQuery("needle", false, false, null, null, List.of("comments"), 100, null));
            assertEquals(1, commentHits.items().size());
            assertEquals("comment", commentHits.items().getFirst().kind());
            var both = search.searchText(
                new SearchService.SearchQuery("needle", false, false, null, null, null, 100, null));
            assertEquals(2, both.items().size());
            var firstPage = search.searchText(
                new SearchService.SearchQuery("needle", false, false, null, null, null, 1, null));
            assertEquals(1, firstPage.items().size());
            assertNotNull(firstPage.nextCursor());
            var secondPage = search.searchText(
                new SearchService.SearchQuery("needle", false, false, null, null, null, 1, firstPage.nextCursor()));
            assertEquals(1, secondPage.items().size());

            // No instructions were disassembled in this fixture.
            assertTrue(search.searchInstructions(
                new SearchService.SearchQuery("nop", false, false, null, null, null, 100, null)).items().isEmpty());
            assertThrows(
                IllegalArgumentException.class,
                () -> search.searchText(
                    new SearchService.SearchQuery("needle", false, false, null, null, List.of("bad"), 100, null)));
            assertThrows(
                IllegalArgumentException.class,
                () -> search.searchMemory(
                    new SearchService.SearchQuery("[", true, false, null, null, null, 100, null)));
            assertThrows(
                IllegalArgumentException.class,
                () -> search.searchMemory(
                    new SearchService.SearchQuery("hello", false, false, "ram:1030", "ram:1000", null, 100, null)));
            assertThrows(
                IllegalArgumentException.class,
                () -> search.searchText(
                    new SearchService.SearchQuery(" ", false, false, null, null, null, 100, null)));
          });
    }
  }

  @Test
  void explicitTransactionCommitsAndRollsBackChanges() {
    try (ProgramHolder holder = GhidraTestSupport.createX64Program("transactions_b6")) {
      Program program = holder.program();
      Address base = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x1000L);
      holder.inTransaction(
          p ->
              p.getMemory()
                  .createInitializedBlock(
                      ".text",
                      base,
                      new ByteArrayInputStream(new byte[0x10]),
                      0x10,
                      TaskMonitor.DUMMY,
                      false));
      GhidraSession session = GhidraTestSupport.sessionFor(program);
      session.beginExplicitTransaction();
      assertTrue(session.explicitTransactionActive());
      session.withTransaction(
          () -> {
            program.getSymbolTable().createLabel(base, "rolled_back_symbol", SourceType.USER_DEFINED);
            return null;
          });
      session.abortExplicitTransaction();
      assertFalse(session.explicitTransactionActive());
      assertFalse(
          program.getSymbolTable().getSymbolIterator("rolled_back_symbol", true).hasNext(),
          "aborted transaction rolls the symbol back");

      session.beginExplicitTransaction();
      session.withTransaction(
          () -> {
            program.getSymbolTable().createLabel(base, "committed_symbol", SourceType.USER_DEFINED);
            return null;
          });
      session.commitExplicitTransaction();
      assertFalse(session.explicitTransactionActive());
      assertTrue(
          program.getSymbolTable().getSymbolIterator("committed_symbol", true).hasNext(),
          "committed transaction keeps the symbol");
      assertThrows(IllegalStateException.class, session::commitExplicitTransaction);
      assertThrows(IllegalStateException.class, session::abortExplicitTransaction);
    }
  }

}
