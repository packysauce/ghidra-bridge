package app.byteland.ghidra.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import app.byteland.ghidra.service.BridgeServices;
import app.byteland.ghidra.service.Page;
import app.byteland.ghidra.service.TransactionRunner;
import app.byteland.ghidra.service.address.AddressService;
import app.byteland.ghidra.service.analysis.AnalysisResource;
import app.byteland.ghidra.service.analysis.AnalysisService;
import app.byteland.ghidra.service.comment.CommentService;
import app.byteland.ghidra.service.datatype.DataTypeReference;
import app.byteland.ghidra.service.datatype.DataTypeService;
import app.byteland.ghidra.service.decompilation.DecompilationService;
import app.byteland.ghidra.service.function.FunctionResource;
import app.byteland.ghidra.service.function.FunctionService;
import app.byteland.ghidra.service.function.VariableStorageReference;
import app.byteland.ghidra.service.globalvariable.GlobalVariableService;
import app.byteland.ghidra.service.listing.DataUnitResource;
import app.byteland.ghidra.service.listing.ListingService;
import app.byteland.ghidra.service.memory.MemoryService;
import app.byteland.ghidra.service.program.ProgramService;
import app.byteland.ghidra.service.reference.ReferenceService;
import app.byteland.ghidra.service.bookmark.BookmarkResource;
import app.byteland.ghidra.service.bookmark.BookmarkService;
import app.byteland.ghidra.service.script.ScriptResource;
import app.byteland.ghidra.service.script.ScriptRunResource;
import app.byteland.ghidra.service.script.ScriptService;
import app.byteland.ghidra.service.search.SearchResource;
import app.byteland.ghidra.service.search.SearchService;
import app.byteland.ghidra.service.symbol.NamespaceResource;
import app.byteland.ghidra.service.symbol.SymbolResource;
import app.byteland.ghidra.service.symbol.SymbolService;
import app.byteland.ghidra.service.symbol.SymbolService.CreateSymbol;
import app.byteland.ghidra.service.symbol.SymbolService.NamespaceQuery;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

class BackendAdditionsMethodsTest {
  private interface Handler {
    Object invoke(String method, Object[] args) throws Exception;
  }

  private static final class Calls {
    final AtomicInteger transactions = new AtomicInteger();
    final List<String> invoked = new ArrayList<>();
    final AtomicReference<CreateSymbol> createdSymbol = new AtomicReference<>();
    final AtomicReference<String> deletedSymbol = new AtomicReference<>();
    final AtomicReference<NamespaceQuery> namespaceQuery = new AtomicReference<>();
    final AtomicReference<List<String>> namespaceCreate = new AtomicReference<>();
    final AtomicReference<String> namespaceDelete = new AtomicReference<>();
    final AtomicReference<List<Object>> symbolPatch = new AtomicReference<>();
    final AtomicReference<String> createDataAddress = new AtomicReference<>();
    final AtomicReference<DataTypeReference> createDataType = new AtomicReference<>();
    final AtomicReference<Integer> createDataLength = new AtomicReference<>();
    final AtomicReference<String> createDataName = new AtomicReference<>();
    final AtomicReference<Boolean> createDataPrimary = new AtomicReference<>();
    final AtomicReference<Boolean> createDataReplace = new AtomicReference<>();
    final AtomicReference<List<Object>> clearedData = new AtomicReference<>();
    final AtomicReference<List<Object>> createdLocal = new AtomicReference<>();
    final AtomicReference<List<String>> deletedLocal = new AtomicReference<>();
    final AtomicReference<BookmarkService.BookmarkQuery> bookmarkQuery = new AtomicReference<>();
    final AtomicReference<List<String>> bookmarkUpsert = new AtomicReference<>();
    final AtomicReference<List<String>> bookmarkDelete = new AtomicReference<>();
    final AtomicReference<SearchService.SearchQuery> searchQuery = new AtomicReference<>();
    final AtomicInteger txBegins = new AtomicInteger();
    final AtomicInteger txCommits = new AtomicInteger();
    final AtomicInteger txAborts = new AtomicInteger();

    BridgeServices services() {
      SymbolService symbols =
          proxy(
              SymbolService.class,
              (method, args) -> {
                invoked.add("symbol." + method);
                return switch (method) {
                  case "renameSymbol" -> {
                    symbolPatch.set(new ArrayList<>(List.of("rename", args[0], args[1])));
                    yield null;
                  }
                  case "moveSymbol" -> {
                    List<Object> calls = symbolPatch.get();
                    if (calls == null) {
                      calls = new ArrayList<>(List.of("rename", 0L, ""));
                    }
                    calls.add("move");
                    calls.add(args[0]);
                    calls.add(args[1]);
                    symbolPatch.set(calls);
                    yield null;
                  }
                  case "getSymbol" -> new SymbolResource(
                      String.valueOf(args[0]),
                      "g_ticks",
                      "ram:00001000",
                      "/net",
                      "Label",
                      "USER_DEFINED",
                      false,
                      null);
                  case "createSymbol" -> {
                    CreateSymbol request = (CreateSymbol) args[0];
                    createdSymbol.set(request);
                    yield new SymbolResource(
                        "42", request.name(), "ram:00001000", null, "Label", "USER_DEFINED", false, null);
                  }
                  case "deleteSymbol" -> {
                    deletedSymbol.set(String.valueOf(args[0]));
                    yield null;
                  }
                  case "listNamespaces" -> {
                    namespaceQuery.set((NamespaceQuery) args[0]);
                    yield Page.of(
                        List.of(
                            new NamespaceResource(
                                "7", "net", "/net", "/", "namespace", "USER_DEFINED")),
                        100,
                        null);
                  }
                  case "createNamespace" -> {
                    namespaceCreate.set(List.of((String) args[0], (String) args[1]));
                    yield new NamespaceResource(
                        "8", (String) args[1], "/" + args[1], (String) args[0], "namespace", "USER_DEFINED");
                  }
                  case "deleteNamespace" -> {
                    namespaceDelete.set((String) args[0]);
                    yield null;
                  }
                  default -> throw new AssertionError(method);
                };
              });
      ListingService listing =
          proxy(
              ListingService.class,
              (method, args) -> {
                invoked.add("listing." + method);
                return switch (method) {
                  case "createDataUnit" -> {
                    createDataAddress.set((String) args[0]);
                    createDataType.set((DataTypeReference) args[1]);
                    createDataLength.set((Integer) args[2]);
                    createDataName.set((String) args[3]);
                    createDataPrimary.set((Boolean) args[4]);
                    createDataReplace.set((Boolean) args[5]);
                    yield new DataUnitResource(
                        "ram:00001000", 4, (DataTypeReference) args[1], "0", "0", null);
                  }
                  case "clearDataUnits" -> {
                    clearedData.set(java.util.Arrays.asList(args[0], args[1], args[2]));
                    yield null;
                  }
                  default -> throw new AssertionError(method);
                };
              });
      FunctionService functions =
          proxy(
              FunctionService.class,
              (method, args) -> {
                invoked.add("function." + method);
                return switch (method) {
                  case "createLocalVariable" -> {
                    createdLocal.set(
                        List.of(
                            args[0],
                            args[1],
                            args[2],
                            args[3] == null ? "null" : ((VariableStorageReference) args[3]).kind()));
                    yield null;
                  }
                  case "deleteLocalVariable" -> {
                    deletedLocal.set(List.of((String) args[0], (String) args[1]));
                    yield null;
                  }
                  case "getFunction" -> functionWithLocal((String) args[0], "local_b");
                  default -> throw new AssertionError(method);
                };
              });
      TransactionRunner tx =
          new TransactionRunner() {
            @Override
            public <T> T run(Operation<T> operation) {
              transactions.incrementAndGet();
              try {
                return operation.execute();
              } catch (Exception error) {
                throw new RuntimeException(error);
              }
            }

            @Override
            public void begin() {
              txBegins.incrementAndGet();
            }

            @Override
            public void commit() {
              txCommits.incrementAndGet();
            }

            @Override
            public void abort() {
              txAborts.incrementAndGet();
            }
          };
      AnalysisService analysis =
          proxy(
              AnalysisService.class,
              (method, args) ->
                  new AnalysisResource(
                      AnalysisResource.Kind.GHIDRA,
                      AnalysisResource.Status.IDLE,
                      false,
                      null,
                      null,
                      null,
                      null));
      ScriptService scripts =
          proxy(
              ScriptService.class,
              (method, args) -> {
                invoked.add("script." + method);
                return switch (method) {
                  case "listScripts" -> Page.of(
                      List.of(
                          new ScriptResource(
                              "Hello",
                              "/scripts/Hello.java",
                              "/scripts",
                              "java",
                              "Demo script",
                              "Examples",
                              false)),
                      100,
                      null);
                  case "readScript" -> new app.byteland.ghidra.service.script.ScriptSourceResource(
                      "Hello", "/scripts/Hello.java", "/scripts", "java", "Demo script", "Examples", false, "// hi");
                  case "runScriptAsync" -> new ScriptRunResource(
                      "script-1",
                      "/scripts/Hello.java",
                      "Hello",
                      "done",
                      "hello\n",
                      null,
                      0,
                      ((List<?>) args[1]).stream().map(String::valueOf).toList(),
                      10L,
                      20L);
                  case "getScriptRun" -> new ScriptRunResource(
                      (String) args[0],
                      "/scripts/Hello.java",
                      "Hello",
                      "done",
                      "hello\n",
                      null,
                      0,
                      List.of(),
                      10L,
                      20L);
                  case "cancelScript" -> new ScriptRunResource(
                      (String) args[0],
                      "/scripts/Hello.java",
                      "Hello",
                      "cancelled",
                      "",
                      "Cancelled",
                      130,
                      List.of(),
                      10L,
                      20L);
                  default -> throw new AssertionError(method);
                };
              });
      BookmarkService bookmarks =
          proxy(
              BookmarkService.class,
              (method, args) -> {
                invoked.add("bookmark." + method);
                return switch (method) {
                  case "listBookmarks" -> {
                    bookmarkQuery.set((BookmarkService.BookmarkQuery) args[0]);
                    yield Page.of(
                        List.of(
                            new BookmarkResource(
                                "7", "ram:00001000", "Note", "Analysis", "first note")),
                        100,
                        null);
                  }
                  case "upsertBookmark" -> {
                    bookmarkUpsert.set(
                        List.of(
                            String.valueOf(args[0]),
                            String.valueOf(args[1]),
                            String.valueOf(args[2]),
                            String.valueOf(args[3])));
                    yield new BookmarkResource(
                        "7",
                        "ram:00001000",
                        "Note",
                        String.valueOf(args[2]),
                        String.valueOf(args[3]));
                  }
                  case "deleteBookmark" -> {
                    bookmarkDelete.set(
                        List.of(
                            String.valueOf(args[0]),
                            String.valueOf(args[1]),
                            String.valueOf(args[2])));
                    yield true;
                  }
                  default -> throw new AssertionError(method);
                };
              });
      SearchService search =
          proxy(
              SearchService.class,
              (method, args) -> {
                invoked.add("search." + method);
                searchQuery.set((SearchService.SearchQuery) args[0]);
                return Page.of(
                    List.of(new SearchResource("instruction", "ram:00001000", "mov rax, 1", 5)),
                    100,
                    null);
              });
      return new BridgeServices(
          unused(ProgramService.class),
          unused(AddressService.class),
          unused(CommentService.class),
          unused(ReferenceService.class),
          unused(MemoryService.class),
          listing,
          functions,
          unused(GlobalVariableService.class),
          analysis,
          unused(DecompilationService.class),
          symbols,
          unused(DataTypeService.class),
          scripts,
          bookmarks,
          search,
          tx,
          "test");
    }

    ApiRegistry registry() {
      return new ApiRegistry(services(), "test", Map::of, () -> {});
    }
  }

  private static FunctionResource functionWithLocal(String entry, String localName) {
    return new FunctionResource(
        entry,
        "fn",
        "Global",
        null,
        "void fn(void)",
        DataTypeReference.named("/void"),
        null,
        0,
        "default",
        List.of(),
        List.of(
            new FunctionResource.LocalVariableResource(
                localName,
                DataTypeReference.named("/int"),
                VariableStorageReference.stack(-4))),
        null,
        false,
        false,
        false,
        false,
        null,
        false,
        false,
        null,
        List.of(),
        "fn");
  }

  @Test
  void registryPublishesNewMethodsWithEffects() {
    ApiRegistry registry = new Calls().registry();
    for (String name :
        List.of(
            "symbol.create",
            "symbol.delete",
            "namespace.list",
            "namespace.create",
            "namespace.delete",
            "data_type.apply",
            "data_unit.create",
            "data_unit.clear",
            "function_local_variable.create",
            "function_local_variable.delete",
            "script.list",
            "script.directories",
            "script.read",
            "script.run_async",
            "script.get_run",
            "script.cancel",
            "bookmark.list",
            "bookmark.upsert",
            "bookmark.delete",
            "search.text",
            "search.instructions",
            "search.memory",
            "transaction.begin",
            "transaction.commit",
            "transaction.abort")) {
      assertTrue(registry.method(name) != null, "missing method " + name);
    }
    assertTrue(registry.method("namespace.list").effects().readOnly());
    assertFalse(registry.method("namespace.create").effects().readOnly());
    assertTrue(registry.method("namespace.create").effects().requiresTransaction());
    assertTrue(registry.method("symbol.delete").effects().destructive());
    assertTrue(registry.method("data_unit.clear").effects().destructive());
    assertTrue(registry.method("function_local_variable.create").effects().requiresTransaction());
    assertTrue(registry.method("function_local_variable.delete").effects().destructive());
    assertTrue(registry.method("bookmark.list").effects().readOnly());
    assertTrue(registry.method("bookmark.upsert").effects().requiresTransaction());
    assertTrue(registry.method("bookmark.upsert").effects().idempotent());
    assertTrue(registry.method("bookmark.delete").effects().destructive());
    assertTrue(registry.method("search.text").effects().readOnly());
    assertTrue(registry.method("search.instructions").effects().readOnly());
    assertTrue(registry.method("search.memory").effects().readOnly());
    assertFalse(registry.method("transaction.begin").effects().requiresTransaction());
    assertTrue(registry.method("transaction.abort").effects().destructive());
    // Stack storage is part of the published function-local schema.
    ApiCatalog.MethodDescriptor createLocal =
        registry.methodCatalog().methods().stream()
            .filter(method -> method.name().equals("function_local_variable.create"))
            .findFirst()
            .orElseThrow();
    assertTrue(createLocal.inputSchema().toString().contains("stack"));
  }

  @Test
  void symbolAndNamespaceMethodsDispatchWithSchemaValidation() throws Exception {
    Calls calls = new Calls();
    ApiRegistry registry = calls.registry();

    Map<?, ?> created =
        (Map<?, ?>)
            registry.dispatch(
                "symbol.create",
                Map.of(
                    "selector", Map.of("address", "ram:1000"),
                    "resource",
                        Map.of(
                            "name", "g_ticks",
                            "kind", "label",
                            "namespace", "/",
                            "primary", true)));
    assertEquals("g_ticks", created.get("name"));
    assertEquals("42", created.get("id"));
    assertEquals("g_ticks", calls.createdSymbol.get().name());
    assertEquals("ram:1000", calls.createdSymbol.get().address());
    assertTrue(calls.createdSymbol.get().primary());
    assertEquals(1, calls.transactions.get());

    assertEquals(
        Map.of("deleted", true),
        registry.dispatch("symbol.delete", Map.of("selector", Map.of("id", "42"))));
    assertEquals("42", calls.deletedSymbol.get());

    Map<?, ?> listed =
        (Map<?, ?>) registry.dispatch("namespace.list", Map.of("filter", Map.of("query", "net")));
    assertEquals(1, ((List<?>) listed.get("items")).size());
    assertEquals("net", calls.namespaceQuery.get().query());

    Map<?, ?> namespace =
        (Map<?, ?>)
            registry.dispatch(
                "namespace.create",
                Map.of("resource", Map.of("parent_path", "/", "name", "net")));
    assertEquals("/net", namespace.get("path"));
    assertEquals(List.of("/", "net"), calls.namespaceCreate.get());

    assertEquals(
        Map.of("deleted", true),
        registry.dispatch("namespace.delete", Map.of("selector", Map.of("path", "/net"))));
    assertEquals("/net", calls.namespaceDelete.get());

    // symbol.patch moves a symbol when patch.namespace is supplied (rename + move).
    Map<?, ?> patched =
        (Map<?, ?>)
            registry.dispatch(
                "symbol.patch",
                Map.of(
                    "selector", Map.of("id", "42"),
                    "patch", Map.of("name", "g_ticks", "namespace", "/net")));
    assertEquals("/net", patched.get("namespace"));
    assertEquals(List.of("rename", 42L, "g_ticks", "move", 42L, "/net"), calls.symbolPatch.get());

    assertThrows(
        ApiException.class,
        () -> registry.dispatch("symbol.create", Map.of("selector", Map.of("address", "ram:1"))));
  }

  @Test
  void dataTypingAndFunctionLocalMethodsDispatch() throws Exception {
    Calls calls = new Calls();
    ApiRegistry registry = calls.registry();

    Map<?, ?> applied =
        (Map<?, ?>)
            registry.dispatch(
                "data_type.apply",
                Map.of(
                    "selector", Map.of("address", "ram:1000"),
                    "resource",
                        Map.of(
                            "data_type", Map.of("kind", "named", "name", "/int"),
                            "name", "g_value",
                            "primary", true)));
    assertEquals("ram:00001000", applied.get("address"));
    assertEquals("ram:1000", calls.createDataAddress.get());
    assertEquals(DataTypeReference.named("/int"), calls.createDataType.get());
    assertEquals("g_value", calls.createDataName.get());
    assertEquals(true, calls.createDataPrimary.get());
    assertEquals(true, calls.createDataReplace.get());

    Map<?, ?> dataUnit =
        (Map<?, ?>)
            registry.dispatch(
                "data_unit.create",
                Map.of(
                    "selector", Map.of("address", "ram:1000"),
                    "length", 4,
                    "resource", Map.of("data_type", Map.of("kind", "named", "name", "/int"))));
    assertEquals("ram:00001000", dataUnit.get("address"));
    assertEquals(4, calls.createDataLength.get());
    assertEquals(false, calls.createDataReplace.get());

    assertEquals(
        Map.of("cleared", true),
        registry.dispatch(
            "data_unit.clear",
            Map.of(
                "selector", Map.of("kind", "address", "address", "ram:1000"),
                "length", 4)));
    assertEquals(java.util.Arrays.asList("ram:1000", null, 4), calls.clearedData.get());
    assertEquals(
        Map.of("cleared", true),
        registry.dispatch(
            "data_unit.clear",
            Map.of(
                "selector",
                Map.of("kind", "range", "start", "ram:1000", "end", "ram:1003"))));
    assertEquals(java.util.Arrays.asList("ram:1000", "ram:1003", null), calls.clearedData.get());

    Map<?, ?> local =
        (Map<?, ?>)
            registry.dispatch(
                "function_local_variable.create",
                Map.of(
                    "selector", Map.of("entry", "ram:10000"),
                    "resource",
                        Map.of(
                            "name", "local_b",
                            "data_type", Map.of("kind", "named", "name", "/int"),
                            "storage", Map.of("kind", "stack", "offset", -4))));
    assertEquals("local_b", local.get("name"));
    assertEquals("ram:10000", calls.createdLocal.get().get(0));
    assertEquals("local_b", calls.createdLocal.get().get(1));
    assertEquals(DataTypeReference.named("/int"), calls.createdLocal.get().get(2));
    assertEquals("stack", calls.createdLocal.get().get(3));

    assertEquals(
        Map.of("deleted", true),
        registry.dispatch(
            "function_local_variable.delete",
            Map.of("selector", Map.of("entry", "ram:10000", "name", "local_b"))));
    assertEquals(List.of("ram:10000", "local_b"), calls.deletedLocal.get());
  }

  private static <T> T unused(Class<T> type) {
    return proxy(
        type,
        (method, args) -> {
          throw new AssertionError(method);
        });
  }

  private static <T> T proxy(Class<T> type, Handler handler) {
    return type.cast(
        Proxy.newProxyInstance(
            type.getClassLoader(),
            new Class<?>[] {type},
            (proxy, method, args) ->
                handler.invoke(method.getName(), args == null ? new Object[0] : args)));
  }
  @Test
  void scriptMethodsListReadRunAndCancelThroughRegistry() throws Exception {
    ApiRegistry registry = new Calls().registry();
    assertTrue(registry.method("script.list").effects().readOnly());
    assertTrue(registry.method("script.run_async").effects().mutatesProgram());
    assertFalse(registry.method("script.run_async").effects().requiresTransaction());

    Object listed =
        registry.dispatch("script.list", Map.of("filter", Map.of("query", "Hello")));
    assertTrue(String.valueOf(listed).contains("Hello"), String.valueOf(listed));
    Object run =
        registry.dispatch(
            "script.run_async",
            Map.of("path", "/scripts/Hello.java", "args", List.of("a", "b")));
    assertTrue(String.valueOf(run).contains("script-1"), String.valueOf(run));
    assertTrue(String.valueOf(run).contains("hello"), String.valueOf(run));
    Object cancelled =
        registry.dispatch("script.cancel", Map.of("selector", Map.of("id", "script-1")));
    assertTrue(String.valueOf(cancelled).contains("cancelled"), String.valueOf(cancelled));
    Object read =
        registry.dispatch("script.read", Map.of("selector", Map.of("path", "/scripts/Hello.java")));
    assertTrue(String.valueOf(read).contains("// hi"), String.valueOf(read));
  }

  @Test
  void bookmarkMethodsDispatchWithSchemaValidation() throws Exception {
    Calls calls = new Calls();
    ApiRegistry registry = calls.registry();
    Map<?, ?> listed =
        (Map<?, ?>)
            registry.dispatch(
                "bookmark.list",
                Map.of("filter", Map.of("type", "Note"), "page", Map.of("limit", 10)));
    assertEquals(1, ((List<?>) listed.get("items")).size());
    assertEquals("Note", calls.bookmarkQuery.get().type());

    Map<?, ?> upserted =
        (Map<?, ?>)
            registry.dispatch(
                "bookmark.upsert",
                Map.of(
                    "resource",
                    Map.of(
                        "address", "ram:1000",
                        "type", "Note",
                        "category", "Analysis",
                        "comment", "hello")));
    assertEquals("ram:00001000", upserted.get("address"));
    assertEquals(List.of("ram:1000", "Note", "Analysis", "hello"), calls.bookmarkUpsert.get());
    assertEquals(1, calls.transactions.get());

    Map<?, ?> deleted =
        (Map<?, ?>)
            registry.dispatch(
                "bookmark.delete",
                Map.of(
                    "selector",
                    Map.of("address", "ram:1000", "type", "Note", "category", "Analysis")));
    assertEquals(Map.of("deleted", true), deleted);
    assertEquals(List.of("ram:1000", "Note", "Analysis"), calls.bookmarkDelete.get());
    assertEquals(2, calls.transactions.get());

    assertThrows(
        app.byteland.ghidra.api.ApiException.class,
        () ->
            registry.dispatch(
                "bookmark.upsert",
                Map.of(
                    "resource",
                    Map.of("address", "ram:1000", "type", "Bad", "category", "Analysis"))));
  }

  @Test
  void searchMethodsDispatchWithSchemaValidation() throws Exception {
    Calls calls = new Calls();
    ApiRegistry registry = calls.registry();
    Map<?, ?> text =
        (Map<?, ?>)
            registry.dispatch(
                "search.text",
                Map.of(
                    "filter",
                    Map.of(
                        "query", "mov",
                        "regex", false,
                        "case_sensitive", true,
                        "range", Map.of("start", "ram:1000", "end", "ram:2000"),
                        "scopes", List.of("instructions", "symbols")),
                    "page", Map.of("limit", 10)));
    assertEquals(1, ((List<?>) text.get("items")).size());
    assertEquals("mov", calls.searchQuery.get().query());
    assertFalse(calls.searchQuery.get().regex());
    assertTrue(calls.searchQuery.get().caseSensitive());
    assertEquals("ram:1000", calls.searchQuery.get().start());
    assertEquals("ram:2000", calls.searchQuery.get().end());
    assertEquals(List.of("instructions", "symbols"), calls.searchQuery.get().scopes());
    assertEquals(10, calls.searchQuery.get().limit());

    registry.dispatch("search.memory", Map.of("filter", Map.of("query", "4d5a", "regex", false)));
    assertEquals("4d5a", calls.searchQuery.get().query());
    assertThrows(
        app.byteland.ghidra.api.ApiException.class,
        () -> registry.dispatch("search.text", Map.of("filter", Map.of("query", "x", "scopes", List.of("bad")))));
    assertThrows(
        app.byteland.ghidra.api.ApiException.class,
        () -> registry.dispatch("search.text", Map.of("filter", Map.of())));
  }

  @Test
  void transactionMethodsBeginCommitAbortAndTrackChanges() throws Exception {
    Calls calls = new Calls();
    ApiRegistry registry = calls.registry();
    Map<?, ?> begun = (Map<?, ?>) registry.dispatch("transaction.begin", Map.of());
    String txId = (String) begun.get("id");
    assertNotNull(txId);
    assertEquals("active", begun.get("state"));
    assertEquals(List.of(), begun.get("changes"));
    assertEquals(1, calls.txBegins.get());

    registry.dispatch(
        "bookmark.upsert",
        Map.of(
            "resource",
            Map.of("address", "ram:1000", "type", "Note", "category", "Analysis", "comment", "hi")));
    Map<?, ?> committed =
        (Map<?, ?>) registry.dispatch("transaction.commit", Map.of("selector", Map.of("id", txId)));
    assertEquals("committed", committed.get("state"));
    assertEquals(false, committed.get("rolled_back"));
    assertEquals(1, ((List<?>) committed.get("changes")).size());
    Map<?, ?> change = (Map<?, ?>) ((List<?>) committed.get("changes")).get(0);
    assertTrue(((String) change.get("id")).startsWith("change-"));
    assertEquals("bookmark.upsert", change.get("method"));
    assertEquals(1, calls.txCommits.get());

    Map<?, ?> begun2 = (Map<?, ?>) registry.dispatch("transaction.begin", Map.of());
    String tx2 = (String) begun2.get("id");
    assertFalse(txId.equals(tx2));
    registry.dispatch(
        "bookmark.upsert",
        Map.of(
            "resource",
            Map.of("address", "ram:1004", "type", "Info", "category", "Analysis")));
    Map<?, ?> aborted =
        (Map<?, ?>) registry.dispatch("transaction.abort", Map.of("selector", Map.of("id", tx2)));
    assertEquals("aborted", aborted.get("state"));
    assertEquals(true, aborted.get("rolled_back"));
    assertEquals(1, ((List<?>) aborted.get("changes")).size());
    assertEquals(1, calls.txAborts.get());

    assertThrows(
        app.byteland.ghidra.api.ApiException.class,
        () -> registry.dispatch("transaction.abort", Map.of("selector", Map.of("id", tx2))));
    registry.dispatch("transaction.begin", Map.of());
    assertThrows(
        app.byteland.ghidra.api.ApiException.class,
        () -> registry.dispatch("transaction.begin", Map.of()));
    assertThrows(
        app.byteland.ghidra.api.ApiException.class,
        () -> registry.dispatch("transaction.abort", Map.of("selector", Map.of("id", "wrong"))));
  }

}
