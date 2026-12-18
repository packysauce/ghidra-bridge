package app.byteland.ghidra.service;

import app.byteland.ghidra.service.address.AddressService;
import app.byteland.ghidra.service.analysis.AnalysisService;
import app.byteland.ghidra.service.bookmark.BookmarkService;
import app.byteland.ghidra.service.comment.CommentService;
import app.byteland.ghidra.service.datatype.DataTypeService;
import app.byteland.ghidra.service.decompilation.DecompilationService;
import app.byteland.ghidra.service.function.FunctionService;
import app.byteland.ghidra.service.globalvariable.GlobalVariableService;
import app.byteland.ghidra.service.listing.ListingService;
import app.byteland.ghidra.service.memory.MemoryService;
import app.byteland.ghidra.service.program.ProgramService;
import app.byteland.ghidra.service.reference.ReferenceService;
import app.byteland.ghidra.service.script.ScriptService;
import app.byteland.ghidra.service.search.SearchService;
import app.byteland.ghidra.service.symbol.SymbolService;
import java.util.Objects;

/**
 * Holds domain services for an active Ghidra program session.
 *
 * <p>Close this container to release analysis and decompilation resources.
 */
public record BridgeServices(
    ProgramService programService,
    AddressService addressService,
    CommentService commentService,
    ReferenceService referenceService,
    MemoryService memoryService,
    ListingService listingService,
    FunctionService functionService,
    GlobalVariableService globalVariableService,
    AnalysisService analysisService,
    DecompilationService decompilationService,
    SymbolService symbolService,
    DataTypeService dataTypeService,
    ScriptService scriptService,
    BookmarkService bookmarkService,
    SearchService searchService,
    TransactionRunner transactionRunner,
    String programName)
    implements AutoCloseable {

  /** Backwards-compatible constructor for fixtures that predate B4. */
  public BridgeServices(
      ProgramService programService,
      AddressService addressService,
      CommentService commentService,
      ReferenceService referenceService,
      MemoryService memoryService,
      ListingService listingService,
      FunctionService functionService,
      GlobalVariableService globalVariableService,
      AnalysisService analysisService,
      DecompilationService decompilationService,
      SymbolService symbolService,
      DataTypeService dataTypeService,
      ScriptService scriptService,
      BookmarkService bookmarkService,
      TransactionRunner transactionRunner,
      String programName) {
    this(
        programService,
        addressService,
        commentService,
        referenceService,
        memoryService,
        listingService,
        functionService,
        globalVariableService,
        analysisService,
        decompilationService,
        symbolService,
        dataTypeService,
        scriptService,
        bookmarkService,
        SearchService.unsupported(),
        transactionRunner,
        programName);
  }

  /** Backwards-compatible constructor for fixtures that predate B5. */
  public BridgeServices(
      ProgramService programService,
      AddressService addressService,
      CommentService commentService,
      ReferenceService referenceService,
      MemoryService memoryService,
      ListingService listingService,
      FunctionService functionService,
      GlobalVariableService globalVariableService,
      AnalysisService analysisService,
      DecompilationService decompilationService,
      SymbolService symbolService,
      DataTypeService dataTypeService,
      ScriptService scriptService,
      TransactionRunner transactionRunner,
      String programName) {
    this(
        programService,
        addressService,
        commentService,
        referenceService,
        memoryService,
        listingService,
        functionService,
        globalVariableService,
        analysisService,
        decompilationService,
        symbolService,
        dataTypeService,
        scriptService,
        BookmarkService.unsupported(),
        SearchService.unsupported(),
        transactionRunner,
        programName);
  }

  /** Backwards-compatible constructor for fixtures that predate B10. */
  public BridgeServices(
      ProgramService programService,
      AddressService addressService,
      CommentService commentService,
      ReferenceService referenceService,
      MemoryService memoryService,
      ListingService listingService,
      FunctionService functionService,
      GlobalVariableService globalVariableService,
      AnalysisService analysisService,
      DecompilationService decompilationService,
      SymbolService symbolService,
      DataTypeService dataTypeService,
      TransactionRunner transactionRunner,
      String programName) {
    this(
        programService,
        addressService,
        commentService,
        referenceService,
        memoryService,
        listingService,
        functionService,
        globalVariableService,
        analysisService,
        decompilationService,
        symbolService,
        dataTypeService,
        ScriptService.unsupported(),
        transactionRunner,
        programName);
  }

  public BridgeServices {
    Objects.requireNonNull(programService, "programService");
    Objects.requireNonNull(addressService, "addressService");
    Objects.requireNonNull(commentService, "commentService");
    Objects.requireNonNull(referenceService, "referenceService");
    Objects.requireNonNull(memoryService, "memoryService");
    Objects.requireNonNull(listingService, "listingService");
    Objects.requireNonNull(functionService, "functionService");
    Objects.requireNonNull(globalVariableService, "globalVariableService");
    Objects.requireNonNull(analysisService, "analysisService");
    Objects.requireNonNull(decompilationService, "decompilationService");
    Objects.requireNonNull(symbolService, "symbolService");
    Objects.requireNonNull(dataTypeService, "dataTypeService");
    Objects.requireNonNull(scriptService, "scriptService");
    Objects.requireNonNull(bookmarkService, "bookmarkService");
    Objects.requireNonNull(searchService, "searchService");
    Objects.requireNonNull(transactionRunner, "transactionRunner");
    Objects.requireNonNull(programName, "programName");
  }

  @Override
  @SuppressWarnings("try")
  public void close() {
    try (decompilationService;
        analysisService) {
    }
  }
}
