package app.byteland.ghidra.adapter.ghidra.decompilation;

import app.byteland.ghidra.adapter.ghidra.AddressUtil;
import app.byteland.ghidra.adapter.ghidra.GhidraSession;
import app.byteland.ghidra.service.decompilation.DecompilationResource;
import app.byteland.ghidra.service.decompilation.DecompilationService;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.ClangTokenGroup;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import java.lang.ref.WeakReference;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.WeakHashMap;

public final class DecompilationServiceImpl implements DecompilationService {
  private final GhidraSession context;
  private final LeasePool<DecompInterface> decompilerPool;
  private final Map<DecompInterface, Boolean> commentModes =
      Collections.synchronizedMap(new WeakHashMap<>());
  private final Map<DecompInterface, CacheState> cacheStates =
      Collections.synchronizedMap(new WeakHashMap<>());

  public DecompilationServiceImpl(GhidraSession context) {
    this(
        Objects.requireNonNull(context, "context"),
        DecompilerPoolFactory.create(context.currentProgram()));
  }

  DecompilationServiceImpl(GhidraSession context, LeasePool<DecompInterface> decompilerPool) {
    this.context = Objects.requireNonNull(context, "context");
    this.decompilerPool = Objects.requireNonNull(decompilerPool, "decompilerPool");
  }

  @Override
  public DecompilationResource decompileFunction(
      String rawAddress, DecompilationResource.Format format, Integer timeoutMs,
      boolean includeComments) {
    int timeout = timeoutMs == null ? DEFAULT_TIMEOUT_MS : timeoutMs;
    if (timeout < MIN_TIMEOUT_MS || timeout > MAX_TIMEOUT_MS) {
      throw new IllegalArgumentException(
          "timeoutMs must be in " + MIN_TIMEOUT_MS + ".." + MAX_TIMEOUT_MS);
    }
    Function function = context.script().getFunctionAt(context.parseAddress(rawAddress));
    if (function == null) {
      throw new NoSuchElementException("function not found");
    }
    return decompile(function, timeout, format, includeComments);
  }

  @Override
  public RenamedVariable renameVariable(
      String rawAddress, String name, String newName, Integer timeoutMs) {
    int timeout = timeoutMs == null ? DEFAULT_TIMEOUT_MS : timeoutMs;
    if (timeout < MIN_TIMEOUT_MS || timeout > MAX_TIMEOUT_MS) {
      throw new IllegalArgumentException(
          "timeoutMs must be in " + MIN_TIMEOUT_MS + ".." + MAX_TIMEOUT_MS);
    }
    if (name == null || name.isBlank()) {
      throw new IllegalArgumentException("name must not be blank");
    }
    if (newName == null || newName.isBlank()) {
      throw new IllegalArgumentException("new_name must not be blank");
    }
    Function function = context.script().getFunctionAt(context.parseAddress(rawAddress));
    if (function == null) {
      throw new NoSuchElementException("function not found");
    }
    try (LeasePool.Lease<DecompInterface> lease = decompilerPool.acquire()) {
      DecompInterface decompiler = lease.value();
      applyCommentMode(decompiler, true);
      flushCacheIfNeeded(decompiler, function.getProgram());
      DecompileResults results =
          decompiler.decompileFunction(function, GhidraTimeout.secondsForMilliseconds(timeout), null);
      HighFunction highFunction = results == null ? null : results.getHighFunction();
      if (highFunction == null) {
        throw new IllegalStateException("decompilation produced no high function");
      }
      HighSymbol symbol = findHighSymbol(highFunction, name);
      if (symbol == null) {
        throw new NoSuchElementException("high variable not found: " + name);
      }
      try {
        HighFunctionDBUtil.updateDBVariable(
            symbol, newName, symbol.getDataType(), SourceType.USER_DEFINED);
      } catch (InvalidInputException | DuplicateNameException error) {
        throw new IllegalArgumentException(
            "unable to rename high variable: " + error.getMessage(), error);
      }
      return new RenamedVariable(
          AddressUtil.canonicalAddress(function.getEntryPoint()), newName);
    }
  }

  private static HighSymbol findHighSymbol(HighFunction highFunction, String name) {
    if (highFunction.getLocalSymbolMap() != null) {
      Map<String, HighSymbol> map = highFunction.getLocalSymbolMap().getNameToSymbolMap();
      HighSymbol symbol = map == null ? null : map.get(name);
      if (symbol != null) return symbol;
      java.util.Iterator<HighSymbol> locals = highFunction.getLocalSymbolMap().getSymbols();
      while (locals != null && locals.hasNext()) {
        HighSymbol candidate = locals.next();
        if (name.equals(candidate.getName())) return candidate;
      }
    }
    if (highFunction.getGlobalSymbolMap() != null) {
      java.util.Iterator<HighSymbol> globals = highFunction.getGlobalSymbolMap().getSymbols();
      while (globals != null && globals.hasNext()) {
        HighSymbol candidate = globals.next();
        if (name.equals(candidate.getName())) return candidate;
      }
    }
    return null;
  }

  @Override
  public void close() {
    if (decompilerPool != null) {
      decompilerPool.close();
    }
  }

  private DecompilationResource decompile(
      Function function, int timeoutMs, DecompilationResource.Format format,
      boolean includeComments) {
    try (LeasePool.Lease<DecompInterface> lease = decompilerPool.acquire()) {
      long startedAt = System.nanoTime();
      int timeoutSeconds = GhidraTimeout.secondsForMilliseconds(timeoutMs);
      DecompInterface decompiler = lease.value();
      applyCommentMode(decompiler, includeComments);
      // The native process keeps program data. Clear it when program modifications occur.
      flushCacheIfNeeded(decompiler, function.getProgram());
      DecompileResults results = decompiler.decompileFunction(function, timeoutSeconds, null);
      boolean completed = results.decompileCompleted();
      List<String> warnings = new ArrayList<>();
      if (!completed && results.getErrorMessage() != null && !results.getErrorMessage().isBlank()) {
        warnings.add(results.getErrorMessage());
      }
      DecompilationResource.Format effectiveFormat =
          format == null ? DecompilationResource.Format.TEXT : format;
      ClangTokenGroup markup = results.getCCodeMarkup();
      String code = effectiveFormat == DecompilationResource.Format.TEXT
          ? GuiDocument.renderText(function, results)
          : null;
      List<DecompilationResource.Token> tokens =
          effectiveFormat == DecompilationResource.Format.TOKENS ? renderTokens(markup) : null;
      List<DecompilationResource.Line> lines = null;
      if (effectiveFormat == DecompilationResource.Format.DOCUMENT) {
        GuiDocument document = GuiDocument.render(function, markup);
        code = document.code();
        lines = document.lines();
      }
      FunctionComments comments = includeComments
          ? FunctionComments.read(function, startedAt, timeoutMs, completed, warnings)
          : null;
      return new DecompilationResource(
          AddressUtil.canonicalAddress(function.getEntryPoint()),
          function.getName(), effectiveFormat, completed,
          (System.nanoTime() - startedAt) / 1_000_000L,
          code, tokens, lines,
          comments == null ? null : comments.items(),
          comments == null ? null : comments.complete(), warnings);
    }
  }

  private List<DecompilationResource.Token> renderTokens(ClangTokenGroup markup) {
    if (markup == null) return List.of();
    List<DecompilationResource.Token> tokens = new ArrayList<>();
    java.util.Iterator<ClangToken> iterator = markup.tokenIterator(true);
    while (iterator.hasNext()) {
      ClangToken token = iterator.next();
      tokens.add(
          new DecompilationResource.Token(
              tokenKind(token),
              token.getText() == null ? "" : token.getText(),
              token.getMinAddress() == null
                  ? null
                  : AddressUtil.canonicalAddress(token.getMinAddress())));
    }
    return List.copyOf(tokens);
  }

  /** Sends display options only when the comment mode of the pooled decompiler changes. */
  private void applyCommentMode(DecompInterface decompiler, boolean includeComments) {
    if (Boolean.valueOf(includeComments).equals(commentModes.get(decompiler))) return;
    commentModes.remove(decompiler);
    if (!decompiler.setOptions(DecompilerPoolFactory.options(includeComments))) {
      throw new IllegalStateException("unable to set decompiler display options");
    }
    commentModes.put(decompiler, includeComments);
  }

  /** Flushes the native cache only when the program or its modification number changes. */
  private void flushCacheIfNeeded(DecompInterface decompiler, Program program) {
    Program target = program != null ? program : context.currentProgramOrNull();
    if (target == null) {
      cacheStates.put(decompiler, CacheState.dirtyWithoutProgram());
      decompiler.flushCache();
      return;
    }
    long modificationNumber = target.getModificationNumber();
    CacheState state = cacheStates.get(decompiler);
    if (state == null) {
      Program openedProgram = decompiler.getProgram();
      if (openedProgram == null || openedProgram == target) {
        cacheStates.put(decompiler, CacheState.clean(target, modificationNumber));
        return;
      }
    } else if (state.isCleanFor(target, modificationNumber)) {
      return;
    }
    cacheStates.put(
        decompiler, state == null ? CacheState.dirtyWithoutProgram() : state.markDirty());
    if (decompiler.flushCache() >= 0) {
      cacheStates.put(decompiler, CacheState.clean(target, modificationNumber));
    }
  }

  private record CacheState(
      WeakReference<Program> program, long modificationNumber, boolean dirty) {
    private static final WeakReference<Program> NO_PROGRAM = new WeakReference<>(null);

    static CacheState clean(Program program, long modificationNumber) {
      return new CacheState(new WeakReference<>(program), modificationNumber, false);
    }

    static CacheState dirtyWithoutProgram() {
      return new CacheState(NO_PROGRAM, 0L, true);
    }

    CacheState markDirty() {
      return dirty ? this : new CacheState(program, modificationNumber, true);
    }

    boolean isCleanFor(Program candidate, long candidateModificationNumber) {
      return !dirty
          && program.refersTo(candidate)
          && modificationNumber == candidateModificationNumber;
    }
  }

  static DecompilationResource.Token.Kind tokenKind(ClangToken token) {
    return switch (token.getSyntaxType()) {
      case ClangToken.KEYWORD_COLOR -> DecompilationResource.Token.Kind.KEYWORD;
      case ClangToken.COMMENT_COLOR -> DecompilationResource.Token.Kind.COMMENT;
      case ClangToken.TYPE_COLOR -> DecompilationResource.Token.Kind.TYPE;
      case ClangToken.FUNCTION_COLOR -> DecompilationResource.Token.Kind.FUNCTION;
      case ClangToken.VARIABLE_COLOR -> DecompilationResource.Token.Kind.VARIABLE;
      case ClangToken.CONST_COLOR -> DecompilationResource.Token.Kind.CONSTANT;
      case ClangToken.PARAMETER_COLOR -> DecompilationResource.Token.Kind.PARAMETER;
      case ClangToken.GLOBAL_COLOR -> DecompilationResource.Token.Kind.GLOBAL;
      case ClangToken.ERROR_COLOR -> DecompilationResource.Token.Kind.ERROR;
      case ClangToken.SPECIAL_COLOR -> DecompilationResource.Token.Kind.SPECIAL;
      default -> DecompilationResource.Token.Kind.DEFAULT;
    };
  }
}
