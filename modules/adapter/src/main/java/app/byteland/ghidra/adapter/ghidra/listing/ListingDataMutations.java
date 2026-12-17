package app.byteland.ghidra.adapter.ghidra.listing;

import app.byteland.ghidra.adapter.ghidra.GhidraDataTypeReferences;
import app.byteland.ghidra.adapter.ghidra.GhidraSession;
import app.byteland.ghidra.adapter.ghidra.ScriptSymbolRenamer;
import app.byteland.ghidra.service.datatype.DataTypeReference;
import app.byteland.ghidra.service.listing.DataUnitResource;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.InvalidInputException;
import java.util.NoSuchElementException;

final class ListingDataMutations {
  private final GhidraSession context;

  ListingDataMutations(GhidraSession context) {
    this.context = context;
  }

  DataUnitResource createDataUnit(
      String rawAddress,
      DataTypeReference dataTypeInput,
      Integer length,
      String name,
      Boolean primary,
      boolean replaceExisting) {
    Address address = context.parseAddress(rawAddress);
    Program program = context.currentProgram();
    DataType dataType =
        GhidraDataTypeReferences.resolve(program.getDataTypeManager(), dataTypeInput);
    int dataLength = length == null ? -1 : length;
    if (length != null && length < 1) {
      throw new IllegalArgumentException("length must be a positive integer");
    }
    try {
      DataUtilities.createData(
          program,
          address,
          dataType,
          dataLength,
          replaceExisting
              ? DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA
              : DataUtilities.ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
    } catch (CodeUnitInsertionException failure) {
      throw new IllegalArgumentException(
          "unable to apply data type at " + rawAddress + ": " + failure.getMessage(), failure);
    }
    if (name != null && !name.isBlank()) {
      applyName(program, address, name, primary == null || primary);
    }
    Data data = program.getListing().getDefinedDataContaining(address);
    if (data == null) data = program.getListing().getDefinedDataAt(address);
    if (data == null) {
      throw new IllegalStateException("data type was not applied at " + rawAddress);
    }
    return ListingDescriptions.toDataItem(data, context);
  }

  void clearDataUnits(String rawAddress, String rawEndAddress, Integer length) {
    Address start = context.parseAddress(rawAddress);
    Listing listing = context.currentProgram().getListing();
    if (rawEndAddress != null) {
      Address end = context.parseAddress(rawEndAddress);
      validateRange(start, end);
      listing.clearCodeUnits(start, end, false);
      return;
    }
    if (length != null) {
      if (length < 1) throw new IllegalArgumentException("length must be a positive integer");
      Address end = start.add(length - 1);
      validateRange(start, end);
      listing.clearCodeUnits(start, end, false);
      return;
    }
    CodeUnit unit = listing.getCodeUnitContaining(start);
    if (unit == null) {
      throw new NoSuchElementException("no code unit at " + rawAddress);
    }
    listing.clearCodeUnits(unit.getMinAddress(), unit.getMaxAddress(), false);
  }

  private static void validateRange(Address start, Address end) {
    if (!start.getAddressSpace().equals(end.getAddressSpace())) {
      throw new IllegalArgumentException("start and end must be in the same address space");
    }
    if (start.compareTo(end) > 0) {
      throw new IllegalArgumentException("start must not be greater than end");
    }
  }

  private void applyName(Program program, Address address, String name, boolean makePrimary) {
    SymbolTable table = program.getSymbolTable();
    Symbol primary = table.getPrimarySymbol(address);
    try {
      if (primary != null
          && !primary.isDynamic()
          && SymbolType.LABEL.equals(primary.getSymbolType())) {
        if (!primary.getName().equals(name)) {
          ScriptSymbolRenamer.rename(context, primary, name);
          primary = table.getPrimarySymbol(address);
        }
      } else {
        Symbol existing = table.getSymbol(name, address, program.getGlobalNamespace());
        if (existing == null) {
          existing = table.createLabel(address, name, SourceType.USER_DEFINED);
        }
        primary = existing;
      }
    } catch (InvalidInputException error) {
      throw new IllegalArgumentException(
          "unable to apply data label at " + address + ": " + error.getMessage(), error);
    }
    if (makePrimary && primary != null && !primary.isPrimary() && !primary.setPrimary()) {
      throw new IllegalArgumentException("unable to make data label primary: " + name);
    }
  }
}
