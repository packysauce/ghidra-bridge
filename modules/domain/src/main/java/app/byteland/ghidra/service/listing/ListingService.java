package app.byteland.ghidra.service.listing;

import app.byteland.ghidra.service.AddressScanOptions;
import app.byteland.ghidra.service.ByteSequence;
import app.byteland.ghidra.service.Page;
import app.byteland.ghidra.service.datatype.DataTypeReference;
import java.util.List;

/**
 * Inspects and modifies code units, instructions, and flow overrides.
 */
public interface ListingService {
  /**
   * Returns one page of code units.
   */
  Page<CodeUnitResource> listCodeUnits(
      AddressScanOptions scan, int limit, String kind, String cursor);

  /**
   * Returns one page of instructions.
   */
  Page<InstructionResource> listInstructions(AddressScanOptions scan, int limit, String cursor);

  /**
   * Returns the metadata for one instruction by address.
   */
  InstructionResource getInstruction(String rawAddress);

  /**
   * Returns one page of defined data units.
   */
  Page<DataUnitResource> listDataUnits(AddressScanOptions scan, int limit, String cursor);

  /**
   * Returns instructions that have active flow overrides.
   */
  Page<InstructionResource> getFlowOverrides(
      FlowOverrideScope scope,
      List<FlowOverrideValue> flowOverrides,
      AddressScanOptions scan,
      int limit,
      String cursor);

  /**
   * Sets or clears instruction flow overrides.
   */
  void setFlowOverrides(
      FlowOverrideScope scope,
      List<FlowOverrideValue> expectedFlowOverrides,
      FlowOverrideValue flowOverride);

  /**
   * Applies a data type at an address, optionally naming/primary-labeling it.
   * When replaceExisting is true, conflicting defined data is cleared.
   */
  DataUnitResource createDataUnit(
      String rawAddress,
      DataTypeReference dataType,
      Integer length,
      String name,
      Boolean primary,
      boolean replaceExisting);

  /**
   * Clears code units at an address (or a range). A null end clears the whole code unit at
   * rawAddress unless length selects a bounded range.
   */
  void clearDataUnits(String rawAddress, String rawEndAddress, Integer length);

  /** Assembles one instruction line at an address, patches bytes and re-disassembles. */
  InstructionResource assembleInstruction(String rawAddress, String assembly);

  /** Patches raw bytes at an address and re-disassembles the code unit. */
  InstructionResource patchInstruction(String rawAddress, ByteSequence bytes);
}
