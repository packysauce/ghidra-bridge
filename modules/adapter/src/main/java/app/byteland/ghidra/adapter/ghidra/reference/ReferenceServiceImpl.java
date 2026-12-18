package app.byteland.ghidra.adapter.ghidra.reference;

import app.byteland.ghidra.adapter.ghidra.GhidraSession;
import app.byteland.ghidra.service.Page;
import app.byteland.ghidra.service.reference.ReferenceResource;
import app.byteland.ghidra.service.reference.ReferenceService;

public final class ReferenceServiceImpl implements ReferenceService {
  private final ReferenceListQueries listQueries;
  private final ReferenceMutations mutations;

  public ReferenceServiceImpl(GhidraSession context) {
    this.listQueries = new ReferenceListQueries(context);
    this.mutations = new ReferenceMutations(context);
  }

  @Override
  public Page<ReferenceResource> listReferences(
      String fromRaw, String toRaw, String type, String direction, int limit, String cursor) {
    return listQueries.listReferences(fromRaw, toRaw, type, direction, limit, cursor);
  }

  @Override
  public ReferenceResource createReference(
      String fromRaw,
      String toRaw,
      Integer operandIndex,
      String type,
      String sourceType,
      Boolean primary) {
    return mutations.createReference(fromRaw, toRaw, operandIndex, type, sourceType, primary);
  }

  @Override
  public boolean deleteReference(
      String fromRaw, String toRaw, Integer operandIndex, String type) {
    return mutations.deleteReference(fromRaw, toRaw, operandIndex, type);
  }
}
