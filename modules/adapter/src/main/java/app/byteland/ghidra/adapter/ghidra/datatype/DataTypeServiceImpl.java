package app.byteland.ghidra.adapter.ghidra.datatype;

import app.byteland.ghidra.adapter.ghidra.GhidraDataTypeReferences;
import app.byteland.ghidra.adapter.ghidra.GhidraSession;
import app.byteland.ghidra.service.Page;
import app.byteland.ghidra.service.datatype.DataTypeCategoryResource;
import app.byteland.ghidra.service.datatype.DataTypePatch;
import app.byteland.ghidra.service.datatype.DataTypeReference;
import app.byteland.ghidra.service.datatype.DataTypeResource;
import app.byteland.ghidra.service.datatype.DataTypeService;
import app.byteland.ghidra.service.datatype.FunctionSignature;
import ghidra.program.model.data.Category;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.Union;
import ghidra.util.InvalidNameException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.task.TaskMonitor;
import java.util.NoSuchElementException;

public final class DataTypeServiceImpl implements DataTypeService {
  private final GhidraSession context;

  public DataTypeServiceImpl(GhidraSession context) {
    this.context = context;
  }

  @Override
  public Page<DataTypeCategoryResource> listCategories(
      String categoryPath, int limit, String cursor) {
    return DataTypeQueries.listCategories(dataTypeManager(), categoryPath, limit, cursor);
  }

  @Override
  public DataTypeCategoryResource createCategory(String parentPath, String name) {
    String normalizedParent = parentPath == null || parentPath.isBlank() ? "/" : parentPath;
    Category parent = dataTypeManager().getCategory(new CategoryPath(normalizedParent));
    if (parent == null) {
      throw new NoSuchElementException("category not found: " + normalizedParent);
    }
    try {
      return describeCategory(parent.createCategory(name));
    } catch (InvalidNameException error) {
      throw new IllegalArgumentException("invalid category name: " + name, error);
    }
  }

  @Override
  public DataTypeCategoryResource renameCategory(String path, String newName) {
    Category category = requireCategory(path);
    if (category.isRoot()) {
      throw new IllegalArgumentException("cannot rename the root category");
    }
    try {
      category.setName(newName);
    } catch (DuplicateNameException | InvalidNameException error) {
      throw new IllegalArgumentException("invalid category name: " + newName, error);
    }
    return describeCategory(category);
  }

  @Override
  public boolean deleteCategory(String path) {
    Category category = requireCategory(path);
    if (category.isRoot()) {
      throw new IllegalArgumentException("cannot delete the root category");
    }
    parentOf(category).removeCategory(category.getName(), TaskMonitor.DUMMY);
    return dataTypeManager().getCategory(new CategoryPath(path)) == null;
  }

  private Category requireCategory(String path) {
    String normalized = path == null || path.isBlank() ? "/" : path;
    Category category = dataTypeManager().getCategory(new CategoryPath(normalized));
    if (category == null) {
      throw new NoSuchElementException("category not found: " + normalized);
    }
    return category;
  }

  private Category parentOf(Category category) {
    Category parent = category.getParent();
    if (parent == null) {
      throw new IllegalArgumentException("category has no parent: " + category.getCategoryPathName());
    }
    return parent;
  }

  private static DataTypeCategoryResource describeCategory(Category category) {
    return new DataTypeCategoryResource(
        category.getCategoryPath().getPath(),
        category.getName(),
        category.getCategories().length,
        category.getDataTypes().length);
  }

  @Override
  public DataTypeResource getDataType(String path) {
    return DataTypeDescriptions.detail(requireDataType(path));
  }

  @Override
  public Page<DataTypeResource> searchDataTypes(
      String query, String categoryPath, String kind, int limit, String cursor) {
    return DataTypeQueries.searchDataTypes(
        dataTypeManager(), query, categoryPath, kind, limit, cursor);
  }

  @Override
  public void createDataType(
      String categoryPath,
      DataTypeResource.Kind kind,
      String name,
      DataTypeReference baseType,
      int size,
      FunctionSignature signature) {
    DataTypeMutations.createDataType(
        dataTypeManager(),
        categoryPath,
        kind,
        name,
        baseType,
        size,
        signature,
        this::resolveDataTypeReference);
  }

  @Override
  public void patchDataType(String path, DataTypePatch patch) {
    DataType dataType = requireDataType(path);
    switch (patch) {
      case DataTypePatch.Struct structPatch -> {
        if (!(dataType instanceof Structure structure)) {
          throw new IllegalArgumentException("not a struct: " + dataType.getName());
        }
        StructMutations.edit(structure, structPatch, this::resolveDataTypeReference);
      }
      case DataTypePatch.Union unionPatch -> {
        if (!(dataType instanceof Union union)) {
          throw new IllegalArgumentException("not a union: " + dataType.getName());
        }
        UnionMutations.edit(union, unionPatch, this::resolveDataTypeReference);
      }
      case DataTypePatch.EnumPatch enumPatch -> {
        if (!(dataType instanceof ghidra.program.model.data.Enum enumType)) {
          throw new IllegalArgumentException("not an enum: " + dataType.getName());
        }
        EnumMutations.edit(enumType, enumPatch);
      }
    }
  }

  @Override
  public boolean deleteDataType(String path) {
    return dataTypeManager().remove(requireDataType(path));
  }

  private DataType requireDataType(String path) {
    DataType dataType = DataTypeResolver.resolve(dataTypeManager(), path);
    if (dataType == null) throw new NoSuchElementException("data type not found: " + path);
    return dataType;
  }

  private DataTypeManager dataTypeManager() {
    return context.currentProgram().getDataTypeManager();
  }

  private DataType resolveDataTypeReference(DataTypeReference reference) {
    return GhidraDataTypeReferences.resolve(dataTypeManager(), reference);
  }
}
