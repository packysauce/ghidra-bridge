package app.byteland.ghidra.adapter.ghidra.function;

import app.byteland.ghidra.adapter.ghidra.GhidraSession;
import app.byteland.ghidra.service.datatype.DataTypeReference;
import app.byteland.ghidra.service.function.VariableStorageReference;
import ghidra.app.cmd.function.SetVariableDataTypeCmd;
import ghidra.app.cmd.function.SetVariableNameCmd;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.LocalVariableImpl;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import java.util.Arrays;

final class FunctionLocalVariableMutations {
  private FunctionLocalVariableMutations() {}

  static void createLocalVariable(
      GhidraSession context,
      Function function,
      String name,
      DataTypeReference dataTypeInput,
      VariableStorageReference storageInput,
      FunctionMutations.ParameterDataTypeResolver dataTypeResolver) {
    if (name == null || name.isBlank()) {
      throw new IllegalArgumentException("local variable name must not be blank");
    }
    DataType dataType =
        FunctionMutationSupport.requireParameterDataType(dataTypeResolver, dataTypeInput);
    if (FunctionStorageSupport.isVoid(dataType)) {
      throw new IllegalArgumentException("local variable data type must not be void");
    }
    for (Variable existing : function.getLocalVariables()) {
      if (existing.getName().equals(name)) {
        throw new IllegalArgumentException("local variable already exists: " + name);
      }
    }
    Variable created;
    try {
      if (storageInput == null) {
        created =
            new LocalVariableImpl(
                name,
                dataType,
                nextStackOffset(function, dataType),
                context.currentProgram(),
                SourceType.USER_DEFINED);
      } else {
        FunctionStorageSupport.ParsedStorage parsed =
            FunctionStorageSupport.parseExplicit(
                context.currentProgram(), storageInput, dataType, "storage");
        FunctionStorageSupport.requireCompatible(dataType, parsed.storage(), "storage");
        created =
            new LocalVariableImpl(
                name,
                0,
                dataType,
                parsed.storage(),
                false,
                context.currentProgram(),
                SourceType.USER_DEFINED);
      }
      function.addLocalVariable(created, SourceType.USER_DEFINED);
    } catch (DuplicateNameException error) {
      throw new IllegalArgumentException("local variable already exists: " + name, error);
    } catch (InvalidInputException error) {
      throw new IllegalArgumentException(
          "unable to create local variable: " + error.getMessage(), error);
    }
    FunctionVariableMutationSupport.requireLocalVariable(function, created.getName());
  }

  static void deleteLocalVariable(GhidraSession context, Function function, String name) {
    Variable variable = FunctionVariableMutationSupport.requireLocalVariable(function, name);
    function.removeVariable(variable);
    boolean stillPresent =
        Arrays.stream(function.getLocalVariables()).anyMatch(item -> item.getName().equals(name));
    if (stillPresent) {
      throw new IllegalArgumentException("unable to delete local variable: " + name);
    }
  }

  static void patchLocalVariable(
      GhidraSession context,
      Function function,
      String variableName,
      String newName,
      DataTypeReference newDataType,
      FunctionMutations.ParameterDataTypeResolver dataTypeResolver) {
    Variable variable =
        FunctionVariableMutationSupport.requireLocalVariable(function, variableName);
    if (newName != null && !newName.isBlank()) {
      String oldName = variable.getName();
      if (!oldName.equals(newName)) {
        context.runCommand(
            new SetVariableNameCmd(variable, newName, SourceType.USER_DEFINED),
            "unable to rename variable");
        variable = FunctionVariableMutationSupport.requireLocalVariable(function, newName);
      }
    }

    if (newDataType != null) {
      DataType dt = FunctionMutationSupport.requireDataType(dataTypeResolver, newDataType);
      String oldType = String.valueOf(variable.getDataType());
      if (!oldType.equals(dt.getName())) {
        context.runCommand(
            new SetVariableDataTypeCmd(variable, dt, SourceType.USER_DEFINED),
            "failed to set variable type");
        FunctionVariableMutationSupport.requireLocalVariable(function, variable.getName());
      }
    }
  }

  private static int nextStackOffset(Function function, DataType dataType) {
    int length = Math.max(1, dataType.getLength());
    int lowest = 0;
    for (Variable variable : function.getLocalVariables()) {
      if (!variable.hasStackStorage()) continue;
      lowest = Math.min(lowest, variable.getStackOffset());
    }
    return lowest - length;
  }
}
