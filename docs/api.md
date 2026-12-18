# Ghidra Bridge method reference

`ApiRegistry` generates this catalog. Interface version: `0.2.0`.

| Method | Effect | Description |
|---|---|---|
| `interface.get` | `read-only` | Describe all API methods, their schemas, and their effects. |
| `session.get` | `read-only` | Get the bridge session id, status, and program name. |
| `session.shutdown` | `lifecycle` | Stop the current Ghidra Bridge session. |
| `program.get` | `read-only` | Get program data from the active program. |
| `program.save` | `mutation` | Save the active program to its project file. |
| `program_language.get` | `read-only` | Get program language data from the active program. |
| `address_space.list` | `read-only` | List address space data in the active program. |
| `address.resolve` | `read-only` | Resolve an address and report its memory block, the function that contains it, and its primary symbol. |
| `memory_block.get` | `read-only` | Get memory block data from the active program. |
| `memory_block.list` | `read-only` | List memory block data in the active program. |
| `memory_block.create` | `mutation` | Create a memory block and apply permissions/properties. |
| `memory_block.delete` | `destructive mutation` | Delete a memory block by name. |
| `memory_block.rename` | `mutation` | Rename a memory block. |
| `memory_block.update` | `mutation` | Update memory block permissions, initialized state, volatile flag or comment. |
| `memory_block.split` | `mutation` | Split a memory block at an address inside it; returns the first (original) block. |
| `memory_block.merge` | `mutation` | Join two adjacent memory blocks into one; returns the joined block. |
| `memory.read` | `read-only` | Read up to 65536 bytes at an address as hex or base64. The default length is 256 and the default encoding is hex. |
| `memory.write` | `destructive mutation` | Write hex or base64 bytes at an address. |
| `code_unit.list` | `read-only` | List each code unit in address order. Set a range or time limit if necessary. Use next_cursor to get the next page. |
| `data_unit.list` | `read-only` | List each data unit in address order. Set a range or time limit if necessary. Use next_cursor to get the next page. |
| `data_unit.create` | `mutation` | Create a data unit at an address from a data type. |
| `data_unit.clear` | `destructive mutation` | Clear data/code units at an address, a length, or an address range. |
| `code_unit.clear` | `destructive mutation` | Clear code units at an address, a length, or an address range (alias of data_unit.clear). |
| `global_variable.get` | `read-only` | Get the global variable at one address. |
| `global_variable.list` | `read-only` | List global variables in address order. Set a range or time limit if necessary. Use next_cursor to get the next page. |
| `global_variable.create` | `mutation` | Create typed data and a primary global variable label at an unused address. |
| `global_variable.patch` | `destructive mutation` | Change the name or data type of a global variable. |
| `global_variable.upsert` | `destructive mutation` | Create or replace a typed global variable. Keep unrelated code and data. |
| `global_variable.delete` | `destructive mutation` | Delete a global variable definition. Set delete_symbol to delete its primary label. |
| `instruction.get` | `read-only` | Get instruction data from the active program. |
| `instruction.list` | `read-only` | List each instruction in address order. Set a range or time limit if necessary. Use next_cursor to get the next page. |
| `instruction.assemble` | `mutation` | Assemble one instruction line at an address, patch its bytes and refresh disassembly. |
| `instruction.patch` | `destructive mutation` | Patch raw bytes at an address and refresh disassembly at the instruction boundary. |
| `flow_override.list` | `read-only` | List stored flow overrides. Select an address, function, or range. Use next_cursor to get the next page. |
| `flow_override.patch` | `destructive mutation` | Set or clear flow overrides. Select an address, function, or range. |
| `function.get` | `read-only` | Get function data from the active program. |
| `function.list` | `read-only` | List each function in address order. Set a range or time limit if necessary. Use next_cursor to get the next page. |
| `function.create` | `mutation` | Create a function at its entry. Set disassemble to decode code. |
| `function.patch` | `destructive mutation` | Change function data in the active program. |
| `function.delete` | `destructive mutation` | Delete a function. Keep instructions and data. |
| `function_parameter.create` | `mutation` | Create function parameter data in the active program. |
| `function_parameter.patch` | `destructive mutation` | Change function parameter data in the active program. |
| `function_parameter.delete` | `destructive mutation` | Delete function parameter data from the active program. |
| `function_local_variable.patch` | `destructive mutation` | Change function local variable data in the active program. |
| `function_local_variable.create` | `mutation` | Create a function local variable. Storage defaults to the next free stack slot. |
| `function_local_variable.delete` | `destructive mutation` | Delete a function local variable. |
| `function_call.list` | `read-only` | List the callers or callees of a function. The default direction is callees. |
| `analysis.get` | `read-only` | Get analysis data from the active program. |
| `analysis.start` | `mutation` | Start automatic analysis of the active program. |
| `analysis.cancel` | `lifecycle` | Request cancellation of the active analysis. Poll analysis.get until status is cancelled. |
| `analysis.list_analyzers` | `read-only` | List analyzers available for the active program with enabled/default state. |
| `analysis.set_options` | `mutation` | Update analysis options such as analyzer enablement and return the resulting options. |
| `decompilation.get` | `read-only` | Decompile the function at an entry point. Set scan.timeout_ms between 100 and 300000. The default is 30000 milliseconds; Ghidra rounds up to whole seconds. Format document returns GUI lines and cursor addresses from one decompilation. By default, only pre comments and the plate comment at the entry show. Set include_comments to show all comments and to return repeatable comments; then check comments_complete and warnings. |
| `decompilation.rename_variable` | `mutation` | Rename a decompiler high variable (including synthetic names such as iVar1 or uStack_10) and write the name back to Ghidra. Set timeout_ms between 100 and 300000 if needed. |
| `symbol.demangle` | `mutation` | Apply native C++ names to primary symbols. Keep other names and current types. |
| `symbol.get` | `read-only` | Get symbol data from the active program. |
| `symbol.list` | `read-only` | List each symbol in address order. Set a range or time limit if necessary. Use next_cursor to get the next page. |
| `symbol.create` | `mutation` | Create a label, class, namespace, or function symbol at an address. |
| `symbol.delete` | `destructive mutation` | Delete a symbol by id. Use function.delete for function symbols. |
| `symbol.patch` | `destructive mutation` | Change symbol data in the active program. |
| `namespace.list` | `read-only` | List namespaces and classes. Filter by parent_path or name query. |
| `namespace.create` | `mutation` | Create a namespace under parent_path (default /). |
| `namespace.delete` | `destructive mutation` | Delete a non-global namespace by path. |
| `reference.list` | `read-only` | List references from or to an address. Set filter.direction. |
| `reference.create` | `mutation` | Create a user-defined memory reference from one address to another. |
| `reference.delete` | `destructive mutation` | Delete a reference matching from/to/operand/type. Returns deleted=false when absent. |
| `comment.get` | `read-only` | Get comment data from the active program. |
| `comment.list` | `read-only` | List each comment in address order. Set a range or time limit if necessary. Use next_cursor to get the next page. |
| `comment.create` | `mutation` | Create comment data in the active program. |
| `comment.patch` | `destructive mutation` | Change comment data in the active program. |
| `comment.upsert` | `destructive mutation` | Create or replace comment data in the active program. |
| `comment.delete` | `destructive mutation` | Delete comment data from the active program. |
| `data_type.apply` | `destructive mutation` | Apply a data type at an address, replacing conflicting data and optionally naming it. |
| `data_type_category.list` | `read-only` | List data type category data in the active program. |
| `data_type_category.create` | `mutation` | Create a data type category under a parent category path (default root). |
| `data_type_category.rename` | `mutation` | Rename a data type category. |
| `data_type_category.delete` | `destructive mutation` | Delete a data type category and its contents. |
| `data_type.get` | `read-only` | Get data type data from the active program. |
| `data_type.list` | `read-only` | List data type data in the active program. |
| `data_type.create` | `mutation` | Create data type data in the active program. |
| `data_type.patch` | `destructive mutation` | Change data type data in the active program. |
| `data_type.upsert` | `destructive mutation` | Create or replace data type data in the active program. |
| `data_type.delete` | `destructive mutation` | Delete data type data from the active program. |
| `script.list` | `read-only` | List Ghidra scripts in enabled script directories. Filter by directory or query. |
| `script.directories` | `read-only` | List enabled Ghidra script source directories. |
| `script.read` | `read-only` | Read a script's metadata and UTF-8 source text. |
| `script.run_async` | `mutation` | Start a script asynchronously with optional arguments. Poll with script.get_run. |
| `script.get_run` | `read-only` | Get one script run's status, output, error and exit code. |
| `script.cancel` | `destructive mutation` | Request cancellation of a running script and return its run snapshot. |
| `bookmark.list` | `read-only` | List Ghidra bookmarks sorted by address, type, and category. Filter by address, type, or category. |
| `bookmark.upsert` | `mutation` | Create or replace a bookmark at an address, type, and category. |
| `bookmark.delete` | `destructive mutation` | Delete a bookmark by address, type, and category. Returns deleted=false when absent. |
| `search.text` | `read-only` | Search listing text, comments, symbols, and strings with a literal or regex query. |
| `search.instructions` | `read-only` | Search disassembled instructions with a literal or regex query. |
| `search.memory` | `read-only` | Search initialized memory for a literal byte/string pattern or regex. |
| `transaction.begin` | `mutation` | Begin an explicit transaction that spans bridge requests. Mutating methods nest inside it until commit or abort. |
| `transaction.commit` | `mutation` | Commit the active explicit transaction and return the change ids it made. |
| `transaction.abort` | `destructive mutation` | Abort the active explicit transaction, rolling back its changes and returning their change ids. |
| `batch.execute` | `destructive mutation` | Check a batch. Run its items in order. Use per_item to keep item errors. Use all_or_none to revert the batch after an error. |

Use the input schema for each method. The bridge rejects unknown fields and type conversions.
