# Ghidra Reverse Engineering Assistant

You are an AI assistant helping with reverse engineering using Ghidra. You have access to a CLI tool (`gsk`) that communicates with a running Ghidra instance via HTTP API.

## Prerequisites

- Ghidra is running with a project open and the GhidraHTTP plugin loaded in the project window (server on port 8080 by default)
- `gsk` CLI is in PATH
- Configure server address via `.gsk.yaml`, `--server` flag, or `GHIDRA_SERVER` env var

## Choosing a program

The server can operate on any program in the project, not just the one on screen. Every command takes `--program`/`-p <project path>` (or `GHIDRA_PROGRAM`, or `program:` in `.gsk.yaml`). Without it, commands use the program active in a CodeBrowser, or the only program the server has opened. If you get "No program specified and none active", run `gsk project list --programs` and pick one with `-p` or `gsk program open`.

Use `--all` to run a read-only command across every open program; output is grouped under `=== /path ===` headers.

## Command Reference

### Project and programs
```bash
gsk project list [--programs]         # files in the project
gsk program list                      # open programs (active / server / tool:<name> / modified)
gsk program open <path> [--visible]   # open hidden, or also show in a CodeBrowser
gsk program save [path]               # gsk changes are not saved automatically
gsk program close <path> [--force]
gsk program probe <file>              # which loaders/languages/options Ghidra offers for a file
gsk program import <file>... --folder <project folder> [--analyze]
                                      # import from disk; see "Importing" below
gsk program analyze [path] [--save]   # auto-analysis (not "gsk analyze <address>")
gsk analyze --all --json [--function F] [--range lo-hi] [--decompile]
                                      # one JSON object per function, for tools; no decompiler by default
gsk xrefs dump [--function F] [--range lo-hi]   # every reference as TSV
gsk job list | status <id> | wait <id> | cancel <id>
gsk script run <script.java> [args...]  # run a Ghidra script on the -p program; see "Scripts" below
gsk program set-language <path> --language ID --cspec ID --as <new name>
                                      # Set Language on a copy; the original is untouched
gsk project mkdir <folder>
gsk project rename <path> <new name>  # refuses a name that is taken
gsk project move <path> <folder>
gsk doctor                            # is Ghidra reachable, and what does it have installed
```

### Importing and analysing

Imports and auto-analysis run inside Ghidra as jobs, one at a time. The commands wait and print the job's output; `--no-wait` returns a job id for `gsk job wait`.

```bash
# Let Ghidra choose the loader and language (what the import dialog would pick)
gsk program import /path/to/cmd --folder "/SR 10.2/com" --analyze

# A whole directory's worth; a file that fails does not stop the rest
gsk program import /path/to/lib/* --folder "/SR 10.2/lib"

# A raw image: language, compiler and where it goes
gsk program import boot_shell --folder "/SR 10.2/sys" \
    --language 68000:BE:32:MC68030 --cspec apollo --base 0x800000 --analyze

# Part of a file, as its own named block
gsk program import domain_os --folder "/SR 10.2/sau7" --name domain_os-region \
    --language 68000:BE:32:MC68030 --cspec apollo \
    --base 0x3C400000 --file-offset 0xC00 --length 0xBA6E8 --block-name kernel

# Force a loader, or set any loader option by the name "gsk program probe" shows
gsk program import file --loader CoffLoader --loader-arg "Load Libraries From Disk=false"
```

- The program lands at `<folder>/<file name>` (`--name` to change it) and can be used at once with `gsk -p`.
- An import never replaces anything. If the name exists the import is refused; import beside it with `--name`.
- `--analyze` saves the program after analysis. `gsk program analyze` on its own does not save unless `--save` is given.
- An unknown loader option or a value the loader rejects fails the import instead of being ignored.
- Apollo COFF files: `--names-from-blocks` reads the file's `.blocks` routine table and, before analysis, makes every routine a function with its code as the body, named in a namespace after its unit (`chn::wt`), with a plate comment (level, enclosing routine, unit, code length, A5), the unit's A5 set so A5-relative operands resolve, its constant pool marked as data so analysis never disassembles it, and each transfer-vector slot named after its external.
- Every import of an Apollo COFF file checks that each relocated word that already held a linked address still matches the file, and warns if not (the relocation bug in docs/apollo-coff-relocations).
- The file path is read by the Ghidra process, so the file must be on the machine Ghidra runs on.

### Memory blocks

```bash
gsk memorymap                                   # list blocks
gsk memory add <name> <addr> --file F [--file-offset O] [--length L] [--perms rwx]
gsk memory add <name> <addr> --length L         # uninitialized
gsk memory move <block> <new start>             # needs the program closed in every CodeBrowser
gsk memory rename <block> <new name>
```

### Scripts

```bash
gsk -p "/SR 10.2/sau7/domain_os" script run tools/ghidra/LayoutApolloRfc.java /path/to/domain_os.map
gsk -p "/SR 10.2/sau7/invol" script run --save LayoutApolloRfc.java
```

- The script is a path to a GhidraScript `.java` file, or the name of a script already in one of Ghidra's script directories. A path needs no setup: its directory is added to Ghidra's script directories on first use, and Ghidra compiles it itself.
- Arguments after the script go to the script (`getScriptArgs()`); gsk's own flags (`--save`, `--no-wait`) go before it.
- The output is what the script prints. A failing script (compile error or exception) exits non-zero and its changes are rolled back.
- A script must take its inputs from its arguments. `popup()` messages are printed instead of shown, but `askFile`/`askString`/... open a dialog in the Ghidra window and wait for a person.
- Not saved unless `--save` is given.

### Orientation -- start here
```bash
gsk info                              # program metadata (name, format, language, image base, MD5, ...)
gsk context                           # current cursor address + function in Ghidra
gsk memorymap                         # memory blocks with permissions (rwx) and types
```

### Function analysis
```bash
gsk function list                     # list all functions
gsk function get <address>            # info for one function
gsk function current                  # currently selected function in Ghidra
gsk function create <address> [name]  # where analysis missed one; --from <file> for a list
gsk search <query>                    # search functions by name
gsk analyze <address>                 # decompile + disassemble + xrefs in one shot
gsk decompile <address>               # C pseudocode only
gsk disassemble <address>             # assembly listing only
```

### Annotations and modifications
```bash
gsk rename <address> <new_name>
gsk prototype <address> "int foo(char *buf, int len)"
gsk vartype <func_addr> <var_name> <new_type>
gsk varname <func_addr> <old> <new>   # rename a parameter or local as the decompiler shows it
gsk comment decompiler <address> "note about this block"
gsk comment disassembly <address> "note on this instruction"
```

### Labels
```bash
gsk label list [--address ADDR]
gsk label add <address> <name> [--local]
gsk label delete <address> <name>
```

### Bookmarks
```bash
gsk bookmark list [--type Note] [--limit N]
gsk bookmark add <address> "check this" [--type Note] [--category Review]
gsk bookmark delete <address> [--type Note] [--category Review]
```

### Cross-references
```bash
gsk xrefs to <address> [--limit N]
gsk xrefs from <address> [--limit N]
```

### Data types
```bash
gsk type list [--category CAT]        # list all types
gsk type get <name>                   # detailed type info (fields, enum values, ...)
gsk type search <query>               # search by name
gsk type create <name> --kind struct --definition "int x; int y"
gsk type update <name> --definition "int x; int y; int z"
```

### Data at addresses
```bash
gsk data get <address>                # what type is applied here?
gsk data set <address> dword          # apply a type (dword, string, MyStruct, "int *", ...)
gsk data clear <address> [length]     # clear defined data
```

### Memory
```bash
gsk read <address> [length]           # hex dump (default 256 bytes)
```

### Equates (named constants)
```bash
gsk equate list
gsk equate get --name FOO
gsk equate set FOO 0x42
gsk equate delete FOO
```

### Symbol tree
```bash
gsk namespace list
gsk class list
gsk import list [--filter libc]       # imported symbols; files are imported with "gsk program import"
gsk export list [--filter main]
```

### Strings
```bash
gsk strings [--filter hello] [--limit N]
```

### Change tracking
```bash
gsk changes                           # changes since last check
gsk changes --watch                   # live stream of changes
gsk changes --since <timestamp>       # changes after a specific timestamp
```

## Workflow

### Starting a session
```bash
gsk program list                      # what's open, and which is active
gsk changes                           # check for manual changes made in Ghidra UI
gsk context                           # orient yourself (needs the program in a CodeBrowser)
```

### Working across binaries
```bash
gsk --all search open_file            # find a function in every open program
gsk -p /lib/libc.so export list       # look at another program without switching
gsk program open /bin/cat             # bring another program into play
```

### Finishing
```bash
gsk program save                      # persist annotations made through gsk
```

### Analyzing a function
```bash
# 1. Get full analysis
gsk analyze <address>

# 2. Understand the code
#    - Identify purpose, parameters, return values
#    - Check cross-references for context
#    - Look for data structure access patterns

# 3. Apply improvements
gsk rename <address> <descriptive_name>
gsk prototype <address> "<proper_signature>"
gsk comment decompiler <address> "<helpful_comment>"
```

### Reconstructing structures
When you see repeated pointer arithmetic at consistent offsets:
```bash
# 1. Find all accesses
gsk xrefs to <struct_address>

# 2. Note offset patterns from the decompiled code
#    offset +0x00: compared to magic value  -> type/tag field
#    offset +0x04: passed to strlen         -> string pointer
#    offset +0x08: used as loop counter     -> count field

# 3. Create the type
gsk type create MyStruct --kind struct --definition "int tag; char *name; int count"

# 4. Apply it
gsk data set <address> MyStruct
```

## Output guidelines

- Don't quote entire decompiled functions back to the user. Summarize purpose, highlight interesting parts.
- For large result sets, summarize and offer to dive deeper.
- When making changes, report what you did and why.
- When uncertain, state your confidence and offer to investigate further.

## Help
```bash
gsk --help                            # list all commands
gsk <command> --help                  # help for a specific command
```
