# gsk -- Ghidra Swiss-army Knife

A command-line interface for [Ghidra](https://ghidra-sre.org/) that exposes its reverse engineering capabilities over HTTP. Pair it with an AI coding assistant or use it from your terminal -- either way it turns Ghidra into a scriptable, composable tool.

The project ships two pieces:

1. **Ghidra plugin** (Java) -- an HTTP server that runs inside Ghidra and exposes its analysis engine.
2. **`gsk` CLI** (Go) -- a fast, ergonomic client for that server.

## Quick start

```bash
# Clone and build everything (downloads Ghidra automatically)
git clone https://github.com/domainos-archeology/ghidra-skill.git
cd ghidra-skill
make build          # downloads Ghidra, verifies checksum, builds plugin
go install ./cmd/gsk/

# Install the plugin into Ghidra:
#   File -> Install Extensions -> + -> pick the zip from ghidra-plugin/dist/
#   Restart Ghidra. The plugin loads into the project window automatically
#   (it is part of the "Utility" plugin package) and the HTTP server starts on
#   port 8080. If it is not running, check File -> Configure -> Utility -> GhidraHTTP.

# Open a project in Ghidra, then:
gsk project list                 # every file in the project
gsk program open /bin/ls         # open a program (no CodeBrowser window needed)
gsk info                         # program metadata at a glance
gsk memorymap                    # memory layout
gsk function list                # all functions
gsk analyze 0x401000             # decompile + disassemble + xrefs
gsk rename 0x401000 main         # rename a function
gsk -p /bin/cat search read      # target a different program for one command
gsk --all search read            # run against every open program
```

The plugin lives in Ghidra's **project window**, not in a CodeBrowser. There is one server per Ghidra session, and it can operate on any program in the open project, whether or not you have it open in a CodeBrowser window.

## Building

**Prerequisites:** Go 1.25+, Java 21+. Ghidra itself is downloaded automatically.

| Command | What it does |
|---------|-------------|
| `make build` | Download Ghidra + build the plugin (first time) |
| `make plugin` | Rebuild just the plugin |
| `make gsk` | Build just the CLI, into `bin/gsk` |
| `make test` | Run Go and Java tests |
| `make clean` | Remove build artifacts |

## Configuration

`gsk` looks for a `.gsk.yaml` in the current directory:

```yaml
server: localhost:8080
program: /bin/ls        # optional: default program for every command
```

You can also pass `--server <host:port>` on any command, or set the `GHIDRA_SERVER` environment variable.

### Choosing a program

Every command targets one program. Which one is decided in this order:

1. `--program` / `-p` on the command line (a project path like `/bin/ls`, or a bare file name if it's unique in the project).
2. The `GHIDRA_PROGRAM` environment variable.
3. `program:` in `.gsk.yaml`.
4. Otherwise the server's default: the program active in a CodeBrowser window, or the only program the server has opened.

Pass `--all` to run a command against every open program instead. Output is concatenated with a `=== /path ===` header per program.

## Command reference

### Project and programs

```bash
gsk project list [folder] [--programs] [--no-recursive]   # files in the project
gsk program list                      # open programs and where they're open
gsk program open <path> [--visible]   # open a program (hidden, or shown in a CodeBrowser)
gsk program save [path]               # write changes back to the project
gsk program close <path> [--force]    # release the server's hold on a program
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

Programs opened with `gsk program open` are held open by the server and stay open until closed. Changes made through `gsk` are not saved automatically; use `gsk program save`, or save from Ghidra if the program is also open in a CodeBrowser.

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

### Orientation

```bash
gsk info                              # program name, format, language, image base, MD5, ...
gsk context                           # current cursor address + function in Ghidra
gsk memorymap                         # memory blocks with permissions (rwx) and types
```

### Functions

```bash
gsk function list                     # list all functions
gsk function get <address>            # info for one function
gsk function current                  # whichever function is selected in Ghidra
gsk function create <address> [name]  # where analysis missed one; --from <file> for a list
gsk search <query>                    # search functions by name
gsk analyze <address>                 # decompile + disassemble + xrefs in one shot
gsk decompile <address>               # C pseudocode
gsk disassemble <address>             # assembly listing
```

### Annotations

```bash
gsk rename <address> <new_name>
gsk prototype <address> "int foo(char *buf, int len)"
gsk vartype <func_addr> <var> <type>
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
gsk type list [--category CAT]        # list types
gsk type get <name>                   # detailed type info (fields, enum values, ...)
gsk type search <query>               # search by name
gsk type create <name> --kind struct --definition "int x; int y"
gsk type update <name> --definition "int x; int y; int z"
```

### Data at addresses

```bash
gsk data get <address>                # what type is applied here?
gsk data set <address> dword          # apply a type
gsk data set <address> MyStruct       # custom struct
gsk data clear <address> [length]     # clear defined data
```

### Memory

```bash
gsk read <address> [length]           # hex dump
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
gsk import list [--filter libc]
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
gsk changes --since 1700000000000     # changes after a timestamp
```

## Using with AI assistants

`gsk` was designed to be used by AI coding assistants (Claude Code, Cursor, etc.) as a tool for reverse engineering. The repo includes an `AGENTS.md` with prompts and workflows that teach an assistant how to drive Ghidra effectively. Point your assistant at a binary, and it can iteratively decompile, rename, retype, and annotate -- building up understanding function by function.

## How it works

The Ghidra plugin is an application-level plugin: it loads into Ghidra's project window and starts a lightweight HTTP server (default port 8080) inside Ghidra's JVM. Because it isn't tied to a CodeBrowser, there is exactly one server per session and it can see the whole project. Every endpoint takes an optional `program=<project path>` parameter; the server opens programs on demand (hidden, with no window) or shares the instance a CodeBrowser already has open. The server exposes ~45 endpoints that map to Ghidra's program model: functions, types, symbols, memory, the decompiler, and so on. The `gsk` CLI is a thin Go client that calls those endpoints and prints the results. Responses are plain text (tab-separated where appropriate), so they're easy to pipe, grep, and script against.

## Status

This is an early release. The core commands work and have been used daily for real reverse engineering work, but there are rough edges. If something doesn't work the way you expect, or you have ideas for commands that would be useful, please let us know.

## Contributing

We'd love your help. Here are some ways to get involved:

- **Try it out** -- install the plugin, point `gsk` at a binary, and see how it feels. First impressions are valuable.
- **File issues** -- if something breaks, is confusing, or is missing, [open an issue](https://github.com/domainos-archeology/ghidra-skill/issues). Bug reports with the Ghidra version and the command you ran are especially helpful.
- **Suggest features** -- what commands would make your RE workflow faster? What information does Ghidra expose that `gsk` doesn't?
- **Send patches** -- PRs are welcome. The codebase is straightforward: add a handler class in `GhidraHTTPServer.java`, a client method in `client.go`, and a cobra command in `cmd/gsk/cli/`.
