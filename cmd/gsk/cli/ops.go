package cli

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
)

// postProgram posts to an endpoint that acts on the targeted program and
// returns an error for an HTTP error status.
func (c *GhidraClient) postProgram(endpoint string, data url.Values) ([]byte, error) {
	if c.program != "" {
		data.Set("program", c.program)
	}
	return c.call(http.MethodPost, endpoint, data)
}

// CreateFunction creates a function at an address, optionally named.
func (c *GhidraClient) CreateFunction(address, name string) ([]byte, error) {
	data := url.Values{}
	data.Set("address", address)
	if name != "" {
		data.Set("name", name)
	}
	return c.postProgram("/create_function", data)
}

// CreateFunctions creates functions from lines of "address [name]".
func (c *GhidraClient) CreateFunctions(entries string) ([]byte, error) {
	data := url.Values{}
	data.Set("entries", entries)
	return c.postProgram("/create_function", data)
}

// BlockOptions describes a memory block to add.
type BlockOptions struct {
	Name, Address string
	File          string // absolute path; empty for an uninitialized block
	FileOffset    string
	Length        string
	Perms         string
}

// AddMemoryBlock adds a memory block to the targeted program.
func (c *GhidraClient) AddMemoryBlock(o BlockOptions) ([]byte, error) {
	data := url.Values{}
	data.Set("name", o.Name)
	data.Set("address", o.Address)
	for key, value := range map[string]string{
		"file": o.File, "file_offset": o.FileOffset, "length": o.Length, "perms": o.Perms,
	} {
		if value != "" {
			data.Set(key, value)
		}
	}
	return c.postProgram("/memory_add_block", data)
}

// MoveMemoryBlock moves a block (by name, or an address inside it) to a new start.
func (c *GhidraClient) MoveMemoryBlock(block, address string) ([]byte, error) {
	data := url.Values{}
	data.Set("block", block)
	data.Set("address", address)
	return c.postProgram("/memory_move_block", data)
}

// RenameMemoryBlock renames a block.
func (c *GhidraClient) RenameMemoryBlock(block, name string) ([]byte, error) {
	data := url.Values{}
	data.Set("block", block)
	data.Set("name", name)
	return c.postProgram("/memory_rename_block", data)
}

// SetLanguage starts a job that copies a program to newName beside it and
// changes the copy's language and compiler spec.
func (c *GhidraClient) SetLanguage(program, language, cspec, newName string) ([]byte, error) {
	data := url.Values{}
	data.Set("program", program)
	data.Set("language", language)
	data.Set("cspec", cspec)
	data.Set("as", newName)
	return c.call(http.MethodPost, "/set_language", data)
}

// ProjectMkdir creates a project folder and any missing parents.
func (c *GhidraClient) ProjectMkdir(folder string) ([]byte, error) {
	data := url.Values{}
	data.Set("folder", folder)
	return c.call(http.MethodPost, "/project_mkdir", data)
}

// ProjectRename renames a project file in place.
func (c *GhidraClient) ProjectRename(path, name string) ([]byte, error) {
	data := url.Values{}
	data.Set("path", path)
	data.Set("name", name)
	return c.call(http.MethodPost, "/project_rename", data)
}

// ProjectMove moves a project file to another folder.
func (c *GhidraClient) ProjectMove(path, folder string) ([]byte, error) {
	data := url.Values{}
	data.Set("path", path)
	data.Set("folder", folder)
	return c.call(http.MethodPost, "/project_move", data)
}

// RenameVariable renames a parameter or local variable of a function.
func (c *GhidraClient) RenameVariable(function, oldName, newName string) ([]byte, error) {
	data := url.Values{}
	data.Set("function_address", function)
	data.Set("old_name", oldName)
	data.Set("new_name", newName)
	return c.postProgram("/rename_variable", data)
}

// ServerInfo returns what the Ghidra behind the server is and has installed.
func (c *GhidraClient) ServerInfo() ([]byte, error) {
	return c.call(http.MethodGet, "/server_info", nil)
}

// printOrFail prints a reply, or the error and exits 1.
func printOrFail(body []byte, err error) {
	if err != nil {
		fail(err)
	}
	fmt.Print(string(body))
}

var functionCreateCmd = &cobra.Command{
	Use:   "create <address> [name]",
	Short: "Create a function where analysis did not",
	Long: `Create a function at an address, disassembling first if the bytes there are
not yet code. With a name the function gets it; an address that already is
a function is left alone (and renamed if a different name is given).

--from reads a list instead: one "address [name]" per line, "#" comments
and blank lines ignored, "-" for standard input. Every line is tried; the
exit status is 1 if any failed.

Examples:
  gsk -p "/SR 10.2/sau7/calendar" function create 0x1020a4c init_bcac
  gsk -p "/SR 10.2/sys/boot_shell" function create --from routines.txt
`,
	Args: cobra.MaximumNArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		from, _ := cmd.Flags().GetString("from")
		client := newClient()
		if from != "" {
			if len(args) > 0 {
				fail(fmt.Errorf("give addresses either as arguments or with --from, not both"))
			}
			var text []byte
			var err error
			if from == "-" {
				text, err = io.ReadAll(os.Stdin)
			} else {
				text, err = os.ReadFile(from)
			}
			if err != nil {
				fail(err)
			}
			printOrFail(client.CreateFunctions(string(text)))
			return
		}
		if len(args) == 0 {
			fail(fmt.Errorf("give an address, or --from <file>"))
		}
		name := ""
		if len(args) == 2 {
			name = args[1]
		}
		printOrFail(client.CreateFunction(args[0], name))
	},
}

var memoryCmd = &cobra.Command{
	Use:   "memory",
	Short: "Add, move and rename memory blocks (list them with 'gsk memorymap')",
}

var memoryAddCmd = &cobra.Command{
	Use:   "add <name> <address>",
	Short: "Add a memory block from a file's bytes, or uninitialized",
	Long: `Add a memory block to the program, as File > Add To Program does for a raw
file. --file takes the bytes from a file on disk (all of it, or the part
selected with --file-offset and --length); without --file the block is
uninitialized and --length gives its size. A block that would overlap an
existing one is refused.

Examples:
  gsk -p "/SR 10.2/sau5/domain_os" memory add COLD 0x101400 \
      --file $R/sau5/domain_os --length 0x800
  gsk -p /prog memory add bss 0x200000 --length 0x4000 --perms rw
`,
	Args: cobra.ExactArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		o := BlockOptions{Name: args[0], Address: args[1]}
		o.File, _ = cmd.Flags().GetString("file")
		o.FileOffset, _ = cmd.Flags().GetString("file-offset")
		o.Length, _ = cmd.Flags().GetString("length")
		o.Perms, _ = cmd.Flags().GetString("perms")
		if o.File != "" {
			abs, err := filepath.Abs(o.File)
			if err != nil {
				fail(err)
			}
			o.File = abs
		} else if o.Length == "" {
			fail(fmt.Errorf("give --file for a block of file bytes, or --length for an uninitialized one"))
		} else if o.FileOffset != "" {
			fail(fmt.Errorf("--file-offset needs --file"))
		}
		printOrFail(newClient().AddMemoryBlock(o))
	},
}

var memoryMoveCmd = &cobra.Command{
	Use:   "move <block> <new-start-address>",
	Short: "Move a memory block to a new start address",
	Long: `Move a block, named or given by an address inside it. Ghidra only moves a
block while it has the program to itself: not open in a CodeBrowser, and
not a shared program checked out without the exclusive lock.`,
	Args: cobra.ExactArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		printOrFail(newClient().MoveMemoryBlock(args[0], args[1]))
	},
}

var memoryRenameCmd = &cobra.Command{
	Use:   "rename <block> <new-name>",
	Short: "Rename a memory block",
	Args:  cobra.ExactArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		printOrFail(newClient().RenameMemoryBlock(args[0], args[1]))
	},
}

var programSetLanguageCmd = &cobra.Command{
	Use:   "set-language <project-path> --language ID --cspec ID --as <new-name>",
	Short: "Make a copy of a program with a different language or compiler spec",
	Long: `File > Set Language, done on a copy. Ghidra's own action converts a program
in place and cannot be undone, so this copies the program to <new-name> in
the same folder and converts the copy. The original is left as it is.

Save the program first if it has unsaved changes, so the copy has them.

Example:
  gsk program set-language "/SR 10.2/sau5/domain_os" \
      --language 68000:BE:32:MC68020 --cspec apollo --as domain_os-apollo
`,
	Args: cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		language, _ := cmd.Flags().GetString("language")
		cspec, _ := cmd.Flags().GetString("cspec")
		as, _ := cmd.Flags().GetString("as")
		noWait, _ := cmd.Flags().GetBool("no-wait")
		if language == "" || cspec == "" || as == "" {
			fail(fmt.Errorf("--language, --cspec and --as are all required"))
		}
		client := newClient()
		runJob(client, noWait, func() ([]byte, error) {
			return client.SetLanguage(args[0], language, cspec, as)
		})
	},
}

var projectMkdirCmd = &cobra.Command{
	Use:   "mkdir <folder>",
	Short: "Create a project folder (and any missing parents)",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		printOrFail(newClient().ProjectMkdir(args[0]))
	},
}

var projectRenameCmd = &cobra.Command{
	Use:   "rename <project-path> <new-name>",
	Short: "Rename a program or other project file",
	Long: `Rename a project file where it is. Refused if the new name is taken:
nothing is ever replaced. A program open in a CodeBrowser window, or with
unsaved changes, must be closed or saved first.`,
	Args: cobra.ExactArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		printOrFail(newClient().ProjectRename(args[0], args[1]))
	},
}

var projectMoveCmd = &cobra.Command{
	Use:   "move <project-path> <folder>",
	Short: "Move a program or other project file to another folder",
	Long: `Move a project file to a folder (created if missing), keeping its name.
Refused if the folder already has that name.`,
	Args: cobra.ExactArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		printOrFail(newClient().ProjectMove(args[0], args[1]))
	},
}

var varnameCmd = &cobra.Command{
	Use:   "varname <function_address> <old_name> <new_name>",
	Short: "Rename a parameter or local variable of a function",
	Long: `Rename a variable as the decompiler shows it (param_1, local_10, uVar3,
...). The new name is stored in the program, so later decompiles use it.`,
	Args: cobra.ExactArgs(3),
	Run: func(cmd *cobra.Command, args []string) {
		printOrFail(newClient().RenameVariable(args[0], args[1], args[2]))
	},
}

var doctorCmd = &cobra.Command{
	Use:   "doctor",
	Short: "Check that gsk can reach Ghidra and what that Ghidra has installed",
	Long: `Report whether the GhidraHTTP server answers at the configured address and,
if it does, what is behind it: Ghidra version, GUI or headless, the open
project, the loaders it has and whether the Apollo compiler spec is
installed. When it does not answer, say what was found instead.

Exit status is 0 only when the server is reachable and a project is open.`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		if !runDoctor(newClient(), getGhidraServer(), os.Stdout) {
			os.Exit(1)
		}
	},
}

// runDoctor writes the report and returns whether gsk is usable as is.
func runDoctor(client *GhidraClient, server string, out io.Writer) bool {
	fmt.Fprintf(out, "server address: %s\n", server)
	health, err := client.rawGet("/health")
	if err != nil {
		var opErr *net.OpError
		if errors.As(err, &opErr) && errors.Is(err, syscall.ECONNREFUSED) {
			fmt.Fprintln(out, "FAIL nothing is listening there: Ghidra is not running, or its GhidraHTTP")
			fmt.Fprintln(out, "     plugin did not start. Starting Ghidra and opening the project needs a person.")
			fmt.Fprintln(out, "     If Ghidra is up, look for \"GhidraHTTP server started\" in")
			fmt.Fprintln(out, "     ~/Library/ghidra/ghidra_<version>/application.log (macOS).")
		} else {
			fmt.Fprintf(out, "FAIL cannot reach the server: %v\n", err)
		}
		return false
	}
	if strings.TrimSpace(string(health)) != "OK" {
		fmt.Fprintln(out, "FAIL something answers on that port but it is not GhidraHTTP (another web server?).")
		fmt.Fprintln(out, "     Find it with: lsof -nP -iTCP:<port> -sTCP:LISTEN")
		fmt.Fprintln(out, "     If Ghidra is also listening (on IPv6), try --server '[::1]:<port>'.")
		return false
	}
	fmt.Fprintln(out, "ok   GhidraHTTP server answers")

	body, err := client.ServerInfo()
	if err != nil {
		// No /server_info: older than API level 3. The first import-capable plugin
		// had the job endpoints, so /jobs tells the two older generations apart.
		if _, jobsErr := client.ListJobs(); jobsErr == nil {
			fmt.Fprintln(out, "WARN the plugin has import, probe, analyze and job, but is older than this gsk:")
			fmt.Fprintln(out, "     script run, function create, memory, set-language, project")
			fmt.Fprintln(out, "     mkdir/rename/move and varname will say 'plugin too old'.")
		} else {
			fmt.Fprintln(out, "WARN the plugin predates import: only the reading and annotation commands")
			fmt.Fprintln(out, "     work (no import, analyze, script run, function create, memory,")
			fmt.Fprintln(out, "     set-language, project mkdir/rename/move, varname).")
		}
		fmt.Fprintln(out, "     Install the current plugin (Ghidra closed) and restart Ghidra for the rest.")
		return true
	}
	info := map[string]string{}
	for line := range strings.SplitSeq(string(body), "\n") {
		if key, value, ok := strings.Cut(line, ": "); ok {
			info[key] = value
		}
	}
	fmt.Fprintf(out, "ok   Ghidra %s (%s), plugin API level %s\n", info["ghidra"], info["mode"], info["api"])
	fmt.Fprintf(out, "     java %s\n     install %s\n     settings %s\n",
		info["java"], info["install"], info["settings"])

	usable := true
	if info["project"] == "(none open)" || info["project"] == "" {
		fmt.Fprintln(out, "FAIL no project is open in Ghidra; opening one needs a person")
		usable = false
	} else {
		fmt.Fprintf(out, "ok   project %s (%s programs open, %s jobs active)\n",
			info["project"], info["programs_open"], info["jobs_active"])
	}

	loaders := info["loaders"]
	if strings.Contains(loaders, "Apollo OBJ") {
		fmt.Fprintln(out, "ok   Apollo OBJ loader present (ApolloPlugin extension)")
	} else {
		fmt.Fprintln(out, "WARN no Apollo OBJ loader: the ApolloPlugin extension is not installed")
	}
	if apollo := info["apollo_cspec"]; apollo == "(not installed)" || apollo == "" {
		fmt.Fprintln(out, "WARN compiler spec 'apollo' is not installed for any 68000 language;")
		fmt.Fprintln(out, "     imports with --cspec apollo will fail")
	} else {
		fmt.Fprintf(out, "ok   compiler spec 'apollo' on: %s\n", apollo)
	}
	fmt.Fprintln(out, "note whether this Ghidra reads Apollo COFF (magic 0x197) shows in")
	fmt.Fprintln(out, "     'gsk program probe <a /com file>': COFF listed first means yes")
	return usable
}

func init() {
	functionCreateCmd.Flags().String("from", "", "File of \"address [name]\" lines (\"-\" for stdin)")
	functionCmd.AddCommand(functionCreateCmd)

	memoryAddCmd.Flags().String("file", "", "File to take the block's bytes from")
	memoryAddCmd.Flags().String("file-offset", "", "Offset in the file to start at (default 0)")
	memoryAddCmd.Flags().String("length", "", "Number of bytes (default: the rest of the file)")
	memoryAddCmd.Flags().String("perms", "", "Permissions, a combination of r, w, x (default rwx)")
	memoryCmd.AddCommand(memoryAddCmd, memoryMoveCmd, memoryRenameCmd)
	rootCmd.AddCommand(memoryCmd)

	f := programSetLanguageCmd.Flags()
	f.String("language", "", "Language id, e.g. 68000:BE:32:MC68020")
	f.String("cspec", "", "Compiler spec id, e.g. apollo")
	f.String("as", "", "Name of the converted copy, created beside the original")
	f.Bool("no-wait", false, "Start the job and return its id instead of waiting")
	programCmd.AddCommand(programSetLanguageCmd)

	projectCmd.AddCommand(projectMkdirCmd, projectRenameCmd, projectMoveCmd)
	rootCmd.AddCommand(varnameCmd, doctorCmd)
}
