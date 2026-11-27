package cli

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/domainos-archeology/ghidra-skill/internal/apollocoff"
	"github.com/spf13/cobra"
)

// ImportOptions describes one file import into the Ghidra project.
type ImportOptions struct {
	File       string            // absolute path, as the Ghidra process sees it
	Folder     string            // project folder, created if missing
	Name       string            // program name; empty means the file's name
	Loader     string            // loader class name; empty lets Ghidra choose
	Language   string            // language id, e.g. 68000:BE:32:MC68030
	Cspec      string            // compiler spec id, e.g. apollo
	LoaderArgs map[string]string // loader options by their Ghidra names
	Analyze    bool              // run auto-analysis and save afterwards
}

func (o ImportOptions) values() url.Values {
	data := url.Values{}
	data.Set("file", o.File)
	set := func(key, value string) {
		if value != "" {
			data.Set(key, value)
		}
	}
	set("folder", o.Folder)
	set("name", o.Name)
	set("loader", o.Loader)
	set("language", o.Language)
	set("cspec", o.Cspec)
	for k, v := range o.LoaderArgs {
		data.Set("larg:"+k, v)
	}
	if o.Analyze {
		data.Set("analyze", "true")
	}
	return data
}

// ImportFile starts an import job and returns the "job N" reply.
func (c *GhidraClient) ImportFile(o ImportOptions) ([]byte, error) {
	return c.call(http.MethodPost, "/import", o.values())
}

// ProbeFile reports which loaders accept a file, without importing it.
func (c *GhidraClient) ProbeFile(file string) ([]byte, error) {
	q := url.Values{}
	q.Set("file", file)
	return c.call(http.MethodGet, "/import_probe", q)
}

// AnalyzeProgram starts an auto-analysis job and returns the "job N" reply.
func (c *GhidraClient) AnalyzeProgram(program string, save bool) ([]byte, error) {
	data := url.Values{}
	if program != "" {
		data.Set("program", program)
	}
	if save {
		data.Set("save", "true")
	}
	return c.call(http.MethodPost, "/analyze_program", data)
}

// RunScript starts a job that runs a Ghidra script against a program and
// returns the "job N" reply. script is an absolute path or a script name.
func (c *GhidraClient) RunScript(program, script string, args []string, save bool) ([]byte, error) {
	data := url.Values{}
	data.Set("script", script)
	for i, a := range args {
		data.Set(fmt.Sprintf("arg.%d", i), a)
	}
	if program != "" {
		data.Set("program", program)
	}
	if save {
		data.Set("save", "true")
	}
	return c.call(http.MethodPost, "/run_script", data)
}

// parseLoaderArgs turns "Name=value" strings into a map.
func parseLoaderArgs(args []string) (map[string]string, error) {
	out := map[string]string{}
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("--loader-arg wants \"Name=value\", got %q", a)
		}
		out[strings.TrimSpace(k)] = v
	}
	return out, nil
}

var programImportCmd = &cobra.Command{
	Use:   "import <file>...",
	Short: "Import files from disk into the project as new programs",
	Long: `Import one or more files into a project folder (created if missing). Each
becomes a program named after the file, addressable right away with
gsk -p "<folder>/<name>".

Without --loader, Ghidra picks the loader and language as its import dialog
would (an Apollo COFF comes in as MC68030 with the apollo compiler). Use
"gsk program probe <file>" to see what it would pick and which options each
loader takes.

A raw image needs a language, and usually a base address:
--base/--file-offset/--length/--block-name are the Raw Binary loader's
options and select that loader. Any loader option can be given by its Ghidra
name with --loader-arg "Name=value".

An import never replaces anything: if the target name already exists the
import is refused. Use --name to import beside it. The file path is read by
the Ghidra process, so it must be on the machine Ghidra runs on.

Examples:
  gsk program import $R/com/cpf --folder "/SR 10.2/com" --analyze
  gsk program import $R/lib/* --folder "/SR 10.2/lib"
  gsk program import $R/sys/boot_shell --folder "/SR 10.2/sys" \
      --language 68000:BE:32:MC68030 --cspec apollo --base 0x800000 --analyze
  gsk program import $R/sau7/domain_os --folder "/SR 10.2/sau7" --name domain_os_raw \
      --loader BinaryLoader --language 68000:BE:32:MC68030 --cspec apollo
`,
	Args: cobra.MinimumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		flags := cmd.Flags()
		opts := ImportOptions{}
		opts.Folder, _ = flags.GetString("folder")
		opts.Name, _ = flags.GetString("name")
		opts.Loader, _ = flags.GetString("loader")
		opts.Language, _ = flags.GetString("language")
		opts.Cspec, _ = flags.GetString("cspec")
		opts.Analyze, _ = flags.GetBool("analyze")
		noWait, _ := flags.GetBool("no-wait")
		rawArgs, _ := flags.GetStringArray("loader-arg")

		loaderArgs, err := parseLoaderArgs(rawArgs)
		if err != nil {
			fail(err)
		}
		raw := false
		for flag, option := range map[string]string{
			"base":        "Base Address",
			"file-offset": "File Offset",
			"length":      "Length",
			"block-name":  "Block Name",
		} {
			if v, _ := flags.GetString(flag); v != "" {
				loaderArgs[option] = v
				raw = true
			}
		}
		if raw {
			if opts.Loader == "" {
				opts.Loader = "BinaryLoader"
			} else if opts.Loader != "BinaryLoader" {
				fail(fmt.Errorf("--base, --file-offset, --length and --block-name are Raw Binary "+
					"options; they cannot be used with --loader %s", opts.Loader))
			}
		}
		if opts.Loader == "BinaryLoader" && opts.Language == "" {
			fail(fmt.Errorf("a raw binary import needs --language (and usually --cspec)"))
		}
		opts.LoaderArgs = loaderArgs
		if opts.Name != "" && len(args) > 1 {
			fail(fmt.Errorf("--name can only be used when importing a single file"))
		}

		namesFromBlocks, _ := flags.GetBool("names-from-blocks")
		if namesFromBlocks && noWait {
			fail(fmt.Errorf("--names-from-blocks runs several steps in order; it cannot be used with --no-wait"))
		}
		client := newClient()
		failed := 0
		for _, file := range args {
			abs, err := filepath.Abs(file)
			if err != nil {
				fail(err)
			}
			one := opts
			one.File = abs
			if len(args) > 1 {
				fmt.Printf("== %s\n", abs)
			}
			// A batch keeps going past a file that fails and reports at the end.
			if err := importOne(client, one, namesFromBlocks, noWait, cmd.OutOrStdout(), cmd.ErrOrStderr()); err != nil {
				if len(args) == 1 {
					fail(err)
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s: %v\n", abs, err)
				failed++
			}
		}
		if failed > 0 {
			fail(fmt.Errorf("%d of %d imports failed", failed, len(args)))
		}
	},
}

// importOne imports one file and runs the steps that follow it: for an Apollo
// COFF file the relocation check, and with namesFromBlocks the routines from
// .blocks, which are defined before auto-analysis so that analysis starts from
// them and never disassembles a constant pool.
func importOne(client *GhidraClient, opts ImportOptions, namesFromBlocks, noWait bool,
	out, errOut io.Writer) error {
	var coff *apollocoff.File
	if head, err := readHead(opts.File, 2); err == nil && apollocoff.IsApolloCOFF(head) {
		if coff, err = apollocoff.Open(opts.File); err != nil {
			if namesFromBlocks {
				return err
			}
			coff = nil // the loader may still manage; the check is skipped
		}
	}
	if namesFromBlocks {
		if coff == nil {
			return fmt.Errorf("--names-from-blocks needs an Apollo COFF file")
		}
		var warnings []string
		var err error
		// Read the table now so a file it cannot read fails before anything is imported.
		if _, _, _, err = routineTable(coff); err != nil {
			return err
		}
		_ = warnings
	}

	analyze := opts.Analyze
	if namesFromBlocks {
		opts.Analyze = false // analysis runs after the routines are defined
	}
	body, err := client.ImportFile(opts)
	if err != nil {
		return err
	}
	id, err := parseJobID(body)
	if err != nil {
		return err
	}
	if noWait {
		fmt.Fprintf(out, "job %d started; follow it with: gsk job wait %d\n", id, id)
		return nil
	}
	var log bytes.Buffer
	if err := client.WaitJob(id, io.MultiWriter(out, &log), errOut); err != nil {
		return err
	}
	path := importedPath(log.String())
	if path == "" {
		return fmt.Errorf("the import finished but its program path was not in its output")
	}
	target := *client
	target.program = path
	target.allPrograms = false

	if namesFromBlocks {
		return applyBlocks(client, path, coff, analyze, out, errOut)
	}
	if coff != nil {
		bad, checked, err := checkLinkedRelocations(&target, coff)
		if err != nil {
			fmt.Fprintf(errOut, "warning: relocation check not done: %v\n", err)
		} else {
			reportRelocCheck(out, path, bad, checked)
		}
	}
	return nil
}

var programNamesFromBlocksCmd = &cobra.Command{
	Use:   "names-from-blocks <project-path> <file>",
	Short: "Define and name an imported program's routines from its file's .blocks",
	Long: `The --names-from-blocks step of an import, for a program that is already in
the project: read the Apollo COFF file's .blocks routine table, define each
routine (function, unit namespace, plate comment, A5, constant pool as data),
label the assembly units' data symbols, name the transfer-vector slots, and
check the relocated words against the file. Best run before auto-analysis;
--analyze runs it afterwards and saves, otherwise the program is saved.`,
	Args: cobra.ExactArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		analyze, _ := cmd.Flags().GetBool("analyze")
		abs, err := filepath.Abs(args[1])
		if err != nil {
			fail(err)
		}
		coff, err := apollocoff.Open(abs)
		if err != nil {
			fail(err)
		}
		client := newClient()
		if err := applyBlocks(client, args[0], coff, analyze, cmd.OutOrStdout(), cmd.ErrOrStderr()); err != nil {
			fail(err)
		}
	},
}

// applyBlocks defines a program's routines from its file's .blocks, labels
// data symbols, checks relocations, then analyses and saves (or just saves).
func applyBlocks(client *GhidraClient, path string, coff *apollocoff.File, analyze bool,
	out, errOut io.Writer) error {
	table, labels, warnings, err := routineTable(coff)
	if err != nil {
		return err
	}
	for _, w := range warnings {
		fmt.Fprintf(errOut, "warning: %s\n", w)
	}
	target := *client
	target.program = path
	target.allPrograms = false
	reply, err := target.DefineRoutines(table)
	if reply != nil {
		fmt.Fprint(out, string(reply))
	}
	if err != nil {
		return fmt.Errorf("defining the routines from .blocks: %w", err)
	}
	failedLabels := 0
	for _, l := range labels {
		if _, err := target.SetLabel(fmt.Sprintf("0x%x", l.Address), l.Name, "global"); err != nil {
			failedLabels++
		}
	}
	if len(labels) > 0 {
		fmt.Fprintf(out, "%d data symbols of assembly units labelled (%d failed)\n",
			len(labels)-failedLabels, failedLabels)
	}
	bad, checked, err := checkLinkedRelocations(&target, coff)
	if err != nil {
		fmt.Fprintf(errOut, "warning: relocation check not done: %v\n", err)
	} else {
		reportRelocCheck(out, path, bad, checked)
	}
	if analyze {
		body, err := client.AnalyzeProgram(path, true)
		if err != nil {
			return err
		}
		id, err := parseJobID(body)
		if err != nil {
			return err
		}
		return client.WaitJob(id, out, errOut)
	}
	reply, err = client.SaveProgram(path)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, strings.TrimSpace(string(reply)))
	return nil
}

func readHead(path string, n int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	head := make([]byte, n)
	_, err = io.ReadFull(f, head)
	return head, err
}

var programProbeCmd = &cobra.Command{
	Use:   "probe <file>",
	Short: "Show how Ghidra would import a file, without importing it",
	Long: `List every loader that accepts the file (the first is the one an import
without --loader uses), the language/compiler pairs each offers, and each
loader's options with their defaults. Nothing is added to the project.`,
	Args: cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		abs, err := filepath.Abs(args[0])
		if err != nil {
			fail(err)
		}
		body, err := newClient().ProbeFile(abs)
		if err != nil {
			fail(err)
		}
		fmt.Print(string(body))
	},
}

var programAnalyzeCmd = &cobra.Command{
	Use:   "analyze [project-path]",
	Short: "Run Ghidra's auto-analysis on a program",
	Long: `Run auto-analysis over the whole program (Analysis > Auto Analyze in the
GUI) with the program's current analysis options, and wait for it to finish.
The program is the argument, or the one selected with --program.

The result is not saved unless --save is given (or "gsk program save" run
afterwards).

This is not "gsk analyze <address>", which shows one function.`,
	Args: cobra.MaximumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		save, _ := cmd.Flags().GetBool("save")
		noWait, _ := cmd.Flags().GetBool("no-wait")
		client := newClient()
		program := client.program
		if len(args) == 1 {
			program = args[0]
		}
		runJob(client, noWait, func() ([]byte, error) { return client.AnalyzeProgram(program, save) })
	},
}

func init() {
	f := programImportCmd.Flags()
	f.String("folder", "/", "Project folder to import into (created if missing)")
	f.String("name", "", "Program name (default: the file's name); single file only")
	f.String("loader", "", "Loader class name, e.g. BinaryLoader, CoffLoader, ApolloObjLoader (default: Ghidra's choice)")
	f.String("language", "", "Language id, e.g. 68000:BE:32:MC68030")
	f.String("cspec", "", "Compiler spec id, e.g. apollo")
	f.StringArray("loader-arg", nil, "Loader option as \"Name=value\" (repeatable)")
	f.String("base", "", "Raw binary: base address")
	f.String("file-offset", "", "Raw binary: offset in the file to start at")
	f.String("length", "", "Raw binary: number of bytes to import")
	f.String("block-name", "", "Raw binary: name of the memory block")
	f.Bool("analyze", false, "Run auto-analysis after the import and save the result")
	f.Bool("no-wait", false, "Start the job and return its id instead of waiting")
	f.Bool("names-from-blocks", false, "Apollo COFF: create and name every routine from the file's .blocks table before analysis")

	programAnalyzeCmd.Flags().Bool("save", false, "Save the program when analysis finishes")
	programAnalyzeCmd.Flags().Bool("no-wait", false, "Start the job and return its id instead of waiting")

	programNamesFromBlocksCmd.Flags().Bool("analyze", false, "Run auto-analysis afterwards (and save)")
	programCmd.AddCommand(programImportCmd, programProbeCmd, programAnalyzeCmd, programNamesFromBlocksCmd)
}
