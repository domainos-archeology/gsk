package cli

import (
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
)

var scriptCmd = &cobra.Command{
	Use:   "script",
	Short: "Run Ghidra scripts against a program",
}

var scriptRunCmd = &cobra.Command{
	Use:   "run <script> [args...]",
	Short: "Run a Ghidra script on a program and print its output",
	Long: `Run a Ghidra script (a GhidraScript .java file) inside the running Ghidra
against the program selected with --program, as the Script Manager would,
and print what the script prints. Arguments after the script are passed to
it (getScriptArgs()).

The script is a file path, or the name of a script already in one of
Ghidra's script directories. A script given by path does not need to be
registered first: its directory is added to Ghidra's script directories on
first use, and the script is compiled by Ghidra itself.

The script must take its inputs from its arguments. A message dialog
(popup) is written to the output instead of being shown, but a script that
asks a question (askFile, askString, ...) opens a dialog in the Ghidra
window and waits there for a person.

The program is not saved afterwards unless --save is given.

Put gsk's own flags before the script; everything after it goes to the
script.

Examples:
  gsk -p "/SR 10.2/sau7/domain_os" script run --save \
      tools/ghidra/LayoutApolloRfc.java /path/to/sau7/domain_os.map
  gsk -p "/SR 10.2/sau7/invol" script run tools/ghidra/LayoutApolloRfc.java
`,
	Args: cobra.MinimumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		save, _ := cmd.Flags().GetBool("save")
		noWait, _ := cmd.Flags().GetBool("no-wait")
		script := args[0]
		// A path to an existing file is sent absolute; anything else is a script name.
		if info, err := os.Stat(script); err == nil && !info.IsDir() {
			if abs, err := filepath.Abs(script); err == nil {
				script = abs
			}
		}
		client := newClient()
		runJob(client, noWait, func() ([]byte, error) {
			return client.RunScript(client.program, script, args[1:], save)
		})
	},
}

func init() {
	scriptRunCmd.Flags().Bool("save", false, "Save the program when the script finishes")
	scriptRunCmd.Flags().Bool("no-wait", false, "Start the job and return its id instead of waiting")
	// Stop flag parsing at the script name so its arguments pass through untouched.
	scriptRunCmd.Flags().SetInterspersed(false)
	scriptCmd.AddCommand(scriptRunCmd)
	rootCmd.AddCommand(scriptCmd)
}
