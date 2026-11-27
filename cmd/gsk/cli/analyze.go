package cli

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

var analyzeCmd = &cobra.Command{
	Use:   "analyze [address] | --all --json",
	Short: "Full analysis of a function, or a JSON listing of every function",
	Long: `With an address: the function's information, decompiled code, assembly and
the references to it, as text.

With --all --json: one JSON object per line for every function of the
program (or the one given with --function, or those in --range lo-hi),
for tools and agents that read files. No decompiler unless --decompile.
Each object has: name, namespace, full_name, entry, body [[lo,hi]...], size,
signature, calling_convention; from a --names-from-blocks import also plate,
level, parent, unit, code_length, pool [lo,hi], a5; callers [{addr,name}];
callees [{addr,name,via: bsr|jsr|cell,from}]; instructions [{addr, bytes,
mnem, operands, refs [{to,symbol,kind,operand}], label, comment}], where
kind is call, call-cell, jump, cell (an A5-relative cell or static, resolved
from the unit's A5), pcrel-pool, read, write or data-pointer; data_refs
[{from,to,symbol,access}]; strings [{addr,text}]; labels [{addr,name}];
file_bytes_match (false where the program's bytes differ from the file's:
relocation or patching); with --decompile, c.

Examples:
  gsk -p "/SR 10.2/com/chn" analyze --all --json > chn.jsonl
  gsk -p "/SR 10.2/com/chn" analyze --all --json --function chn::wt
`,
	Args: cobra.MaximumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		all, _ := cmd.Flags().GetBool("all")
		asJSON, _ := cmd.Flags().GetBool("json")
		if all || asJSON {
			if !all || !asJSON {
				fail(fmt.Errorf("the whole-program listing is --all --json (both)"))
			}
			if len(args) > 0 {
				fail(fmt.Errorf("give either an address or --all --json, not both"))
			}
			q := url.Values{}
			if v, _ := cmd.Flags().GetString("function"); v != "" {
				q.Set("function", v)
			}
			if v, _ := cmd.Flags().GetString("range"); v != "" {
				q.Set("range", v)
			}
			if v, _ := cmd.Flags().GetBool("decompile"); v {
				q.Set("decompile", "true")
			}
			if err := newClient().stream("/dump_functions", q, os.Stdout); err != nil {
				fail(err)
			}
			return
		}
		if len(args) != 1 {
			fail(fmt.Errorf("give a function address, or --all --json"))
		}
		analyzeFunction(args[0])
	},
}

// stream GETs an endpoint for the targeted program and copies the reply to out
// as it arrives.
func (c *GhidraClient) stream(endpoint string, q url.Values, out io.Writer) error {
	if c.program != "" {
		q.Set("program", c.program)
	}
	resp, err := c.http.Get(c.baseURL + endpoint + "?" + q.Encode())
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(resp.Body)
		msg := strings.TrimPrefix(strings.TrimSpace(string(body)), "Error: ")
		if resp.StatusCode == http.StatusNotFound && strings.Contains(msg, "No context found") {
			msg = "the GhidraHTTP plugin running in Ghidra is too old for this command (no " +
				endpoint + " endpoint); install the current plugin and restart Ghidra"
		}
		return fmt.Errorf("%s", msg)
	}
	_, err = io.Copy(out, resp.Body)
	return err
}

func init() {
	analyzeCmd.Flags().Bool("all", false, "List every function (with --json)")
	analyzeCmd.Flags().Bool("json", false, "JSON lines, one object per function (with --all)")
	analyzeCmd.Flags().String("function", "", "With --all --json: only this function (name or address)")
	analyzeCmd.Flags().String("range", "", "With --all --json: only functions in lo-hi")
	analyzeCmd.Flags().Bool("decompile", false, "With --all --json: add each function's decompiled C")
	rootCmd.AddCommand(analyzeCmd)
}

func analyzeFunction(address string) {
	client := newClient()

	fmt.Println("=== Function Information ===")
	if body, err := client.GetFunctionByAddress(address); err == nil {
		fmt.Println(string(body))
	}

	fmt.Println("\n=== Decompiled Code ===")
	if body, err := client.DecompileFunction(address); err == nil {
		fmt.Println(string(body))
	}

	fmt.Println("\n=== Assembly Code ===")
	if body, err := client.DisassembleFunction(address); err == nil {
		fmt.Println(string(body))
	}

	fmt.Println("\n=== Cross References (to) ===")
	if body, err := client.XrefsTo(address, 20); err == nil {
		fmt.Println(string(body))
	}
}
