package cli

import (
	"net/url"
	"os"

	"github.com/spf13/cobra"
)

var xrefsDumpCmd = &cobra.Command{
	Use:   "dump",
	Short: "Every reference in the program, as TSV",
	Long: `Write every reference of the program as tab-separated rows with a header:

  from  from_function  to  to_symbol  type  operand

type is call, call-cell (a call through an A5-relative cell), jump, cell (an
A5-relative cell or static), pcrel-pool (a pc-relative operand into a
constant pool), read, write or data-pointer. --range lo-hi and --function
NAME limit it to references made from there.

Example:
  gsk -p "/SR 10.2/com/chn" xrefs dump > chn.xrefs.tsv
`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		q := url.Values{}
		if v, _ := cmd.Flags().GetString("function"); v != "" {
			q.Set("function", v)
		}
		if v, _ := cmd.Flags().GetString("range"); v != "" {
			q.Set("range", v)
		}
		if err := newClient().stream("/xrefs_dump", q, os.Stdout); err != nil {
			fail(err)
		}
	},
}

func init() {
	xrefsDumpCmd.Flags().String("function", "", "Only references from this function (name or address)")
	xrefsDumpCmd.Flags().String("range", "", "Only references from lo-hi")
	xrefsCmd.AddCommand(xrefsDumpCmd)
}
