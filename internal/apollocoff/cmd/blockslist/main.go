// blockslist prints the routines of Apollo COFF files' .blocks in the shape
// of the source space's coff_compare.py --list routine lines, for checking
// the reader against it: "name address length level" per routine.
package main

import (
	"fmt"
	"os"
	"sort"

	"github.com/domainos-archeology/ghidra-skill/internal/apollocoff"
)

func main() {
	status := 0
	for _, path := range os.Args[1:] {
		f, err := apollocoff.Open(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			status = 1
			continue
		}
		units, err := f.Units()
		if err != nil {
			fmt.Printf("%s\tERROR %v\n", path, err)
			continue
		}
		for _, u := range units {
			rs := append([]apollocoff.Routine(nil), u.Routines...)
			sort.SliceStable(rs, func(i, j int) bool { return rs[i].Address < rs[j].Address })
			for _, r := range rs {
				fmt.Printf("%s\t%s 0x%06X 0x%X %d\n", path, r.Name, r.Address, r.Length, r.Level)
			}
		}
	}
	os.Exit(status)
}
