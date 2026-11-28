package cli

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/domainos-archeology/ghidra-skill/internal/apollocoff"
)

// Apollo COFF support on the client side: gsk reads the file itself, so the
// routine table and the relocation check do not depend on what the loader put
// in program memory (which the ApolloPlugin relocation bug can corrupt; see
// docs/apollo-coff-relocations).

// unitNamespace names a unit's namespace after its source file's base name:
// "//us/us/com/fu/src/chn.pas" -> "chn".
//
// A FORTRAN unit generated from Ratfor names the generated file inside a
// directory named after the Ratfor source
// (".../src/edstr.rat/h0001d59c.002.ftn"); its namespace is the Ratfor
// source's base name ("edstr"), not the generated file's.
func unitNamespace(source string) string {
	clean := strings.ReplaceAll(source, "\\", "/")
	if dir := path.Dir(clean); strings.HasSuffix(strings.ToLower(dir), ".rat") {
		clean = dir
	}
	base := path.Base(clean)
	if i := strings.IndexByte(base, '.'); i > 0 {
		base = base[:i]
	}
	if base == "." || base == "/" {
		return ""
	}
	return base
}

// routineTable builds the /define_routines table for a file: one line per
// routine with its code length, the end of its constant pool (the next
// routine's start, or the end of its code section), its unit's namespace, its
// name and a plate comment. Warnings are returned for the caller to print.
func routineTable(f *apollocoff.File) (string, []apollocoff.Routine, []string, error) {
	all, err := f.CodeRoutines()
	if err != nil {
		return "", nil, nil, err
	}
	// An assembly unit's data symbols (constants in a code section, such as
	// pmlib's UIDs) are labels, not routines: disassembling them makes
	// instructions that run into the next symbol.
	var routines, labels []apollocoff.Routine
	for _, r := range all {
		if r.IsData {
			labels = append(labels, r)
		} else {
			routines = append(routines, r)
		}
	}
	var warnings []string
	starts := make([]uint32, len(routines))
	for i, r := range routines {
		starts[i] = r.Address
	}
	sort.Slice(starts, func(i, j int) bool { return starts[i] < starts[j] })
	next := func(r apollocoff.Routine, sec *apollocoff.Section) uint32 {
		end := sec.VAddr + sec.Size
		i := sort.Search(len(starts), func(i int) bool { return starts[i] > r.Address })
		if i < len(starts) && starts[i] < end {
			return starts[i]
		}
		return end
	}

	var b strings.Builder
	atEntry := false
	for _, r := range routines {
		sec := f.CodeSectionAt(r.Address)
		if sec == nil {
			warnings = append(warnings, fmt.Sprintf("%s at 0x%X is outside the code sections; skipped", r.Name, r.Address))
			continue
		}
		nextStart := next(r, sec)
		codeLen := r.Length
		pool := ""
		if r.Level == 0 || codeLen == 0 {
			// A symbol of an assembly unit: no length; it runs to the next routine.
			codeLen = nextStart - r.Address
		} else if r.Address+codeLen > nextStart {
			warnings = append(warnings, fmt.Sprintf("%s at 0x%X: code length 0x%X runs past the next routine at 0x%X",
				r.Name, r.Address, codeLen, nextStart))
			codeLen = nextStart - r.Address
		} else if r.Address+codeLen < nextStart {
			pool = fmt.Sprintf("0x%x", nextStart)
		}
		if codeLen == 0 {
			continue
		}
		var plate []string
		switch {
		case r.Level == 0:
			plate = append(plate, "symbol of an assembly unit (no .blocks record)")
		case r.Parent != "":
			plate = append(plate, fmt.Sprintf("level %d, nested in %s", r.Level, r.Parent))
		default:
			plate = append(plate, fmt.Sprintf("level %d", r.Level))
		}
		if r.Unit != "" {
			plate = append(plate, "unit "+r.Unit)
		}
		if r.Length > 0 {
			line := fmt.Sprintf("code length 0x%X", r.Length)
			if pool != "" {
				line += fmt.Sprintf(", constant pool 0x%X-0x%X", r.Address+codeLen, nextStart-1)
			}
			plate = append(plate, line)
		}
		if r.Address == f.Entry && f.Entry != 0 {
			atEntry = true
			plate = append(plate, "the image's entry point")
		}
		clean := func(s string) string { return strings.NewReplacer("\t", " ", "\n", " ").Replace(s) }
		a5 := ""
		if r.HasA5 {
			a5 = fmt.Sprintf("0x%x", r.A5)
			plate = append(plate, fmt.Sprintf("A5 = 0x%X", r.A5))
		}
		fmt.Fprintf(&b, "0x%x\t0x%x\t%s\t%s\t%s\t%s\t%s\n", r.Address, codeLen, pool,
			clean(unitNamespace(r.Unit)), clean(r.Name), strings.Join(plate, `\n`), a5)
	}
	// The transfer vector: each 6-byte "jmp abs.l" slot of .aptv is relocated
	// against one external; name the slot after it (the reloc covers the
	// jmp's operand, 2 bytes into the slot).
	if aptv := f.Section(".aptv"); aptv != nil {
		for _, r := range f.Relocations() {
			if r.Section != ".aptv" || r.Symbol == "" || r.VAddr < aptv.VAddr+2 {
				continue
			}
			slot := r.VAddr - 2
			fmt.Fprintf(&b, "0x%x\t0x6\t\t\t%s\t%s\t\n", slot,
				strings.NewReplacer("\t", " ", "\n", " ").Replace(r.Symbol),
				"transfer vector slot: jmp to the external "+r.Symbol)
		}
	}
	if f.Entry != 0 && !atEntry && len(routines) > 0 {
		if f.CodeSectionAt(f.Entry) == nil {
			// A position-independent image enters through its program's entry stub
			// (ECB) in the data region; the ApolloPlugin's rwdi analyzer makes it a
			// thunk of the program's routine during analysis.
			warnings = append(warnings, fmt.Sprintf("the image's entry point 0x%X is an entry stub in the data region; "+
				"auto-analysis (the Apollo rwdi analyzer) makes it a thunk of its routine", f.Entry))
		} else {
			warnings = append(warnings, fmt.Sprintf("no routine in .blocks starts at the image's entry point 0x%X", f.Entry))
		}
	}
	return b.String(), labels, warnings, nil
}

// DefineRoutines sends a routine table to the targeted program.
func (c *GhidraClient) DefineRoutines(table string) ([]byte, error) {
	data := url.Values{}
	data.Set("routines", table)
	return c.postProgram("/define_routines", data)
}

// readProgramBytes reads [start, start+n) of the targeted program as bytes,
// in chunks the server accepts. Bytes it could not read are reported as missing.
func (c *GhidraClient) readProgramBytes(start uint32, n int) (map[uint32]byte, error) {
	out := make(map[uint32]byte, n)
	for off := 0; off < n; off += 65536 {
		size := min(65536, n-off)
		q := url.Values{}
		q.Set("address", fmt.Sprintf("0x%x", start+uint32(off)))
		q.Set("length", strconv.Itoa(size))
		if c.program != "" {
			q.Set("program", c.program)
		}
		body, err := c.call(http.MethodGet, "/read_memory", q)
		if err != nil {
			return nil, err
		}
		for line := range strings.SplitSeq(string(body), "\n") {
			hex, _, _ := strings.Cut(line, "|")
			fields := strings.Fields(hex)
			if len(fields) < 2 {
				continue
			}
			a := fields[0]
			if i := strings.LastIndexByte(a, ':'); i >= 0 {
				a = a[i+1:]
			}
			addr, err := strconv.ParseUint(a, 16, 32)
			if err != nil {
				continue
			}
			for i, h := range fields[1:] {
				v, err := strconv.ParseUint(h, 16, 8)
				if err != nil {
					break
				}
				out[uint32(addr)+uint32(i)] = byte(v)
			}
		}
	}
	return out, nil
}

// relocMismatch is a relocated word the program holds differently from the file.
type relocMismatch struct {
	addr, file, program uint32
	section             string
}

// checkLinkedRelocations compares, for an Apollo COFF executable, each word a
// relocation of a non-zero field covers with what the program holds there.
// The file is linked at the addresses Ghidra loads it at, so a correct import
// leaves these words as the file has them. Returns the mismatches and the
// number of words checked.
func checkLinkedRelocations(client *GhidraClient, f *apollocoff.File) ([]relocMismatch, int, error) {
	relocs := f.LinkedRelocations()
	if len(relocs) == 0 {
		return nil, 0, nil
	}
	// Read each section that holds checked words once.
	bySection := map[string][]apollocoff.LinkedReloc{}
	for _, r := range relocs {
		bySection[r.Section] = append(bySection[r.Section], r)
	}
	var bad []relocMismatch
	checked := 0
	names := make([]string, 0, len(bySection))
	for name := range bySection {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		list := bySection[name]
		lo, hi := list[0].VAddr, list[0].VAddr+4
		for _, r := range list {
			lo, hi = min(lo, r.VAddr), max(hi, r.VAddr+4)
		}
		mem, err := client.readProgramBytes(lo, int(hi-lo))
		if err != nil {
			return nil, 0, fmt.Errorf("reading %s: %w", name, err)
		}
		for _, r := range list {
			var w uint32
			ok := true
			for k := range uint32(4) {
				v, have := mem[r.VAddr+k]
				if !have {
					ok = false
					break
				}
				w = w<<8 | uint32(v)
			}
			if !ok {
				continue // not loaded (a section Ghidra does not map): nothing to compare
			}
			checked++
			if w != r.Want {
				bad = append(bad, relocMismatch{r.VAddr, r.Want, w, name})
			}
		}
	}
	sort.Slice(bad, func(i, j int) bool { return bad[i].addr < bad[j].addr })
	return bad, checked, nil
}

// reportRelocCheck prints the check's result; it returns false on a mismatch.
func reportRelocCheck(out io.Writer, program string, bad []relocMismatch, checked int) bool {
	if checked == 0 {
		return true
	}
	if len(bad) == 0 {
		fmt.Fprintf(out, "Relocation check: the %d relocated words match the file\n", checked)
		return true
	}
	per := map[string]int{}
	for _, m := range bad {
		per[m.section]++
	}
	var parts []string
	for s, n := range per {
		parts = append(parts, fmt.Sprintf("%s %d", s, n))
	}
	sort.Strings(parts)
	fmt.Fprintf(out, "WARNING: %d of %d relocated words in %s differ from the file (%s).\n",
		len(bad), checked, program, strings.Join(parts, ", "))
	for _, m := range bad[:min(5, len(bad))] {
		fmt.Fprintf(out, "  0x%08x: file 0x%08x, program 0x%08x (+0x%x)\n", m.addr, m.file, m.program, m.program-m.file)
	}
	fmt.Fprintln(out, "  The loader relocated words that were already linked; addresses in this program are wrong")
	fmt.Fprintln(out, "  there. See docs/apollo-coff-relocations in the ghidra-skill repository.")
	return false
}

// importedPath finds the project path of the primary program in an import
// job's log ("Imported <path>").
func importedPath(log string) string {
	for line := range strings.SplitSeq(log, "\n") {
		if p, ok := strings.CutPrefix(line, "Imported "); ok {
			return strings.TrimSpace(p)
		}
	}
	return ""
}
