// Package apollocoff reads the parts of an Apollo COFF executable or library
// (magic 0x197, m68k; 0x194, a88k) that gsk needs from the file itself:
// sections, symbols, relocations, and the routine table in .blocks.
//
// The .blocks reader follows the source space's domain_os/tools/coff_compare.py
// (Coff.units), which documents the format; the comments here repeat only what
// the code needs.
package apollocoff

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"sort"
	"strings"
)

// Magic numbers of Apollo COFF files.
const (
	MagicM68k = 0x197
	MagicA88k = 0x194
)

// File header flag: the file is an executable (linked).
const FlagExec = 0x2

// Section is one section header.
type Section struct {
	Name       string
	VAddr      uint32
	Size       uint32
	FileOffset uint32 // 0 when the section has no bytes in the file
	RelocOff   uint32
	NReloc     uint16
	Flags      uint32
}

// Symbol is one symbol table entry (aux entries are kept raw).
type Symbol struct {
	Index   int
	Name    string
	Value   uint32
	SectNum int16
	Class   uint8
	Aux     []byte
}

// Reloc is one relocation entry.
type Reloc struct {
	Section string // section the relocation is in
	VAddr   uint32
	Symbol  string // symbol name, "" if the index is not in the table
	Type    uint16
	Defined bool   // the symbol is defined in a section (not an undefined external)
}

// File is a parsed Apollo COFF file.
type File struct {
	Path     string
	Data     []byte
	Magic    uint16
	Flags    uint16
	Entry    uint32 // from the optional header, 0 if there is none
	Sections []Section
	Symbols  []Symbol
	symName  map[int]string
	symSect  map[int]int16
	symTyp   map[int]uint16
}

// IsApolloCOFF reports whether the first bytes look like an Apollo COFF file.
func IsApolloCOFF(head []byte) bool {
	if len(head) < 2 {
		return false
	}
	m := binary.BigEndian.Uint16(head)
	return m == MagicM68k || m == MagicA88k
}

// Open reads and parses a file.
func Open(path string) (*File, error) {
	d, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(path, d)
}

// Parse parses the bytes of a file.
func Parse(path string, d []byte) (f *File, err error) {
	defer func() {
		// A truncated or odd file shows up as an out-of-range slice; report it
		// as a format error rather than crash.
		if r := recover(); r != nil {
			f, err = nil, fmt.Errorf("%s: malformed Apollo COFF file (%v)", path, r)
		}
	}()
	if len(d) < 20 || !IsApolloCOFF(d) {
		return nil, fmt.Errorf("%s: not an Apollo COFF file", path)
	}
	be := binary.BigEndian
	f = &File{Path: path, Data: d, Magic: be.Uint16(d), Flags: be.Uint16(d[18:]),
		symName: map[int]string{}, symSect: map[int]int16{}, symTyp: map[int]uint16{}}
	nscns := int(be.Uint16(d[2:]))
	symptr := be.Uint32(d[8:])
	nsyms := int(be.Uint32(d[12:]))
	opthdr := int(be.Uint16(d[16:]))
	if opthdr >= 28 {
		f.Entry = be.Uint32(d[20+16:])
	}
	strtab := int(symptr) + 18*nsyms
	name8 := func(e []byte) string {
		// an 8-byte name, or 0.l and an offset.l into the string table
		if be.Uint32(e) == 0 && strtab+int(be.Uint32(e[4:])) < len(d) {
			o := strtab + int(be.Uint32(e[4:]))
			end := bytes.IndexByte(d[o:], 0)
			if end < 0 {
				end = len(d) - o
			}
			return string(d[o : o+end])
		}
		return strings.TrimRight(string(e[:8]), "\x00")
	}
	off := 20 + opthdr
	for range nscns {
		s := d[off : off+40]
		off += 40
		f.Sections = append(f.Sections, Section{
			Name: name8(s), VAddr: be.Uint32(s[12:]), Size: be.Uint32(s[16:]),
			FileOffset: be.Uint32(s[20:]), RelocOff: be.Uint32(s[24:]),
			NReloc: be.Uint16(s[32:]), Flags: be.Uint32(s[36:]),
		})
	}
	for i := 0; i < nsyms && symptr > 0; {
		o := int(symptr) + 18*i
		if o+18 > len(d) {
			break
		}
		e := d[o : o+18]
		naux := int(e[17])
		auxEnd := min(o+18+18*naux, len(d))
		sym := Symbol{Index: i, Name: name8(e), Value: be.Uint32(e[8:]),
			SectNum: int16(be.Uint16(e[12:])), Class: e[16], Aux: d[o+18 : auxEnd]}
		f.Symbols = append(f.Symbols, sym)
		f.symName[i] = sym.Name
		f.symSect[i] = sym.SectNum
		f.symTyp[i] = be.Uint16(e[14:])
		i += 1 + naux
	}
	return f, nil
}

func (f *File) symType(index int) uint16 { return f.symTyp[index] }

// Section returns the named section, or nil.
func (f *File) Section(name string) *Section {
	for i := range f.Sections {
		if f.Sections[i].Name == name {
			return &f.Sections[i]
		}
	}
	return nil
}

// Contents returns a section's bytes in the file, or nil if it has none.
func (f *File) Contents(name string) []byte {
	s := f.Section(name)
	if s == nil || s.FileOffset == 0 || int(s.FileOffset+s.Size) > len(f.Data) {
		return nil
	}
	return f.Data[s.FileOffset : s.FileOffset+s.Size]
}

// Relocations returns the relocations of every section, in file order.
func (f *File) Relocations() []Reloc {
	var out []Reloc
	for _, s := range f.Sections {
		for k := range int(s.NReloc) {
			o := int(s.RelocOff) + 10*k
			if o+10 > len(f.Data) {
				break
			}
			e := f.Data[o : o+10]
			si := int(binary.BigEndian.Uint32(e[4:]))
			out = append(out, Reloc{Section: s.Name, VAddr: binary.BigEndian.Uint32(e),
				Symbol: f.symName[si], Type: binary.BigEndian.Uint16(e[8:]),
				Defined: f.symSect[si] != 0})
		}
	}
	return out
}

// WordAt returns the 32-bit word the file holds at a virtual address inside a
// section with file bytes.
func (f *File) WordAt(va uint32) (uint32, bool) {
	for _, s := range f.Sections {
		if s.FileOffset == 0 || va < s.VAddr || va+4 > s.VAddr+s.Size {
			continue
		}
		o := int(s.FileOffset + (va - s.VAddr))
		if o+4 <= len(f.Data) {
			return binary.BigEndian.Uint32(f.Data[o:]), true
		}
	}
	return 0, false
}

// CodeSectionAt returns the code section (flag 0x20, not .unwind) holding va.
func (f *File) CodeSectionAt(va uint32) *Section {
	for i := range f.Sections {
		s := &f.Sections[i]
		if s.Flags&0x20 != 0 && s.Name != ".unwind" && s.VAddr <= va && va < s.VAddr+s.Size {
			return s
		}
	}
	return nil
}

// Routine is one routine from .blocks, or a code symbol of a unit whose
// routines .blocks does not list (an assembly unit).
type Routine struct {
	Name    string
	Level   int    // depth in the unit's block tree (1 = the program and its siblings); 0 for a symbol
	Parent  string // the enclosing routine's name, "" at level 1 or under a module
	Address uint32 // start
	Length  uint32 // code length; 0 for a symbol
	Unit    string // the unit's source file, if known
	A5      uint32 // the unit's data base for this routine's code section
	HasA5   bool
	IsData  bool // a symbol (Level 0) whose COFF type is not a function: a label, not code
}

// Unit is one compilation unit of .blocks.
type Unit struct {
	Offset   int
	Source   string
	Version  int
	Code     []CodeStart
	Routines []Routine // from the block records
	Symbols  []Routine // an assembly unit's code symbols (Level 0)
}

// CodeStart is one code section a unit uses, with its A5 if it has one.
type CodeStart struct {
	Section string
	Start   uint32
	A5      uint32
	HasA5   bool
}

type fileSyms struct {
	source string
	syms   []Symbol
}

// fileSymbols groups the symbol table's definitions under the .file entry
// before them (an assembly unit's routines: .blocks does not link them).
func (f *File) fileSymbols() []fileSyms {
	var out []fileSyms
	secnames := map[string]bool{}
	for _, s := range f.Sections {
		secnames[s.Name] = true
	}
	be := binary.BigEndian
	for _, sym := range f.Symbols {
		if strings.TrimRight(sym.Name, " ") == ".file" {
			src := ""
			if len(sym.Aux) >= 8 && be.Uint32(sym.Aux) == 0 {
				strtab := int(be.Uint32(f.Data[8:])) + 18*int(be.Uint32(f.Data[12:]))
				o := strtab + int(be.Uint32(sym.Aux[4:]))
				if o < len(f.Data) {
					end := bytes.IndexByte(f.Data[o:], 0)
					if end < 0 {
						end = len(f.Data) - o
					}
					src = string(f.Data[o : o+end])
				}
			} else if len(sym.Aux) >= 14 {
				src = strings.TrimRight(string(sym.Aux[:14]), "\x00")
			}
			out = append(out, fileSyms{source: src})
		} else if len(out) > 0 && sym.SectNum > 0 && !secnames[sym.Name] {
			out[len(out)-1].syms = append(out[len(out)-1].syms, sym)
		}
	}
	return out
}

// Units reads the compilation units of .blocks.
func (f *File) Units() (units []Unit, err error) {
	b := f.Contents(".blocks")
	if b == nil {
		return nil, fmt.Errorf("%s: no .blocks section", f.Path)
	}
	defer func() {
		if r := recover(); r != nil {
			units, err = nil, fmt.Errorf("%s: .blocks not understood (%v)", f.Path, r)
		}
	}()
	be := binary.BigEndian
	s32 := func(o int) int { return int(int32(be.Uint32(b[o:]))) }
	u32 := func(o int) uint32 { return be.Uint32(b[o:]) }
	u16 := func(o int) int { return int(be.Uint16(b[o:])) }

	// A library's symbol table has a .blocks section symbol per unit; a lone
	// one is the section's own, and the units are then found by their lengths.
	bsec := f.Section(".blocks")
	var bases []int
	for _, s := range f.Symbols {
		if s.Name == ".blocks" {
			bases = append(bases, int(s.Value-bsec.VAddr))
		}
	}
	sort.Ints(bases)
	if len(bases) == 1 {
		bases = nil
	}
	fsyms := f.fileSymbols()

	base := 0
	for base+0x1A <= len(b) && b[base] == 1 && b[base+1] == 0 && b[base+2] == 1 &&
		b[base+3] >= 2 && b[base+3] <= 4 {
		version := int(b[base+3])
		count := u16(base + 8)
		first := base + int(u32(base+0xA))
		frec := base + int(u32(base+0xE))
		length := int(u32(base + 0x16))

		// Walk the block tree: +4 next sibling, +8 first child (signed offsets).
		level := map[int]int{first: 1}
		parent := map[int]int{}
		todo := []int{first}
		for len(todo) > 0 {
			r := todo[len(todo)-1]
			todo = todo[:len(todo)-1]
			for k, l := range [][2]int{{s32(r + 4), level[r]}, {s32(r + 8), level[r] + 1}} {
				if l[0] != 0 {
					if _, seen := level[r+l[0]]; !seen {
						level[r+l[0]] = l[1]
						if k == 0 { // a sibling shares the parent
							if p, ok := parent[r]; ok {
								parent[r+l[0]] = p
							}
						} else {
							parent[r+l[0]] = r
						}
						todo = append(todo, r+l[0])
					}
				}
			}
		}
		linked := 0
		for r := range level {
			if !(b[r] == 0x04 && u16(r+2) == 0) {
				linked++
			}
		}
		if len(level) != count && linked > 0 {
			return nil, fmt.Errorf("%s: .blocks links reach %d blocks, the unit at +0x%X names %d",
				f.Path, len(level), base, count)
		}
		if b[frec] != 0x02 {
			return nil, fmt.Errorf("%s: .blocks file record not understood at +0x%X", f.Path, frec)
		}
		n := u16(frec + 2)
		cells := make([]uint32, n)
		for k := range n {
			cells[k] = u32(frec + 4 + 4*k)
		}

		var code []CodeStart
		var where []int // cell numbers (1-based) that hold code starts
		switch {
		case version >= 4 && n >= 4 && f.CodeSectionAt(cells[3]) != nil:
			cs := CodeStart{Section: f.CodeSectionAt(cells[3]).Name, Start: cells[3]}
			if n >= 5 && f.CodeSectionAt(cells[4]) == nil {
				cs.A5, cs.HasA5 = cells[4], true
			}
			code = []CodeStart{cs}
			where = []int{4}
		case n >= 4 && cells[2] == 0:
			k := 3
			for k < n && f.CodeSectionAt(cells[k]) != nil {
				k++
			}
			starts := cells[3:k]
			a5s := cells[k:min(k+len(starts), n)]
			for j, c := range starts {
				cs := CodeStart{Section: f.CodeSectionAt(c).Name, Start: c}
				if j < len(a5s) {
					cs.A5, cs.HasA5 = a5s[j], true
				}
				code = append(code, cs)
			}
			for c := 4; c <= k; c++ {
				where = append(where, c)
			}
		default:
			for k := range n {
				if s := f.CodeSectionAt(cells[k]); s != nil {
					where = append(where, k+1)
					code = append(code, CodeStart{Section: s.Name, Start: cells[k]})
				}
			}
		}
		isCodeCell := map[int]bool{}
		codeIndex := map[int]int{} // cell number -> index in code
		for j, c := range where {
			isCodeCell[c] = true
			codeIndex[c] = j
		}

		// Source file: the string record after the file record (tag 0x1B), or
		// for an assembly unit the unit's first 0x1B record.
		p := frec + 4 + 4*n
		if b[p] != 0x1B {
			q := -1
			for i := frec; i+1 < min(base+length, len(b)); i++ {
				if b[i] == 0x1B && b[i+1] == 0 && (i-base)&1 == 0 {
					q = i
					break
				}
			}
			if q >= 0 {
				p = q
			}
		}
		var files []string
		if b[p] == 0x1B {
			flen := int(u32(p + 2))
			for _, x := range bytes.Split(b[p+6:p+6+flen], []byte{0}) {
				if len(x) > 0 {
					files = append(files, string(x))
				}
			}
		}
		source := ""
		if len(files) > 0 {
			if version >= 3 {
				source = files[len(files)-1]
			} else {
				source = files[0]
			}
		}
		obj := source
		if len(bases) > 0 && len(fsyms) == len(bases) {
			if i := sort.SearchInts(bases, base); i < len(bases) && bases[i] == base {
				obj = fsyms[i].source
			}
		}
		if source == "" {
			source = obj
		}

		nameOf := func(r int) string {
			if s32(r+12) == 0 {
				return ""
			}
			o := r + s32(r+12)
			return string(b[o : o+bytes.IndexByte(b[o:], 0)])
		}
		// The enclosing routine: the nearest ancestor that is a named block with
		// code (not a module record).
		parentName := func(r int) string {
			for p, ok := parent[r]; ok; p, ok = parent[p] {
				if b[p] == 0x04 && u16(p+2) != 0 && s32(p+12) != 0 {
					return nameOf(p)
				}
			}
			return ""
		}
		u := Unit{Offset: base, Source: source, Version: version, Code: code}
		recs := make([]int, 0, len(level))
		for r := range level {
			recs = append(recs, r)
		}
		sort.Ints(recs)
		for _, r := range recs {
			if b[r] == 0x04 && u16(r+2) == 0 {
				continue // a module: no code
			}
			if b[r] == 0x04 && s32(r+12) == 0 {
				continue // unnamed scope block
			}
			cell := u16(r + 28)
			if b[r] != 0x04 || !isCodeCell[cell] {
				return nil, fmt.Errorf("%s: .blocks record not understood at +0x%X", f.Path, r)
			}
			rt := Routine{Name: nameOf(r), Level: level[r],
				Parent: parentName(r), Address: cells[cell-1] + u32(r+30), Length: u32(r + 24),
				Unit: source}
			if j, ok := codeIndex[cell]; ok && j < len(code) && code[j].HasA5 {
				rt.A5, rt.HasA5 = code[j].A5, true
			}
			u.Routines = append(u.Routines, rt)
		}
		if len(u.Routines) == 0 {
			for _, fs := range fsyms {
				if fs.source != obj {
					continue
				}
				for _, s := range fs.syms {
					// COFF type: derived type DT_FCN (2 in bits 4-5) marks a function.
					isFunc := (f.symType(s.Index)>>4)&3 == 2
					u.Symbols = append(u.Symbols, Routine{Name: s.Name, Address: s.Value, Unit: source,
						IsData: !isFunc})
				}
			}
		}
		units = append(units, u)

		if len(bases) > 0 {
			next := -1
			for _, x := range bases {
				if x > base {
					next = x
					break
				}
			}
			if next < 0 {
				break
			}
			base = next
		} else if u32(base+4) == 5 {
			base += length // the assembler does not pad its unit
		} else {
			base += (length + 3) &^ 3
		}
	}
	if len(units) == 0 {
		return nil, fmt.Errorf("%s: .blocks has no unit", f.Path)
	}
	return units, nil
}

// CodeRoutines returns every routine to create as a function: each unit's
// .blocks routines and, for units whose routines .blocks does not list, their
// symbols that lie in a code section. Sorted by address; for an address named
// twice the first unit's name wins.
func (f *File) CodeRoutines() ([]Routine, error) {
	units, err := f.Units()
	if err != nil {
		return nil, err
	}
	seen := map[uint32]bool{}
	var out []Routine
	add := func(r Routine) {
		if !seen[r.Address] {
			seen[r.Address] = true
			out = append(out, r)
		}
	}
	for _, u := range units {
		for _, r := range u.Routines {
			add(r)
		}
	}
	for _, u := range units {
		for _, r := range u.Symbols {
			if f.CodeSectionAt(r.Address) != nil {
				add(r)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	return out, nil
}

// LinkedReloc is a relocation of a non-zero field in a linked executable:
// the word the file holds there is already the final address.
type LinkedReloc struct {
	Reloc
	Want uint32 // the file's word
}

// LinkedRelocations returns the relocations against a defined symbol whose
// field in the file is not zero, for sections that have bytes in the file.
// The linker has already put the symbol's address in such a field, so loaded
// at its linked addresses a correct import leaves the word as the file has it.
// (A relocation against an undefined symbol holds only an addend, which the
// loader rightly adds to the symbol's EXTERNAL stub: _ctype_+1.)
func (f *File) LinkedRelocations() []LinkedReloc {
	var out []LinkedReloc
	for _, r := range f.Relocations() {
		if !r.Defined {
			continue
		}
		if w, ok := f.WordAt(r.VAddr); ok && w != 0 {
			out = append(out, LinkedReloc{Reloc: r, Want: w})
		}
	}
	return out
}
