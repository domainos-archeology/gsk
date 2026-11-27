package apollocoff

import (
	"os"
	"path/filepath"
	"testing"
)

// The SR10.2 install, when it is on this machine. The full cross-check against
// the source space's coff_compare.py --list (all 1156 m68k files) is run by
// hand; these pin a few known answers.
var install = filepath.Join(os.Getenv("HOME"),
	"src/domainos-archeology/sr10.2-install/install/ri.apollo.os.v.10.2")

func open(t *testing.T, rel string) *File {
	t.Helper()
	p := filepath.Join(install, rel)
	if _, err := os.Stat(p); err != nil {
		t.Skipf("%s not available", p)
	}
	f, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestChnRoutines(t *testing.T) {
	f := open(t, "com/chn")
	rs, err := f.CodeRoutines()
	if err != nil {
		t.Fatal(err)
	}
	want := []Routine{
		{Name: "wt", Level: 2, Parent: "change_name", Address: 0x81F8, Length: 0x18},
		{Name: "appnum", Level: 2, Parent: "change_name", Address: 0x8214, Length: 0x48},
		{Name: "shift_name", Level: 2, Parent: "change_name", Address: 0x825C, Length: 0x50},
		{Name: "err", Level: 2, Parent: "change_name", Address: 0x82AC, Length: 0x2A},
		{Name: "change_name", Level: 1, Address: 0x82DA, Length: 0x6DE},
	}
	if len(rs) != len(want) {
		t.Fatalf("got %d routines, want %d: %+v", len(rs), len(want), rs)
	}
	for i, w := range want {
		g := rs[i]
		if g.Name != w.Name || g.Level != w.Level || g.Parent != w.Parent ||
			g.Address != w.Address || g.Length != w.Length {
			t.Errorf("routine %d = %+v, want %+v", i, g, w)
		}
		if g.Unit != "//us/us/com/fu/src/chn.pas" {
			t.Errorf("routine %d unit = %q", i, g.Unit)
		}
	}
}

func TestWbakNamesRepeatAcrossUnits(t *testing.T) {
	f := open(t, "com/wbak")
	units, err := f.Units()
	if err != nil {
		t.Fatal(err)
	}
	where := map[uint32]string{}
	for _, u := range units {
		for _, r := range u.Routines {
			if r.Name == "wte" {
				where[r.Address] = u.Source
			}
		}
	}
	if len(where) != 2 || where[0x8304] == "" || where[0xA210] == "" || where[0x8304] == where[0xA210] {
		t.Errorf("wte should be at 0x8304 and 0xA210 in different units, got %v", where)
	}
}

func TestLinkedRelocations(t *testing.T) {
	for rel, want := range map[string]int{"com/ios_test": 673, "com/edsd": 113, "com/cpf": 0} {
		if got := len(open(t, rel).LinkedRelocations()); got != want {
			t.Errorf("%s: %d relocations of a non-zero field, want %d", rel, got, want)
		}
	}
}

func TestParseRejectsOtherFiles(t *testing.T) {
	if _, err := Parse("x", []byte("\x7fELF..................")); err == nil {
		t.Error("an ELF header parsed as Apollo COFF")
	}
	// A valid magic with a truncated header must fail, not panic.
	if _, err := Parse("x", append([]byte{0x01, 0x97, 0, 9}, make([]byte, 20)...)); err == nil {
		t.Error("a truncated file parsed")
	}
}
