# Apollo COFF imports: relocated words were doubled

**Fixed** in `apollo/plugin` (ApolloCoffRelocationHandler) on 2026-11-27; this
records the defect, which files it hit, and the programs imported before the
fix.

Found 2026-11-27 while checking a report that the gsk import of /com/ios_test
showed `lea 0x20004` where the file has 0x10004.

## What happens

Importing an Apollo COFF executable that still carries relocations stores
`symbol address + field` at every relocation. In a linked executable the
field already holds the final address, so the word comes out off by the
symbol's address:

| file | where | in the file | in Ghidra |
|---|---|---|---|
| /com/ios_test | 0x81da (`lea`) | 0x00010004 | 0x00020004 (+ .data at 0x10000) |
| /com/ios_test | 0x81f0 | 0x00014872 | 0x000290ba (+ .aptv at 0x14848) |
| /com/edsd | 0x81ca | 0x000100d4 | 0x0002016c (+ .aptv at 0x10098) |

Relocations of a zero field (the transfer vector in .aptv, some .rwdi
cells) come out right: 0 + the EXTERNAL stub's address.

## Cause

Not gsk. `ApolloCoffRelocationHandler.relocate()` in the ApolloPlugin
extension, branch `apollo-12.0` of the owner's Ghidra fork (worktree at
`~/src/domainos-archeology/source/tmp/ghidra-12`, installed from
`source/tmp/ghidra-12-dist/ApolloPlugin.zip`):

```java
int addend = memory.getInt(address);
int value = (int) relocationContext.getSymbolAddress(relocation).add(addend).getOffset();
memory.setInt(address, value);
```

That is right for an unlinked object, where the field is an offset. For an
executable (file header flag F_EXEC, 0x2) the field is already
`link-time symbol value + offset`, so the handler should store
`field + (load address of the symbol - its link-time value)`. Loaded at the
linked addresses, as Ghidra does, that leaves resolved symbols unchanged and
still resolves an undefined (value 0) symbol to its EXTERNAL stub.

## How many files

Every Apollo COFF file with a relocation of a non-zero field against a
defined symbol: 256 in the SR10.2 install, listed with counts per section in
`affected-sr10.2.tsv` beside this file, made by `find_affected.py`:

    python3 -I docs/apollo-coff-relocations/find_affected.py $R > affected-sr10.2.tsv

(`$R` is `sr10.2-install/install/ri.apollo.os.v.10.2`.) A first count of 562
also took in relocations against undefined externals with an addend
(`_ctype_+1` in a C program's .data); those fields hold only the addend, and
adding the EXTERNAL stub's address to them is right.

35 of them were in the owner's project on 2026-11-27 (`docs/affected-in-project.tsv`):
/etc/invol (388 in .text), 28 of the 30 /lib programs, and from /com aqdev,
edsd, ios_test, login, prf and send_alarm. /com db, ftp, tcpstat and telnet are
affected but had not been imported. Files whose relocations are all in .aptv
(cpf, crf, date, ...) were not affected.

Most of the affected files have them only in .unwind, .data, .rwdi and
.blocks (wrong data pointers, unwind and block tables); the ones with .text
relocations (ios_test, edsd, /etc/invol, stackd, Xapollo, mkapr, ...) also
have wrong operand addresses in code.

## The fix

`ApolloCoffRelocationHandler` now stores `field + (load address - link-time
value)`, the link-time value being the symbol's value in the COFF symbol table
(0 for an undefined symbol). Checked by importing all 256 files into a scratch
project with the fixed plugin: gsk's import check (below) reports every
relocated word equal to the file's on all 256. With the old plugin it warns on
each of them (ios_test: 673 of 673 words).

gsk checks this on every import of an Apollo COFF file: each word a
relocation against a defined symbol covers is compared with the file, and a
difference is reported as a warning.

## Stopgap (before the fix)

`scripts/apollo-coff-relocations/UndoDoubledApolloRelocations.java` (in its own
folder: Ghidra compiles every .java in a script's folder) puts back the file's
bytes at each relocation whose original value was not zero (Ghidra keeps
the original bytes in its relocation table). Run it right after import,
before analysis:

    gsk program import $R/com/ios_test --folder "/SR 10.2/com" --name <new name>
    gsk -p "/SR 10.2/com/<new name>" script run --save scripts/apollo-coff-relocations/UndoDoubledApolloRelocations.java
    gsk program analyze "/SR 10.2/com/<new name>" --save

Checked on a scratch project: afterwards .text, .unwind and .blocks of
ios_test and edsd match the file byte for byte, and the restored counts
(673 and 113) equal the non-zero-field counts in the list. It cannot fix a
program that has already been analysed in place (the bytes are under
instructions), so affected programs need re-importing under new names.

It needs gsk's `script run` to work in the GUI, which it did not until
commit 8a335d1 (see below); a GhidraHTTP plugin jar built from that commit
or later is needed.

## Two stray programs in the owner's project

The ghidra-skill lead tried to make the corrected imports of ios_test and edsd in the owner's
project with this script and hit a gsk bug: `script run` failed in the GUI
when no CodeBrowser is open (fixed in 8a335d1, needs the plugin jar). The
loop carried on and analysed and saved the two uncorrected imports. I
renamed them so the names do not claim a fix:
`/SR 10.2/com/ios_test-BAD-doubled-relocs` and
`/SR 10.2/com/edsd-BAD-doubled-relocs`. Nothing else was changed. Deleting
them is the owner's decision.
