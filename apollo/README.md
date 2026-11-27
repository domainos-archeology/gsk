# Apollo support for Ghidra

Ghidra support for Apollo DOMAIN/OS binaries, used by the Project Phoebus
spaces through gsk:

- `plugin/`: the ApolloPlugin extension: the Apollo COFF relocation handler
  (`ghidra.apollo.ApolloCoffRelocationHandler`), the SR9 OBJ loader
  (`ghidra.apollo.obj`), and `ReadApolloMapFile.py`.
- `languages/`: the 68000 processor's `68000.ldefs` and `68000.opinion` with the
  `apollo` compiler spec (`68000_apollo.cspec`) on every 68000 variant, and the
  COFF opinion that picks MC68030/apollo for magic 0x197.
- `base-patch/`: the one change to Ghidra itself: `CoffMachineType` gains
  0x197, without which Ghidra's COFF loader rejects Apollo files.
- `install.sh`: installs all three into a Ghidra 12.0 and the user's
  Extensions directory.

## Where it came from

Moved here on 2026-11-27 from branch `apollo-12.0` (head e7c1067039) of the
owner's Ghidra fork, `~/src/domainos-archeology/ghidra` (remote
domainos-archeology/ghidra); this directory starts as that branch's
`Ghidra/Extensions/ApolloPlugin`, `Ghidra/Processors/68000/data/languages/`
files and `CoffMachineType.java` diff against `Ghidra_12.0_build`. The fork's
history of these files (the original plugin and COFF support, the port to 12.0,
the OBJ loader) stays on that branch.

`kit-20261105/` (not in git) is the install kit the source space built from that
branch on 2026-11-05: the patched `Base.jar` (22 MB), the language files, the
ApolloPlugin zip as installed on 2026-11-06, and its `install.sh`. It is a
record; nothing here needs it.

The patched `Base.jar` differs from Ghidra 12.0's own only in
`CoffMachineType.class` (checked entry by entry against the kit's), so it is
rebuilt from the stock jar rather than kept: `base-patch/build-base-jar.sh`
compiles `CoffMachineType.java` from the install's `Base-src.zip` with
`CoffMachineType.patch` applied and puts the class into a copy of the stock
`Base.jar`. `install.sh` does this itself when the installed jar lacks the
Apollo machine type.

## Building and installing

    cd apollo/plugin
    GHIDRA_INSTALL_DIR=/opt/homebrew/Cellar/ghidra/12.0/libexec gradle buildExtension
    # quit Ghidra, then
    apollo/install.sh

The extension is built standalone against the installed Ghidra, as
`ghidra-plugin/` is; it does not need the fork.
