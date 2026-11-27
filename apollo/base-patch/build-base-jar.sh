#!/bin/sh
# Rebuild the patched Base.jar without building Ghidra: take a stock 12.0
# Base.jar, compile CoffMachineType.java from Ghidra's own Base-src.zip with
# CoffMachineType.patch applied, and put the class into a copy of the jar.
#
#   apollo/base-patch/build-base-jar.sh [GHIDRA_ROOT] OUT.jar
#
# GHIDRA_ROOT is a Ghidra 12.0 install (default: $(brew --prefix ghidra)/libexec).
# The stock jar is Base.jar.orig if install.sh saved one, else Base.jar
# (refused if it already knows 0x197, so a patched jar is never patched again).
# Needs a JDK 21 (JAVA_HOME or javac/jar on PATH) and patch(1).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
case $# in
1) root=$(brew --prefix ghidra)/libexec; out=$1 ;;
2) root=$1; out=$2 ;;
*) echo "usage: $0 [GHIDRA_ROOT] OUT.jar" >&2; exit 2 ;;
esac
bin=${JAVA_HOME:+$JAVA_HOME/bin/}
lib=$root/Ghidra/Features/Base/lib
stock=$lib/Base.jar.orig
[ -f "$stock" ] || stock=$lib/Base.jar
cls=ghidra/app/util/bin/format/coff/CoffMachineType
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
(cd "$work" && unzip -q "$stock" "$cls.class")
if "${bin}javap" -cp "$work" -constants ghidra.app.util.bin.format.coff.CoffMachineType |
	grep -q IMAGE_FILE_MACHINE_APOLLO; then
	echo "$stock already has the Apollo machine type; give a stock Base.jar" >&2; exit 1
fi
mkdir -p "$work/src" "$work/classes"
(cd "$work/src" && unzip -q "$lib/Base-src.zip" "$cls.java")
# The patch is a git diff against Ghidra/Features/Base/src/main/java/...
(cd "$work/src" && patch -p7 < "$here/CoffMachineType.patch" >/dev/null)
cp=$stock
for j in "$root"/Ghidra/Framework/*/lib/*.jar; do cp=$cp:$j; done
"${bin}javac" --release 21 -nowarn -cp "$cp" -d "$work/classes" "$work/src/$cls.java"
cp "$stock" "$out"
(cd "$work/classes" && "${bin}jar" uf "$out" "$cls.class") 2>/dev/null ||
	(cd "$work/classes" && "${bin}jar" uf "$(cd "$(dirname "$out")" && pwd)/$(basename "$out")" "$cls.class")
echo "wrote $out"
