#!/bin/sh
# Install the Apollo support into a Homebrew (or other) Ghidra 12.0 and the
# user's settings.  Quit Ghidra first.  Originals are kept as *.orig, once.
#
#   apollo/install.sh [GHIDRA_ROOT]      (default: $(brew --prefix ghidra)/libexec)
#
# What it installs:
#   - Base.jar with CoffMachineType knowing 0x197: built from the stock jar
#     by base-patch/build-base-jar.sh, unless it already knows it;
#   - the 68000 language files (languages/): the apollo compiler spec on every
#     variant and the COFF opinion that picks it;
#   - the ApolloPlugin extension: $APOLLO_PLUGIN_ZIP, else the newest zip in plugin/dist/
#     (build it with: cd apollo/plugin && GHIDRA_INSTALL_DIR=... gradle buildExtension).
# A brew upgrade or reinstall undoes the first two; run this again (12.0 only).
set -eu
[ -n "${JAVA_HOME:-}" ] || JAVA_HOME=$(cat "$HOME/Library/ghidra/ghidra_12.0_PUBLIC/java_home.save" 2>/dev/null || true)
export JAVA_HOME
here=$(cd "$(dirname "$0")" && pwd)
root=${1:-$(brew --prefix ghidra)/libexec}
grep -q '^application.version=12.0$' "$root/Ghidra/application.properties" ||
	{ echo "not Ghidra 12.0: $root" >&2; exit 1; }
if pgrep -f 'ghidra\.Ghidra ghidra\.GhidraRun' >/dev/null 2>&1; then
	echo "Ghidra is running; quit it first" >&2; exit 1
fi
zip=${APOLLO_PLUGIN_ZIP:-$(ls -t "$here"/plugin/dist/*_ApolloPlugin.zip 2>/dev/null | head -1)}
[ -n "$zip" ] || { echo "no ApolloPlugin zip in $here/plugin/dist; build it first" >&2; exit 1; }

jar=$root/Ghidra/Features/Base/lib/Base.jar
if unzip -p "$jar" ghidra/app/util/bin/format/coff/CoffMachineType.class | grep -q 'IMAGE_FILE_MACHINE_APOLLO'; then
	echo "Base.jar already knows Apollo COFF"
else
	[ -f "$jar.orig" ] || cp "$jar" "$jar.orig"
	"$here/base-patch/build-base-jar.sh" "$root" "$jar.new"
	mv "$jar.new" "$jar"
	echo "installed patched Base.jar"
fi
lang=$root/Ghidra/Processors/68000/data/languages
for f in 68000.opinion 68000.ldefs 68000_apollo.cspec; do
	[ -f "$lang/$f" ] && [ ! -f "$lang/$f.orig" ] && cp "$lang/$f" "$lang/$f.orig"
	cp "$here/languages/$f" "$lang/$f"
done
ext=$HOME/Library/ghidra/ghidra_12.0_PUBLIC/Extensions
mkdir -p "$ext"
if [ -d "$ext/ApolloPlugin" ]; then
	backup=$here/installed-backup-$(date +%Y%m%d%H%M%S)
	mkdir -p "$backup" && cp -Rp "$ext/ApolloPlugin" "$backup/"
	echo "previous ApolloPlugin saved in $backup"
	rm -rf "$ext/ApolloPlugin"
fi
(cd "$ext" && unzip -q "$zip")
echo "installed $(basename "$zip") into $ext; start Ghidra"
