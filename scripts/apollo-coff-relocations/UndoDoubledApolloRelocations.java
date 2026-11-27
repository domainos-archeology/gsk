/* Stopgap for Apollo COFF executables that keep their relocations ("unbound"
 * /com binaries such as ios_test and edsd).  The ApolloPlugin relocation
 * handler (apollo-12.0) stores symbol + field, but in a linked executable the
 * field already holds the final address, so every relocated word in .text,
 * .unwind, .rwdi and .blocks ends up off by the symbol's address.
 *
 * This puts back the file's own bytes at each relocation whose original value
 * was not zero.  Relocations of a zero field (the transfer vector, .aptv,
 * resolved to EXTERNAL stubs) are left as the loader made them.  Run it once,
 * right after import and before analysis.
 */
//@category Apollo
import ghidra.app.script.GhidraScript;
import ghidra.program.model.reloc.Relocation;
import java.util.Iterator;

public class UndoDoubledApolloRelocations extends GhidraScript {
	@Override
	public void run() throws Exception {
		int restored = 0, kept = 0, other = 0;
		Iterator<Relocation> it = currentProgram.getRelocationTable().getRelocations();
		while (it.hasNext()) {
			Relocation r = it.next();
			byte[] orig = r.getBytes();
			if (orig == null || orig.length != 4) { other++; continue; }
			boolean zero = orig[0] == 0 && orig[1] == 0 && orig[2] == 0 && orig[3] == 0;
			if (zero) { kept++; continue; }
			setBytes(r.getAddress(), orig);
			restored++;
		}
		println("restored " + restored + " relocated words to the file's values; kept " + kept +
			" zero-field relocations (transfer vector); skipped " + other);
	}
}
