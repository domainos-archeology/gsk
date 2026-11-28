package ghidra.apollo;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.reloc.RelocationTable;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolUtilities;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Builds a linked Apollo COFF image's data region the way the Apollo loader does at run time,
 * and names what is in it.
 *
 * The image holds no bytes for .data (or a library's data sections): the loader fills them
 * from the .rwdi records (kind 0: address.l, length.l, bytes; kind 1: count.l, repeat the
 * previous record's bytes; kind 2: same layout as 0, copies nothing; kind 3: a pad word;
 * lib/pmlib/loader.pas process_rwdi). This analyzer copies the records' bytes, as relocated in
 * Ghidra's .rwdi block, into those sections, with a comment naming the record each run came
 * from, and then:
 *
 *  - every longword a .rwdi relocation covers is a cell: a pointer, labelled after the
 *    relocation's symbol ("strlen_cell"); externals point at their EXTERNAL stub, image
 *    routines at the callee's entry stub, variables and sections at the data;
 *  - every entry stub (ECB) is made a thunk of the routine it enters, so it shows under the
 *    routine's name: the 16-byte forms "lea &lt;A5&gt;,A0; jmp &lt;code&gt;" (41F9 a.l 4EF9 c.l
 *    0000 0000) and "jmp &lt;code&gt;" (4EF9 c.l and 10 zero bytes), recognised only where .rwdi
 *    relocates the operands. A stub that jumps to an odd address (the unit's code start - 1:
 *    a routine optimised away) is labelled orphan_entry_stub instead.
 *
 * It runs once per program (a program property records it), early in auto-analysis.
 */
public class ApolloRwdiAnalyzer extends AbstractAnalyzer {

	static final String NAME = "Apollo rwdi Data and Entry Stubs";
	private static final String DONE_PROPERTY = "Apollo rwdi applied";

	public ApolloRwdiAnalyzer() {
		super(NAME, "Fills an Apollo COFF image's data sections from its .rwdi records, as the " +
			"Apollo loader does, then names the cells and makes each entry stub (ECB) a thunk " +
			"of its routine.", AnalyzerType.BYTE_ANALYZER);
		setPriority(AnalysisPriority.FORMAT_ANALYSIS.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		MemoryBlock rwdi = program.getMemory().getBlock(".rwdi");
		return rwdi != null && rwdi.isInitialized() &&
			"68000".equals(program.getLanguage().getProcessor().toString()) &&
			String.valueOf(program.getExecutableFormat()).contains("COFF");
	}

	private record Record(int kind, Address at, long address, byte[] bytes, long count,
			Address bytesAt) {
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		Options info = program.getOptions(Program.PROGRAM_INFO);
		if (info.getBoolean(DONE_PROPERTY, false)) {
			return true;
		}
		Memory memory = program.getMemory();
		MemoryBlock rwdi = memory.getBlock(".rwdi");
		List<Record> records;
		try {
			records = parse(rwdi);
		}
		catch (Exception e) {
			log.appendMsg("Apollo .rwdi: cannot read the records: " + e.getMessage());
			return false;
		}

		Listing listing = program.getListing();
		RelocationTable relocs = program.getRelocationTable();
		SymbolTable st = program.getSymbolTable();
		// destination address -> symbol name, for each relocated longword copied
		Map<Address, String> cells = new HashMap<>();
		AddressSet written = new AddressSet();
		int copied = 0;
		byte[] last = null;
		Address lastEnd = null;

		for (Record r : records) {
			monitor.checkCancelled();
			try {
				if (r.kind == 0) {
					Address dest = rwdi.getStart().getNewAddress(r.address);
					write(memory, dest, r.bytes);
					written.add(dest, dest.add(Math.max(r.bytes.length, 1) - 1));
					listing.setComment(dest, CommentType.PRE, String.format(
						".rwdi record at %s: %d bytes copied here by the loader", r.at,
						r.bytes.length));
					for (int k = 0; k + 4 <= r.bytes.length; k += 2) {
						for (Relocation rel : relocs.getRelocations(r.bytesAt.add(k))) {
							String sym = rel.getSymbolName();
							cells.put(dest.add(k), sym != null ? sym : "");
						}
					}
					last = r.bytes;
					lastEnd = dest.add(r.bytes.length);
					copied++;
				}
				else if (r.kind == 1 && last != null && lastEnd != null) {
					Address dest = lastEnd;
					for (long i = 1; i < r.count; i++) {
						write(memory, dest, last);
						dest = dest.add(last.length);
					}
					if (r.count > 1) {
						written.add(lastEnd, dest.previous());
						listing.setComment(lastEnd, CommentType.PRE, String.format(
							".rwdi record at %s: the previous record's %d bytes %d more times",
							r.at, last.length, r.count - 1));
					}
					lastEnd = dest;
					copied++;
				}
			}
			catch (Exception e) {
				log.appendMsg(String.format("Apollo .rwdi: record at %s: %s", r.at, e.getMessage()));
			}
		}

		// Entry stubs and cells also live in data sections that have bytes in the file (a C
		// unit's .data): take their relocated longwords too.
		AddressSet scan = new AddressSet(written);
		for (MemoryBlock b : memory.getBlocks()) {
			if (b.isInitialized() && !b.isExecute() && b != rwdi && b.isLoaded() &&
				!b.getName().startsWith(".lines") && !b.getName().startsWith(".blocks") &&
				!b.getName().equals(".unwind") && !b.getName().equals("HEADER")) {
				for (Relocation rel : (Iterable<Relocation>) () -> relocs.getRelocations(
					new AddressSet(b.getStart(), b.getEnd()))) {
					String sym = rel.getSymbolName();
					cells.putIfAbsent(rel.getAddress(), sym != null ? sym : "");
					scan.add(b.getStart(), b.getEnd());
				}
			}
		}
		AddressSet stubRanges = new AddressSet();
		int[] stubs = entryStubs(program, scan, cells, stubRanges, monitor, log);

		int cellCount = 0;
		for (Map.Entry<Address, String> c : cells.entrySet()) {
			Address a = c.getKey();
			if (stubRanges.contains(a)) {
				continue; // an entry stub's operand, not a cell
			}
			try {
				if (listing.getDefinedDataContaining(a) == null &&
					listing.getInstructionContaining(a) == null) {
					listing.createData(a, PointerDataType.dataType);
				}
				String name = c.getValue();
				if (name.isEmpty() || name.startsWith(".")) {
					// Relocated against a section symbol (.data, .text): a pointer into the
					// image's own section. Name it after what it points at, if that has a
					// real name (send_alarm's cell for 'lists', past A5+32767).
					name = pointedName(program, a);
				}
				if (name != null && !name.isEmpty()) {
					st.createLabel(a, SymbolUtilities.replaceInvalidChars(name, true) + "_cell",
						SourceType.ANALYSIS);
				}
				cellCount++;
			}
			catch (Exception e) {
				// a label that already exists, or data already defined there
			}
		}


		info.setBoolean(DONE_PROPERTY, true);
		ghidra.util.Msg.info(this, String.format(
			"Apollo rwdi: %d records applied, %d cells named, %d entry stubs made thunks, " +
				"%d orphan entry stubs", copied, cellCount, stubs[0], stubs[1]));
		log.appendMsg(String.format(
			"Apollo .rwdi: %d records applied, %d cells named, %d entry stubs made thunks, " +
				"%d orphan entry stubs",
			copied, cellCount, stubs[0], stubs[1]));
		return true;
	}

	private static String pointedName(Program program, Address cell) {
		try {
			long v = program.getMemory().getInt(cell) & 0xffffffffL;
			Address to = cell.getNewAddress(v);
			ghidra.program.model.symbol.Symbol s = program.getSymbolTable().getPrimarySymbol(to);
			if (s != null && s.getSource() != SourceType.DEFAULT && !s.getName().startsWith(".")) {
				return s.getName();
			}
		}
		catch (Exception e) {
			// not readable or not an address
		}
		return null;
	}

	private static void write(Memory memory, Address dest, byte[] bytes) throws Exception {
		MemoryBlock block = memory.getBlock(dest);
		if (block == null) {
			throw new IllegalArgumentException("no memory at " + dest);
		}
		if (!block.isInitialized()) {
			block = memory.convertToInitialized(block, (byte) 0);
		}
		memory.setBytes(dest, bytes);
	}

	private static List<Record> parse(MemoryBlock rwdi) throws Exception {
		List<Record> out = new ArrayList<>();
		long size = rwdi.getSize();
		byte[] d = new byte[(int) size];
		rwdi.getBytes(rwdi.getStart(), d);
		int o = 0;
		while (o + 2 <= d.length) {
			int kind = u16(d, o);
			Address at = rwdi.getStart().add(o);
			if (kind == 1 && o + 6 <= d.length) {
				out.add(new Record(1, at, 0, null, u32(d, o + 2), null));
				o += 6;
			}
			else if (kind == 3) {
				o += 2;
			}
			else if ((kind == 0 || kind == 2) && o + 10 <= d.length) {
				long addr = u32(d, o + 2);
				int n = (int) u32(d, o + 6);
				if (n < 0 || o + 10 + n > d.length) {
					break;
				}
				byte[] bytes = new byte[n];
				System.arraycopy(d, o + 10, bytes, 0, n);
				if (kind == 0) {
					out.add(new Record(0, at, addr, bytes, 0, at.add(10)));
				}
				o += 10 + n + (n & 1);
			}
			else {
				break;
			}
		}
		return out;
	}

	private static int u16(byte[] d, int o) {
		return ((d[o] & 0xff) << 8) | (d[o + 1] & 0xff);
	}

	private static long u32(byte[] d, int o) {
		return ((long) (d[o] & 0xff) << 24) | ((d[o + 1] & 0xff) << 16) | ((d[o + 2] & 0xff) << 8) |
			(d[o + 3] & 0xff);
	}

	/**
	 * Find the entry stubs in what .rwdi wrote and make each a thunk of its routine.
	 * Returns {thunks, orphans}.
	 */
	private int[] entryStubs(Program program, AddressSetView written, Map<Address, String> cells,
			AddressSet stubRanges, TaskMonitor monitor, MessageLog log) throws CancelledException {
		Memory memory = program.getMemory();
		Listing listing = program.getListing();
		int thunks = 0, orphans = 0;
		for (var range : written) {
			Address a = range.getMinAddress();
			while (a.compareTo(range.getMaxAddress()) <= 0) {
				monitor.checkCancelled();
				byte[] b = new byte[16];
				int n;
				try {
					n = memory.getBytes(a, b);
				}
				catch (Exception e) {
					n = 0;
				}
				int codeLen = 0;
				long target = 0;
				String form = null;
				if (n == 16 && u16(b, 0) == 0x41F9 && u16(b, 6) == 0x4EF9 && zero(b, 12, 16) &&
					cells.containsKey(a.add(2)) && cells.containsKey(a.add(8))) {
					codeLen = 12;
					target = u32(b, 8);
					form = "lea A5,A0; jmp";
				}
				else if (n == 16 && u16(b, 0) == 0x4EF9 && zero(b, 6, 16) &&
					cells.containsKey(a.add(2))) {
					codeLen = 6;
					target = u32(b, 2);
					form = "jmp only";
				}
				if (form == null) {
					a = a.add(2);
					continue;
				}
				try {
					stub(program, a, codeLen, target, form);
					stubRanges.add(a, a.add(15));
					if ((target & 1) != 0) {
						orphans++;
					}
					else {
						thunks++;
					}
				}
				catch (Exception e) {
					log.appendMsg("Apollo rwdi: entry stub at " + a + ": " + e.getMessage());
					ghidra.util.Msg.warn(this, "Apollo rwdi: entry stub at " + a + ": " + e);
				}
				a = a.add(16);
			}
		}
		return new int[] { thunks, orphans };
	}

	private static boolean zero(byte[] b, int from, int to) {
		for (int i = from; i < to; i++) {
			if (b[i] != 0) {
				return false;
			}
		}
		return true;
	}

	private void stub(Program program, Address a, int codeLen, long target, String form)
			throws Exception {
		Listing listing = program.getListing();
		Address code = a.getNewAddress(target);
		listing.clearCodeUnits(a, a.add(15), false);
		if ((target & 1) != 0) {
			program.getSymbolTable()
					.createLabel(a, "orphan_entry_stub", SourceType.ANALYSIS);
			listing.setComment(a, CommentType.PLATE, String.format(
				"entry stub (%s) to 0x%X, an odd address: its unit's code start - 1, no " +
					"routine (one optimised away, as the source space reads it)", form, target));
			listing.createData(a, new ArrayDataType(ByteDataType.dataType, 16, 1));
			return;
		}
		if (program.getMemory().getBlock(code) == null ||
			!program.getMemory().getBlock(code).isExecute()) {
			throw new IllegalArgumentException(
				String.format("jumps to 0x%X, outside the code", target));
		}
		Function routine = program.getFunctionManager().getFunctionAt(code);
		if (routine == null) {
			new DisassembleCommand(code, null, true).applyTo(program, TaskMonitor.DUMMY);
			CreateFunctionCmd cmd = new CreateFunctionCmd(code);
			cmd.applyTo(program, TaskMonitor.DUMMY);
			routine = cmd.getFunction();
		}
		AddressSet body = new AddressSet(a, a.add(codeLen - 1));
		// Follow flow inside the stub only: lea, then the jmp, which leaves it.
		new DisassembleCommand(a, body, true).applyTo(program, TaskMonitor.DUMMY);
		Function existing = program.getFunctionManager().getFunctionAt(a);
		if (existing != null) {
			// the COFF loader makes a one-address function at a routine's symbol, which
			// is its entry stub
			existing.setBody(body);
			if (routine != null && !existing.isThunk()) {
				existing.setThunkedFunction(routine);
			}
		}
		else if (routine != null) {
			program.getFunctionManager().createThunkFunction(null, program.getGlobalNamespace(),
				a, body, routine, SourceType.ANALYSIS);
		}
		listing.createData(a.add(codeLen), new ArrayDataType(ByteDataType.dataType,
			16 - codeLen, 1));
		listing.setComment(a, CommentType.PLATE, String.format("entry stub (%s) of %s", form,
			routine != null ? routine.getName(true) : String.format("0x%X", target)));
	}
}
