/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.apollo.obj;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.util.*;

import ghidra.app.util.MemoryBlockUtils;
import ghidra.framework.options.Options;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.*;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.database.sourcemap.SourceFile;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.reloc.Relocation.Status;
import ghidra.program.model.symbol.*;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Loads an Apollo pre-SR10 "OBJ" object module (see {@link ApolloObj}).
 * <p>
 * Layout.  The SR10 loader maps the file and allocates fresh storage for the
 * sections the file holds no bytes for; both addresses are chosen at run time.
 * Here the module body (file offset 0x20) is at {@link #BODY_BASE}, so a
 * section the file holds bytes for is at BODY_BASE + its file offset field,
 * and a routine at BODY_BASE + its routine table code offset; the Aegis
 * header is the 32 bytes before it.  The other sections follow from
 * BODY_BASE + the body length rounded up to 64K, in section order, each
 * aligned as its flags say.  (These are the addresses of apollo_obj.py's
 * ObjImage plus BODY_BASE.)  The init records build those sections, and their
 * relocations are applied: a section or defined symbol adds its address; an
 * undefined symbol (resolved by the loader through the KGT) adds nothing and
 * the longword gets an external reference instead.
 * <p>
 * Markup: a function per routine table record, named from its DEBUG$ record;
 * each entry stub disassembled as a thunk of its routine; defined symbols as
 * labels (those the binder did not hide as exports); undefined symbols
 * as externals (functions when some code calls through a cell holding one);
 * relocated longwords as pointers, the cells holding an external labelled
 * with its name; A5 (and A0 at an entry routine's start) set over each
 * routine to its module's A5; DEBUG$ line tables as source map entries; the
 * headers and tables as structures.  A version 2 module has no routine table:
 * its stubs ({@code jmp <code>}, the routine's A5, its DEBUG$ records) list
 * the stubbed routines instead, and an entry routine gets A0 = its stub.
 */
public class ApolloObjLoader extends AbstractProgramWrapperLoader {

	public static final String OBJ_NAME = "Apollo OBJ (pre-SR10 object module)";
	public static final long BODY_BASE = 0x100000L;
	public static final String LANGUAGE_ID = "68000:BE:32:MC68030";
	public static final String COMPILER_SPEC_ID = "apollo";
	public static final int RELOC_TYPE = 2;	// init record kind 2
	private static final long MAX_FILE = 64L << 20;

	@Override
	public String getName() {
		return OBJ_NAME;
	}

	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		List<LoadSpec> specs = new ArrayList<>();
		long len = provider.length();
		if (len < ApolloObj.AEGIS_HEADER + 32 + ApolloObj.MODULE_HEADER_SIZE || len > MAX_FILE) {
			return specs;
		}
		if (!ApolloObj.looksLikeObj(provider.readBytes(0, ApolloObj.AEGIS_HEADER + 32))) {
			return specs;
		}
		try {
			new ApolloObj(provider.readBytes(0, len));
		}
		catch (IOException | RuntimeException e) {
			return specs;
		}
		LanguageCompilerSpecPair pair = languagePair();
		if (pair != null) {
			specs.add(new LoadSpec(this, BODY_BASE, pair, true));
		}
		else {
			specs.add(new LoadSpec(this, BODY_BASE, true));
		}
		return specs;
	}

	private LanguageCompilerSpecPair languagePair() {
		LanguageService ls = getLanguageService();
		LanguageID lid = new LanguageID(LANGUAGE_ID);
		try {
			LanguageDescription ld = ls.getLanguageDescription(lid);
			String cs = "default";
			for (CompilerSpecDescription d : ld.getCompatibleCompilerSpecDescriptions()) {
				if (d.getCompilerSpecID().getIdAsString().equals(COMPILER_SPEC_ID)) {
					cs = COMPILER_SPEC_ID;
				}
			}
			return new LanguageCompilerSpecPair(lid, new CompilerSpecID(cs));
		}
		catch (LanguageNotFoundException e) {
			return null;
		}
	}

	@Override
	protected void load(Program program, ImporterSettings settings)
			throws CancelledException, IOException {
		ByteProvider provider = settings.provider();
		ApolloObj obj = new ApolloObj(provider.readBytes(0, provider.length()));
		FileBytes fileBytes =
			MemoryBlockUtils.createFileBytes(program, provider, settings.monitor());
		try {
			new Builder(program, obj, fileBytes, settings.log(), settings.monitor()).build();
		}
		catch (CancelledException | IOException e) {
			throw e;
		}
		catch (Exception e) {
			throw new IOException(e);
		}
	}

	/** One load. */
	private static class Builder {
		final Program program;
		final ApolloObj obj;
		final FileBytes fileBytes;
		final MessageLog log;
		final TaskMonitor monitor;
		final AddressSpace space;
		final Memory memory;
		final SymbolTable symtab;
		final Listing listing;
		final FunctionManager fm;
		final Map<Integer, Long> sectAddr = new HashMap<>();
		final Map<Integer, ExternalLocation> externals = new HashMap<>();
		final Set<Long> calledCells = new HashSet<>();	// ApolloObj.key of cells called through
		final Set<Integer> stubSections = new HashSet<>();
		final Set<Long> stubOperands = new HashSet<>();
		final Map<Long, String> stubFields = new HashMap<>();	// v2 stub longwords
		final Map<Long, ApolloObj.Stub> v2StubOf = new HashMap<>();	// key(code) -> stub
		final Map<Long, Function> routineFunc = new HashMap<>();	// key(code section, offset)

		Builder(Program program, ApolloObj obj, FileBytes fileBytes, MessageLog log,
				TaskMonitor monitor) {
			this.program = program;
			this.obj = obj;
			this.fileBytes = fileBytes;
			this.log = log;
			this.monitor = monitor;
			this.space = program.getAddressFactory().getDefaultAddressSpace();
			this.memory = program.getMemory();
			this.symtab = program.getSymbolTable();
			this.listing = program.getListing();
			this.fm = program.getFunctionManager();
		}

		Address addr(long a) {
			return space.getAddress(a);
		}

		Address at(int sect, long off) {
			Long b = sectAddr.get(sect);
			return b == null ? null : addr(b + off);
		}

		void build() throws Exception {
			for (ApolloObj.Stub st : obj.stubs) {
				stubSections.add(st.section());
				stubOperands.add(ApolloObj.key(st.section(), st.offset() + 2));
				if (st.v2()) {
					stubFields.put(ApolloObj.key(st.section(), st.offset() + 6), "the routine's A5");
					stubFields.put(ApolloObj.key(st.section(), st.offset() + 12),
						"the routine's DEBUG$ records");
					v2StubOf.putIfAbsent(ApolloObj.key(st.codeSection(), st.codeOffset()), st);
				}
				else if (st.hasA5()) {
					stubOperands.add(ApolloObj.key(st.section(), st.offset() + 8));
				}
			}
			for (ApolloObj.Routine r : obj.routines) {
				if (r.hasA5()) {
					for (int[] c : obj.cellCalls(r)) {
						calledCells.add(ApolloObj.key(r.a5Section, r.a5Offset + c[2]));
					}
				}
			}
			monitor.setMessage("Apollo OBJ: memory");
			createBlocks();
			monitor.checkCancelled();
			createExternals();
			monitor.setMessage("Apollo OBJ: relocations");
			applyRelocations();
			monitor.setMessage("Apollo OBJ: symbols");
			defineSymbols();
			monitor.setMessage("Apollo OBJ: routines");
			createRoutines();
			monitor.checkCancelled();
			createStubs();
			monitor.setMessage("Apollo OBJ: literals");
			markLiterals();
			markCells();
			markStart();
			markHeaders();
			programInfo();
		}

		// -- memory
		void createBlocks() throws Exception {
			Set<Integer> codeSections = new HashSet<>();
			for (ApolloObj.Routine r : obj.routines) {
				if (r.section != null) {
					codeSections.add(r.section.index);
				}
			}
			// the Aegis header, just before the body
			createFileBlock("AEGIS_HEADER", BODY_BASE - ApolloObj.AEGIS_HEADER, 0,
				ApolloObj.AEGIS_HEADER, true, false, false, "Aegis file header");
			// in-file sections at the body base + their offset; the rest of
			// the body (headers and tables) in blocks of its own
			List<ApolloObj.Section> inFile = new ArrayList<>();
			for (ApolloObj.Section s : obj.sections.values()) {
				if (s.inFile()) {
					inFile.add(s);
				}
			}
			inFile.sort(Comparator.comparingLong(s -> s.offset));
			long pos = 0;
			long bodyEnd = obj.body.length;
			for (ApolloObj.Section s : inFile) {
				sectAddr.put(s.index, BODY_BASE + s.offset);
				if (s.size == 0) {
					continue;
				}
				if (s.offset > pos) {
					gapBlock(pos, s.offset);
				}
				boolean debug = s.name.equals("DEBUG$");
				boolean code = !debug && (s.name.equals("PROCEDURE$") ||
					(s.flags & ApolloObj.SECT_CODE) != 0 || codeSections.contains(s.index));
				if (s.offset < pos) {
					log.appendMsg("Apollo OBJ: section " + s.name + " overlaps another; skipped");
					continue;
				}
				createFileBlock(s.name, BODY_BASE + s.offset, ApolloObj.AEGIS_HEADER + s.offset,
					s.size, true, !code && !debug, code || stubSections.contains(s.index),
					sectionComment(s));
				pos = s.offset + s.size;
			}
			if (pos < bodyEnd) {
				gapBlock(pos, bodyEnd);
			}
			// the sections the loader allocates, after the body
			long va = BODY_BASE + ((obj.bodyLength + 0xFFFF) & ~0xFFFFL);
			for (ApolloObj.Section s : obj.sections.values()) {
				if (s.inFile()) {
					continue;
				}
				long a = s.alignment();
				va = (va + a - 1) / a * a;
				sectAddr.put(s.index, va);
				if (s.size > 0) {
					byte[] img = obj.images.get(s.index);
					MemoryBlock b = createBlock(s.name, addr(va),
						() -> memory.createInitializedBlock(blockName(s.name), addr(sectAddr.get(s.index)),
							new ByteArrayInputStream(img), img.length, monitor, false));
					if (b != null && !s.name.equals("DATA$")) {
						// a named data section (a C global, a Pascal named section)
						label(b.getStart(), s.name);
					}
					if (b != null) {
						b.setPermissions(true, true, stubSections.contains(s.index));
						b.setComment(sectionComment(s));
						b.setSourceName("Apollo OBJ init records");
					}
				}
				va += s.size;
			}
		}

		String sectionComment(ApolloObj.Section s) {
			StringBuilder sb = new StringBuilder(String.format("section %d, flags 0x%04X", s.index, s.flags));
			if (s.inFile()) {
				sb.append(String.format(", body+0x%X", s.offset));
			}
			if ((s.flags & ApolloObj.SECT_ZERO_FILL) != 0) {
				sb.append(", zero-filled");
			}
			if ((s.flags & ApolloObj.SECT_OVERLAY) != 0) {
				sb.append(", overlay (shared by name)");
			}
			if ((s.flags & ApolloObj.SECT_INSTALL) != 0) {
				sb.append(", name installed in the KGT");
			}
			return sb.toString();
		}

		void gapBlock(long from, long to) throws Exception {
			String name;
			if (from == 0) {
				name = "OBJ_HEADER";
			}
			else if (from <= obj.modhdrOffset && obj.modhdrOffset < to) {
				name = "OBJ_TABLES";
			}
			else {
				name = "OBJ_BODY";
			}
			createFileBlock(name, BODY_BASE + from, ApolloObj.AEGIS_HEADER + from, to - from, true,
				false, false, String.format("body+0x%X..0x%X", from, to));
		}

		interface BlockMaker {
			MemoryBlock make() throws Exception;
		}

		final Set<String> blockNames = new HashSet<>();

		String blockName(String name) {
			String n = name.isEmpty() ? "NONAME" : name;
			String u = n;
			for (int i = 1; blockNames.contains(u); i++) {
				u = n + "_" + i;
			}
			return u;
		}

		MemoryBlock createBlock(String name, Address start, BlockMaker m) {
			try {
				MemoryBlock b = m.make();
				blockNames.add(b.getName());
				return b;
			}
			catch (Exception e) {
				log.appendMsg("Apollo OBJ: block " + name + " at " + start + ": " + e.getMessage());
				return null;
			}
		}

		void createFileBlock(String name, long va, long fileOff, long size, boolean r, boolean w,
				boolean x, String comment) {
			MemoryBlock b = createBlock(name, addr(va), () -> memory.createInitializedBlock(
				blockName(name), addr(va), fileBytes, fileOff, size, false));
			if (b != null) {
				b.setPermissions(r, w, x);
				b.setComment(comment);
				b.setSourceName("Apollo OBJ");
			}
		}

		// -- externals and relocations
		void createExternals() throws Exception {
			ExternalManager em = program.getExternalManager();
			Map<Integer, Boolean> called = new HashMap<>();
			for (ApolloObj.Reloc r : obj.relocs) {
				if (calledCells.contains(ApolloObj.key(r.section(), r.offset()))) {
					called.put(r.index(), true);
				}
			}
			for (ApolloObj.Symbol s : obj.symbols.values()) {
				if (s.defined()) {
					continue;
				}
				String name = cleanName(s.name);
				try {
					ExternalLocation loc = called.containsKey(s.index)
							? em.addExtFunction(Library.UNKNOWN, name, null, SourceType.IMPORTED)
							: em.addExtLocation(Library.UNKNOWN, name, null, SourceType.IMPORTED);
					externals.put(s.index, loc);
				}
				catch (Exception e) {
					log.appendMsg("Apollo OBJ: external " + name + ": " + e.getMessage());
				}
			}
		}

		void applyRelocations() throws Exception {
			for (ApolloObj.Reloc r : obj.relocs) {
				monitor.checkCancelled();
				Address a = at(r.section(), r.offset());
				if (a == null || memory.getBlock(a) == null) {
					log.appendMsg("Apollo OBJ: relocation outside memory: " +
						obj.indexName(r.section()) + "+" + Long.toHexString(r.offset()));
					continue;
				}
				byte[] orig = new byte[4];
				memory.getBytes(a, orig);
				long[] values = { r.index() };
				String sym = obj.indexName(r.index());
				Long target = targetAddress(r.index());
				if (target != null) {
					int v = memory.getInt(a);
					memory.setInt(a, (int) (v + target));
					program.getRelocationTable()
							.add(a, Status.APPLIED, RELOC_TYPE, values, orig, sym);
				}
				else if (obj.symbols.containsKey(r.index())) {
					// an undefined symbol: the loader stores its KGT address
					program.getRelocationTable()
							.add(a, Status.PARTIAL, RELOC_TYPE, values, orig, sym);
				}
				else {
					program.getRelocationTable()
							.add(a, Status.FAILURE, RELOC_TYPE, values, orig, sym);
					log.appendMsg("Apollo OBJ: relocation against unknown index " + r.index());
				}
			}
		}

		/** The address of section or defined symbol i, or null (undefined). */
		Long targetAddress(int i) {
			if (obj.sections.containsKey(i)) {
				return sectAddr.get(i);
			}
			ApolloObj.Symbol s = obj.symbols.get(i);
			if (s != null && s.defined() && sectAddr.containsKey(s.section)) {
				return sectAddr.get(s.section) + s.value;
			}
			return null;
		}

		// -- symbols
		void defineSymbols() {
			for (ApolloObj.Symbol s : obj.symbols.values()) {
				if (!s.defined()) {
					continue;
				}
				Address a = at(s.section, s.value);
				if (a == null) {
					continue;
				}
				label(a, s.name);
				if (!s.hidden()) {
					symtab.addExternalEntryPoint(a);
				}
			}
		}

		Symbol label(Address a, String name) {
			try {
				return symtab.createLabel(a, cleanName(name), SourceType.IMPORTED);
			}
			catch (Exception e) {
				log.appendMsg("Apollo OBJ: label " + name + " at " + a + ": " + e.getMessage());
				return null;
			}
		}

		static String cleanName(String n) {
			if (n == null || n.isBlank()) {
				return "unnamed";
			}
			return SymbolUtilities.replaceInvalidChars(n.trim(), true);
		}

		// -- routines
		void createRoutines() throws Exception {
			Register a5 = program.getRegister("A5");
			Register a0 = program.getRegister("A0");
			ProgramContext ctx = program.getProgramContext();
			ghidra.program.model.sourcemap.SourceFileManager sfm = program.getSourceFileManager();
			Map<Integer, SourceFile> files = new HashMap<>();
			for (ApolloObj.Routine r : obj.routines) {
				monitor.checkCancelled();
				if (r.section == null) {
					log.appendMsg(String.format("Apollo OBJ: routine %s at body+0x%X is in no section",
						r.name, r.code));
					continue;
				}
				Address start = at(r.section.index, r.sectionOffset);
				if (memory.getBlock(start) == null) {
					continue;
				}
				String name = r.name != null ? cleanName(r.name) : null;
				Function f = fm.getFunctionAt(start);
				if (f == null) {
					try {
						f = fm.createFunction(name, start, new AddressSet(start),
							name != null ? SourceType.IMPORTED : SourceType.DEFAULT);
					}
					catch (Exception e) {
						log.appendMsg("Apollo OBJ: function " + name + " at " + start + ": " +
							e.getMessage());
					}
				}
				if (f != null) {
					routineFunc.put(ApolloObj.key(r.section.index, r.sectionOffset), f);
				}
				listing.setComment(start, CommentType.PLATE, routineComment(r));
				// the module's A5 over the routine; an entry routine gets it in A0
				if (r.hasA5() && sectAddr.containsKey(r.a5Section)) {
					BigInteger v = BigInteger.valueOf(sectAddr.get(r.a5Section) + r.a5Offset);
					Address end = start.add(Math.max(1, r.end - r.code) - 1);
					ctx.setRegisterValue(start, end, new RegisterValue(a5, v));
					if (r.entry()) {
						ctx.setRegisterValue(start, start, new RegisterValue(a0, v));
					}
					ApolloObj.Stub st =
						v2StubOf.get(ApolloObj.key(r.section.index, r.sectionOffset));
					if (st != null && sectAddr.containsKey(st.section())) {
						// a version 2 routine entered through its stub has A0 = the stub
						ctx.setRegisterValue(start, start, new RegisterValue(a0,
							BigInteger.valueOf(sectAddr.get(st.section()) + st.offset())));
					}
				}
				// line numbers: one source file per module (its name is not recorded);
				// statements are clipped to the routine, and one that overlaps an
				// entry already made is left out
				if (r.firstLine != null && r.module >= 0) {
					SourceFile sf = files.get(r.module);
					try {
						if (sf == null) {
							sf = new SourceFile("/" + cleanName(obj.name) + "/module_" + r.module);
							sfm.addSourceFile(sf);
							files.put(r.module, sf);
						}
					}
					catch (Exception e) {
						log.appendMsg("Apollo OBJ: source file: " + e.getMessage());
						sf = null;
					}
					long size = r.end - r.code;
					for (long[] ln : sf == null ? List.<long[]> of() : r.lines()) {
						long lo = ln[1], hi = Math.min(ln[2], size);
						if (hi <= lo) {
							continue;
						}
						try {
							sfm.addSourceMapEntry(sf, (int) ln[0], start.add(lo), hi - lo);
						}
						catch (Exception e) {
							lineOverlaps++;
						}
					}
				}
			}
			if (lineOverlaps > 0) {
				log.appendMsg("Apollo OBJ: " + lineOverlaps +
					" line table statements overlap others and are not in the source map");
			}
		}

		int lineOverlaps;

		String routineComment(ApolloObj.Routine r) {
			StringBuilder sb = new StringBuilder();
			sb.append(r.name != null ? r.name : "(no name)");
			if (r.flags != 0 || obj.version != 2) {
				sb.append(String.format("\nApollo routine table: flags 0x%04X%s", r.flags,
					r.entry() ? " (entered through a stub; A5 from A0)" : ""));
			}
			else {
				sb.append("\nApollo version 2 routine, from its stub");
			}
			if (r.saveMask != 0) {
				sb.append(String.format("\nregister save area (A6%+d): %s", r.saveOffset,
					String.join("/", r.savedRegisters())));
			}
			if (r.params != null) {
				List<String> ps = new ArrayList<>();
				for (int p : r.params) {
					ps.add(p == 0 ? "ref" : Integer.toString(p));
				}
				sb.append("\nparameters: ").append(ps.isEmpty() ? "none" : String.join(", ", ps));
			}
			if (r.firstLine != null) {
				sb.append(String.format("\nline %d, code length 0x%X", r.firstLine,
					r.length != null ? r.length : 0));
			}
			if (r.hasA5()) {
				sb.append(String.format("\nmodule %d, A5 = %s+0x%X (%s)", r.module,
					obj.indexName(r.a5Section), r.a5Offset, r.a5How));
			}
			return sb.toString();
		}

		// -- literal data after a routine's code
		/**
		 * A routine's line record gives its code length; the bytes from there to the next
		 * routine are its literals (strings, constants, case tables), which analysis would
		 * otherwise disassemble. Make them data: runs of four or more printable characters
		 * (with a NUL after them, if there is one) as char arrays, the rest as byte arrays.
		 * Ranges that already hold code or data are left alone.
		 */
		void markLiterals() throws Exception {
			int marked = 0;
			for (ApolloObj.Routine r : obj.routines) {
				monitor.checkCancelled();
				if (r.section == null || r.length == null || r.length <= 0) {
					continue;
				}
				long size = r.end - r.code;
				if (size <= r.length) {
					continue;
				}
				Address start = at(r.section.index, r.sectionOffset);
				Address from = start.add(r.length);
				Address to = start.add(size - 1);
				if (memory.getBlock(from) == null || memory.getBlock(to) == null ||
					!memory.getBlock(from).equals(memory.getBlock(to))) {
					continue;
				}
				AddressSet range = new AddressSet(from, to);
				if (listing.getInstructions(range, true).hasNext() ||
					listing.getDefinedData(range, true).hasNext()) {
					continue;
				}
				byte[] b = new byte[(int) (size - r.length)];
				int n = memory.getBytes(from, b);
				int i = 0, gap = 0;
				try {
					while (i < n) {
						int j = i;
						while (j < n && b[j] >= 0x20 && b[j] < 0x7f) {
							j++;
						}
						if (j - i >= 4) {
							if (i > gap) {
								literalArray(from.add(gap), ByteDataType.dataType, i - gap);
							}
							int len = j - i + (j < n && b[j] == 0 ? 1 : 0);
							literalArray(from.add(i), CharDataType.dataType, len);
							i += len;
							gap = i;
						}
						else {
							i = j + 1;
						}
					}
					if (n > gap) {
						literalArray(from.add(gap), ByteDataType.dataType, n - gap);
					}
					marked++;
				}
				catch (Exception e) {
					log.appendMsg("Apollo OBJ: literals of " + r.name + " at " + from + ": " +
						e.getMessage());
				}
			}
			if (marked > 0) {
				log.appendMsg("Apollo OBJ: literal data after the code of " + marked +
					" routines marked as data");
			}
		}

		private void literalArray(Address a, DataType type, int count) throws Exception {
			listing.createData(a, new ArrayDataType(type, count, 1));
		}

		// -- entry stubs
		void createStubs() throws Exception {
			if (obj.stubs.isEmpty()) {
				return;
			}
			AddressSet all = new AddressSet();
			for (ApolloObj.Stub st : obj.stubs) {
				Address a = at(st.section(), st.offset());
				if (a != null && memory.getBlock(a) != null) {
					all.add(a, a.add(st.length() - 1));
				}
			}
			Disassembler dis = Disassembler.getDisassembler(program, monitor, null);
			dis.disassemble(all, all, false);
			for (ApolloObj.Stub st : obj.stubs) {
				monitor.checkCancelled();
				Address a = at(st.section(), st.offset());
				Address code = at(st.codeSection(), st.codeOffset());
				if (a == null || code == null || memory.getBlock(a) == null ||
					memory.getBlock(code) == null) {
					continue;
				}
				String name = obj.nameAt(st.section(), st.offset());
				String target = obj.nameAt(st.codeSection(), st.codeOffset());
				Function t = routineFunc.get(ApolloObj.key(st.codeSection(), st.codeOffset()));
				if (t == null) {
					t = fm.getFunctionAt(code);
				}
				if (t == null) {
					// no routine table (version 2): the stub names its routine
					String n = cleanName(target != null ? target : name);
					try {
						t = fm.createFunction(target != null || name != null ? n : null, code,
							new AddressSet(code), target != null || name != null
									? SourceType.IMPORTED : SourceType.DEFAULT);
					}
					catch (Exception e) {
						log.appendMsg("Apollo OBJ: function at " + code + ": " + e.getMessage());
					}
				}
				if (name == null) {
					name = target;
				}
				Function f = fm.getFunctionAt(a);
				try {
					if (f == null) {
						f = fm.createFunction(name != null ? cleanName(name) : null, a,
							new AddressSet(a, a.add(st.length() - 1)),
							name != null ? SourceType.IMPORTED : SourceType.DEFAULT);
					}
					if (t != null) {
						f.setThunkedFunction(t);
					}
				}
				catch (Exception e) {
					log.appendMsg("Apollo OBJ: stub at " + a + ": " + e.getMessage());
				}
				if (st.hasA5()) {
					listing.setComment(a, CommentType.EOL,
						"entry stub: A0 = the routine's module A5");
				}
			}
		}

		// -- relocated longwords: pointers, the cells named
		void markCells() throws Exception {
			ReferenceManager rm = program.getReferenceManager();
			for (ApolloObj.Reloc r : obj.relocs) {
				monitor.checkCancelled();
				if (stubOperands.contains(ApolloObj.key(r.section(), r.offset()))) {
					continue;
				}
				Address a = at(r.section(), r.offset());
				if (a == null || memory.getBlock(a) == null) {
					continue;
				}
				Data d;
				try {
					d = DataUtilities.createData(program, a, PointerDataType.dataType, -1,
						DataUtilities.ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
				}
				catch (CodeUnitInsertionException e) {
					continue;	// it overlaps code or other data
				}
				long addend = obj.word(r.section(), r.offset());
				String field = stubFields.get(ApolloObj.key(r.section(), r.offset()));
				if (field != null) {
					// only the loader writes a stub: constant, so that the
					// decompiler follows `movea.l (6,A0),A5'
					MutabilitySettingsDefinition.DEF.setChoice(d,
						MutabilitySettingsDefinition.CONSTANT);
					listing.setComment(a, CommentType.EOL, field);
					continue;
				}
				ExternalLocation ext = externals.get(r.index());
				if (ext != null) {
					String n = ext.getLabel() + (addend != 0 ? String.format("_plus_0x%X", addend) : "");
					label(a, n);
					Reference ref = rm.addExternalReference(a, 0, ext, SourceType.IMPORTED,
						RefType.DATA);
					rm.setPrimary(ref, true);
					if (addend != 0) {
						listing.setComment(a, CommentType.EOL,
							String.format("%s + 0x%X", ext.getLabel(), addend));
					}
					continue;
				}
				String n = targetName(r.index(), addend);
				if (n != null) {
					label(a, "PTR_" + n);
				}
			}
		}

		String targetName(int index, long addend) {
			if (obj.sections.containsKey(index)) {
				String n = obj.nameAt(index, addend);
				return n != null ? n
						: String.format("%s_0x%X", obj.sections.get(index).name, addend);
			}
			ApolloObj.Symbol s = obj.symbols.get(index);
			if (s == null) {
				return null;
			}
			return addend == 0 ? s.name : String.format("%s_plus_0x%X", s.name, addend);
		}

		// -- the start address
		void markStart() {
			if (obj.startSection == 0) {
				return;
			}
			Address a = at(obj.startSection, obj.startOffset);
			if (a == null || memory.getBlock(a) == null) {
				log.appendMsg("Apollo OBJ: the start address is outside memory");
				return;
			}
			symtab.addExternalEntryPoint(a);
			if (symtab.getPrimarySymbol(a) == null ||
				symtab.getPrimarySymbol(a).getSource() == SourceType.DEFAULT) {
				label(a, "entry");
			}
			listing.setComment(a, CommentType.PRE, "the module's start address");
		}

		// -- headers and tables
		static final CategoryPath CAT = new CategoryPath("/ApolloOBJ");

		static DataType name32() {
			return new ArrayDataType(CharDataType.dataType, 32, 1);
		}

		static Structure struct(String name, Object... fields) {
			StructureDataType s = new StructureDataType(CAT, name, 0);
			for (int i = 0; i < fields.length; i += 2) {
				s.add((DataType) fields[i + 1], (String) fields[i], null);
			}
			s.setPackingEnabled(false);
			return s;
		}

		void put(long bodyOff, DataType dt, String labelName) {
			Address a = addr(BODY_BASE + bodyOff);
			if (memory.getBlock(a) == null) {
				return;
			}
			try {
				if (dt != null) {
					DataUtilities.createData(program, a, dt, -1,
						DataUtilities.ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
				}
			}
			catch (Exception e) {
				log.appendMsg("Apollo OBJ: " + labelName + ": " + e.getMessage());
			}
			if (labelName != null) {
				label(a, labelName);
			}
		}

		void markHeaders() {
			DataTypeManager dtm = program.getDataTypeManager();
			DataType w = WordDataType.dataType, l = DWordDataType.dataType;
			DataType fileHdr = dtm.addDataType(struct("obj_file_header", "kind", w, "version", w,
				"pure_length", l, "x08", l, "module_header", l, "init_records", l, "mir", l,
				"routine_table", l, "body_length", l), null);
			DataType modHdr = dtm.addDataType(struct("obj_module_header", "start_section", w,
				"start_offset", l, "name", name32(), "version_major", w, "version_minor", w,
				"time", l, "section_count", l, "attributes", l, "attribute_count", l, "symbols", l,
				"symbol_count", l, "library_list", l, "x70", l), null);
			DataType sect = dtm.addDataType(struct("obj_section", "file_offset", l, "size", l,
				"flags", w, "name", name32()), null);
			DataType attr = dtm.addDataType(struct("obj_attribute", "kind", w, "word", w, "value", l),
				null);
			DataType sym = dtm.addDataType(struct("obj_symbol", "index", w, "section", w, "value", l,
				"hidden", ByteDataType.dataType, "x09", ByteDataType.dataType, "kind", w,
				"rest", new ArrayDataType(ByteDataType.dataType, 10, 1),
				"name", name32()), null);
			DataType rtn = dtm.addDataType(struct("obj_routine", "code", l, "debug", l,
				"save_offset", l, "save_mask", w, "flags", w), null);
			DataType rtabHdr = dtm.addDataType(struct("obj_routine_table", "version", w, "count", l),
				null);

			put(0, fileHdr, "OBJ_FILE_HEADER");
			put(obj.modhdrOffset, modHdr, "OBJ_MODULE_HEADER");
			int ns = obj.sections.size();
			if (ns > 0) {
				put(obj.modhdrOffset + ApolloObj.MODULE_HEADER_SIZE,
					new ArrayDataType(sect, ns, sect.getLength()), "OBJ_SECTIONS");
			}
			if (!obj.attributes.isEmpty()) {
				put(obj.attrOffset, new ArrayDataType(attr, obj.attributes.size(), attr.getLength()),
					"OBJ_ATTRIBUTES");
			}
			if (!obj.symbols.isEmpty()) {
				put(obj.symOffset, new ArrayDataType(sym, obj.symbols.size(), sym.getLength()),
					"OBJ_SYMBOLS");
			}
			put(obj.initOffset, null, "OBJ_INIT_RECORDS");
			if (obj.mirOffset != 0) {
				put(obj.mirOffset, null, "OBJ_MIR");
			}
			if (obj.inlibOffset != 0) {
				put(obj.inlibOffset, null, "OBJ_LIBRARY_LIST");
			}
			if (obj.rtabOffset != 0) {
				put(obj.rtabOffset, rtabHdr, "OBJ_ROUTINE_TABLE");
				if (obj.rtabCount > 0) {
					put(obj.rtabOffset + 6,
						new ArrayDataType(rtn, (int) obj.rtabCount, rtn.getLength()), null);
				}
			}
			listing.setComment(addr(BODY_BASE), CommentType.PLATE, summary());
		}

		String summary() {
			StringBuilder sb = new StringBuilder();
			sb.append(String.format("Apollo OBJ module %s, version %d.%d%s\n", obj.name,
				obj.versionMajor, obj.versionMinor,
				obj.time != 0 ? ", " + ApolloObj.clockDate(obj.time) : ""));
			sb.append(String.format("OBJ kind %d version %d; body at 0x%X (file offset 0x20)\n",
				obj.kind, obj.version, BODY_BASE));
			if (obj.startSection != 0) {
				sb.append(String.format("start: %s+0x%X\n", obj.indexName(obj.startSection),
					obj.startOffset));
			}
			for (ApolloObj.Maker m : obj.makers) {
				sb.append(String.format("maker %s %d.%d%s\n", m.name(), m.major(), m.minor(),
					m.time() != 0 ? "  " + ApolloObj.clockDate(m.time()) : ""));
			}
			for (ApolloObj.Attribute at : obj.attributes) {
				sb.append(String.format("attribute kind %d 0x%04X 0x%08X: %s\n", at.kind(),
					at.word(), at.value(), ApolloObj.describe(at)));
			}
			if (!obj.libraries.isEmpty()) {
				sb.append("libraries: ").append(String.join(", ", obj.libraries)).append('\n');
			}
			for (ApolloObj.Section s : obj.sections.values()) {
				Long a = sectAddr.get(s.index);
				sb.append(String.format("section %d %s at 0x%X size 0x%X flags 0x%04X\n", s.index,
					s.name, a != null ? a : 0, s.size, s.flags));
			}
			sb.append(String.format("%d symbols, %d relocations, %d routines, %d modules",
				obj.symbols.size(), obj.relocs.size(), obj.routines.size(), obj.moduleFirst.size()));
			return sb.toString();
		}

		void programInfo() {
			Options o = program.getOptions(Program.PROGRAM_INFO);
			o.setString("Apollo OBJ Module", String.format("%s %d.%d", obj.name, obj.versionMajor,
				obj.versionMinor));
			if (obj.time != 0) {
				o.setString("Apollo OBJ Created", ApolloObj.clockDate(obj.time));
			}
			List<String> ms = new ArrayList<>();
			for (ApolloObj.Maker m : obj.makers) {
				ms.add(String.format("%s %d.%d%s", m.name(), m.major(), m.minor(),
					m.time() != 0 ? " (" + ApolloObj.clockDate(m.time()) + ")" : ""));
			}
			if (!ms.isEmpty()) {
				o.setString("Apollo OBJ Makers", String.join("; ", ms));
			}
			if (!obj.libraries.isEmpty()) {
				o.setString("Apollo OBJ Libraries", String.join(", ", obj.libraries));
			}
		}
	}
}
