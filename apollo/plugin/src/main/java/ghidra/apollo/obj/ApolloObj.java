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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * A decoded Apollo pre-SR10 "OBJ" object module (bound or not), the SR9
 * object format that SR10 still loads.
 * <p>
 * A file is a 32-byte Aegis header ({@code 0020 0001 ...}) followed by the
 * module body; every offset inside the body is relative to the body's start
 * (file offset 0x20).
 *
 * <pre>
 * body+0     file header, 32 bytes: kind.w (1 object module; 4 one a debugger
 *            left breakpoints in, which the loader refuses; 5 with version
 *            3 an absolute module, its header at module header +70, not
 *            decoded here), version.w (2 or 3), pure part length.l, 0x20.l,
 *            module header.l, init records.l, MIR.l (0 when absent),
 *            routine table.l (version 3; 0 in version 2), body length.l;
 *            the loader reads only kind, version, the pure part length, the
 *            module header and the init records
 * module header, 74 bytes: start section.w (0 none), start offset.l,
 *            name[32] blank padded, version major.w, minor.w, creation
 *            time.l (Apollo clock high 32 bits), section count.l,
 *            attributes.l, attribute count.l, symbols.l, symbol count.l,
 *            library list.l (0 none), one more longword;
 *            then 42-byte section records: file offset.l, size.l, flags.w,
 *            name[32] (section n is the n-th, from 1)
 * attributes kind.w, word, long (8 bytes): kind 1 the hardware the
 *            program needs (bit 0 PEB, 1 DNx60, 2 68020, 15 and 16 FPA,
 *            17 68881), kind 2 run-time flags (bit 0 needs clib, bit 2 data
 *            not placed at the break), kind 3 the run type (selector.w at
 *            +4, release.w at +6)
 * symbols    index.w (sections are 1..n, symbols n+1..), section.w
 *            (0 undefined), value.l, hidden.b (nonzero: the binder hid it; the
 *            loader does not install it in the KGT), a byte, kind.w (0 data
 *            or program; 2 procedure and 3 function, both functions),
 *            10 more bytes, name[32] (54 bytes)
 * init records (build the sections the file holds no bytes for)
 *            0 text: section.w, offset.l, length.w, bytes (padded to even)
 *            1 repeat: count.l: the last text record count-1 times more,
 *              end to end
 *            2 relocation: count.w, (offset.w signed from the last text
 *              record's start, index.w) pairs: add the address of section
 *              or symbol `index' to the longword
 *            3 end
 * MIR        count.l, records kind.w, size.w; kind 1 maker: version
 *            major.w, minor.w, time.l, name[32]
 * routine table (version 3): version.w, count.l, 16-byte records: code.l
 *            (a body offset), DEBUG$ records.l (a body offset), register save
 *            area offset from A6.l, movem mask.w, flags.w (0x10 entered
 *            through an entry stub that loads A5 into A0)
 * DEBUG$     per routine tagged records, ended by tag 0: 1 name (length.w,
 *            chars, even); 2 lines (code length.l, table length.w, first
 *            line.w, (line step, statement length) byte pairs, a byte
 *            >= 254 meaning the value is the word in the next slot);
 *            3 parameters (length.w, words: 0 by reference, else the by-value
 *            size); 4 20 bytes; 5 length.l; 6 length.w at +8
 * </pre>
 *
 * Bound programs keep one DATA$ for all their modules.  Each routine has a
 * 16-byte stub in its module's part of DATA$: {@code lea <A5>,A0; jmp <code>}
 * for a routine other modules enter (it starts {@code movea.l A0,A5}), a bare
 * {@code jmp <code>} for the others.  A module reaches other modules'
 * routines, data and the libraries through relocated longword cells around
 * its A5.  Each module's A5 is found from the stubs, then given to the
 * routines reached by bsr from a routine that has one, then to neighbours.
 */
public class ApolloObj {

	public static final int AEGIS_HEADER = 0x20;
	public static final long INLIB_MAGIC = 0x402DF854L;
	public static final int MODULE_HEADER_SIZE = 74;
	public static final int SECTION_RECORD_SIZE = 42;
	public static final int SYMBOL_RECORD_SIZE = 54;
	public static final int ROUTINE_RECORD_SIZE = 16;

	public static final int SECT_IN_FILE = 0x0001;
	public static final int SECT_ZERO_ADDR = 0x0002;
	public static final int SECT_ABSOLUTE = 0x0010;
	public static final int SECT_CODE = 0x0020;
	public static final int SECT_ZERO_FILL = 0x0080;
	public static final int SECT_INSTALL = 0x0200;
	public static final int SECT_OVERLAY = 0x0400;

	public static final int ROUTINE_ENTRY = 0x0010;

	public static class Section {
		public final int index;
		public final String name;
		public final long offset;
		public final long size;
		public final int flags;

		Section(int index, String name, long offset, long size, int flags) {
			this.index = index;
			this.name = name;
			this.offset = offset;
			this.size = size;
			this.flags = flags;
		}

		public boolean inFile() {
			return (flags & SECT_IN_FILE) != 0;
		}

		/** The alignment the loader gives a section it allocates. */
		public int alignment() {
			switch (flags & 0x1800) {
				case 0x1800:
					return 1024;
				case 0x0800:
					return 1;
				case 0x1000:
					return 8;
				default:
					return 4;
			}
		}
	}

	public static class Symbol {
		public final int index;
		public final String name;
		public final int section;
		public final long value;
		public final int flags;
		public final int kind;

		Symbol(int index, String name, int section, long value, int flags, int kind) {
			this.index = index;
			this.name = name;
			this.section = section;
			this.value = value;
			this.flags = flags;
			this.kind = kind;
		}

		public boolean defined() {
			return section != 0;
		}

		/** The binder hid it (byte +8): the loader does not install it in the KGT. */
		public boolean hidden() {
			return (flags & 0xFF00) != 0;
		}
	}

	public record Attribute(int kind, int word, long value) {}

	public record Maker(int kind, String name, int major, int minor, long time) {}

	/** A relocated longword: (section, offset) gets the address of `index' added. */
	public record Reloc(int section, long offset, int index) {}

	/**
	 * An entry stub in a built section.  Version 3: {@code lea <A5>,A0; jmp
	 * <code>} (length 12) or a bare {@code jmp <code>} (length 6, a5Section 0).
	 * Version 2 ({@code v2}): {@code jmp <code>} followed by the routine's A5
	 * longword at +6 and its DEBUG$ records' address at +12 (debugSection 0
	 * if absent); an entry routine loads A5 from (6,A0), A0 = the stub.
	 */
	public record Stub(int section, long offset, int length, int a5Section, long a5Offset,
			int codeSection, long codeOffset, boolean v2, int debugSection, long debugOffset) {
		public boolean hasA5() {
			return a5Section != 0;
		}
	}

	public static class Routine {
		public final long code;
		public final long debug;
		public final int saveOffset;
		public final int saveMask;
		public final int flags;
		public String name;
		public Long length;
		public Integer firstLine;
		public byte[] lineSteps = new byte[0];
		public int[] params;
		public Section section;
		public long sectionOffset;
		public long end;
		public int a5Section;	// 0: unknown
		public long a5Offset;
		public String a5How;
		public int module = -1;

		Routine(long code, long debug, int saveOffset, int saveMask, int flags) {
			this.code = code;
			this.debug = debug;
			this.saveOffset = saveOffset;
			this.saveMask = saveMask;
			this.flags = flags;
		}

		public boolean entry() {
			return (flags & ROUTINE_ENTRY) != 0;
		}

		public boolean hasA5() {
			return a5Section != 0;
		}

		/** [line, start, end] per statement, offsets from the routine's start. */
		public List<long[]> lines() {
			List<long[]> out = new ArrayList<>();
			if (firstLine == null) {
				return out;
			}
			long line = firstLine, pc = 0;
			byte[] s = lineSteps;
			int k = 0;
			while (k + 1 < s.length) {
				int dl = s[k] & 0xFF, dp = s[k + 1] & 0xFF;
				k += 2;
				if (dl >= 254) {
					dl = k + 1 < s.length ? ((s[k] & 0xFF) << 8) | (s[k + 1] & 0xFF) : 0;
					k += 2;
				}
				if (dp >= 254) {
					dp = k + 1 < s.length ? ((s[k] & 0xFF) << 8) | (s[k + 1] & 0xFF) : 0;
					k += 2;
				}
				out.add(new long[] { line, pc, pc + dp });
				line += dl;
				pc += dp;
			}
			out.add(new long[] { line, pc, length != null ? length : pc });
			return out;
		}

		public List<String> savedRegisters() {
			List<String> out = new ArrayList<>();
			for (int bit = 0; bit < 16; bit++) {
				if ((saveMask & (0x8000 >> bit)) != 0) {
					out.add(bit < 8 ? "d" + bit : "a" + (bit - 8));
				}
			}
			return out;
		}
	}

	public final byte[] body;
	public final int kind, version;
	public final long pureLength, pureOffset, modhdrOffset, initOffset, mirOffset, rtabOffset,
			bodyLength;
	public int startSection;
	public long startOffset;
	public String name;
	public int versionMajor, versionMinor;
	public long time;
	public long attrOffset, symOffset, inlibOffset;
	public final TreeMap<Integer, Section> sections = new TreeMap<>();
	public final List<Attribute> attributes = new ArrayList<>();
	public final LinkedHashMap<Integer, Symbol> symbols = new LinkedHashMap<>();
	public final List<String> libraries = new ArrayList<>();
	public final Map<Integer, byte[]> images = new HashMap<>();
	public final List<Reloc> relocs = new ArrayList<>();
	public final Map<Long, Integer> relocAt = new HashMap<>();	// key(section, offset) -> index
	public long initEnd;
	public long rtabCount;
	public final List<Maker> makers = new ArrayList<>();
	public final List<Routine> routines = new ArrayList<>();
	public final List<Stub> stubs = new ArrayList<>();
	public final List<Routine> moduleFirst = new ArrayList<>();	// first routine of each module

	public static long key(int section, long offset) {
		return ((long) section << 40) | (offset & 0xFFFFFFFFFFL);
	}

	/**
	 * True if the bytes start like an OBJ module this reader decodes: the
	 * Aegis header, kind 1 or 4, version 2 or 3 (kind 5, an absolute module,
	 * keeps its header elsewhere).
	 */
	public static boolean looksLikeObj(byte[] head) {
		if (head.length < AEGIS_HEADER + 32) {
			return false;
		}
		if (head[0] != 0 || head[1] != 0x20 || head[2] != 0 || head[3] != 1) {
			return false;
		}
		int kind = ((head[0x20] & 0xFF) << 8) | (head[0x21] & 0xFF);
		int version = ((head[0x22] & 0xFF) << 8) | (head[0x23] & 0xFF);
		return (kind == 1 || kind == 4) && (version == 2 || version == 3);
	}

	public ApolloObj(byte[] file) throws IOException {
		if (!looksLikeObj(file)) {
			throw new IOException("not an Apollo OBJ module");
		}
		body = Arrays.copyOfRange(file, AEGIS_HEADER, file.length);
		kind = u16(0);
		version = u16(2);
		pureLength = u32(4);
		pureOffset = u32(8);
		modhdrOffset = u32(12);
		initOffset = u32(16);
		mirOffset = u32(20);
		rtabOffset = u32(24);
		bodyLength = u32(28);
		if (bodyLength > body.length || modhdrOffset + MODULE_HEADER_SIZE > body.length) {
			throw new IOException("OBJ header out of range");
		}
		moduleHeader();
		initRecords();
		mir();
		routines();
		findStubs();
		v2Routines();
		findModules();
	}

	// -- primitives (bounds checked)
	private void need(long o, long n) throws IOException {
		if (o < 0 || o + n > body.length) {
			throw new IOException(String.format("OBJ read past the end at body+0x%X", o));
		}
	}

	public int u16(long o) throws IOException {
		need(o, 2);
		int i = (int) o;
		return ((body[i] & 0xFF) << 8) | (body[i + 1] & 0xFF);
	}

	public int s16(long o) throws IOException {
		return (short) u16(o);
	}

	public long u32(long o) throws IOException {
		return ((long) u16(o) << 16) | u16(o + 2);
	}

	public String str(long o, int n) throws IOException {
		need(o, n);
		String s = new String(body, (int) o, n, StandardCharsets.ISO_8859_1);
		int e = s.length();
		while (e > 0 && (s.charAt(e - 1) == ' ' || s.charAt(e - 1) == 0)) {
			e--;
		}
		return s.substring(0, e);
	}

	private static int u16(byte[] b, long o) {
		int i = (int) o;
		return ((b[i] & 0xFF) << 8) | (b[i + 1] & 0xFF);
	}

	private static long u32(byte[] b, long o) {
		return ((long) u16(b, o) << 16) | u16(b, o + 2);
	}

	// -- module header, sections, attributes, symbols, library list
	private void moduleHeader() throws IOException {
		long m = modhdrOffset;
		startSection = u16(m);
		startOffset = u32(m + 2);
		name = str(m + 6, 32);
		versionMajor = u16(m + 38);
		versionMinor = u16(m + 40);
		time = u32(m + 42);
		long nsect = u32(m + 46);
		attrOffset = u32(m + 50);
		long nattr = u32(m + 54) & 0xFFFF;
		symOffset = u32(m + 58);
		long nsym = u32(m + 62) & 0xFFFF;
		inlibOffset = u32(m + 66);
		if (nsect > 2048) {
			throw new IOException("OBJ section count " + nsect);
		}
		for (int i = 0; i < nsect; i++) {
			long o = m + MODULE_HEADER_SIZE + SECTION_RECORD_SIZE * i;
			Section s = new Section(i + 1, str(o + 10, 32), u32(o), u32(o + 4), u16(o + 8));
			if (s.inFile() && s.offset + s.size > body.length) {
				throw new IOException("OBJ section " + s.name + " past the end of the file");
			}
			if (!s.inFile() && s.size > 0x4000000) {
				throw new IOException("OBJ section " + s.name + " too large");
			}
			sections.put(s.index, s);
		}
		for (int i = 0; i < nattr; i++) {
			long o = attrOffset + 8 * i;
			attributes.add(new Attribute(u16(o), u16(o + 2), u32(o + 4)));
		}
		for (int i = 0; i < nsym; i++) {
			long o = symOffset + SYMBOL_RECORD_SIZE * i;
			Symbol s = new Symbol(u16(o), str(o + 22, 32), u16(o + 2), u32(o + 4), u16(o + 8),
				u16(o + 10));
			symbols.put(s.index, s);
		}
		if (inlibOffset != 0 && inlibOffset + 20 <= body.length && u32(inlibOffset) == INLIB_MAGIC) {
			long o = inlibOffset + 20;
			int n = u16(inlibOffset + 6);
			for (int i = 0; i < n; i++) {
				int ln = u16(o + 2);
				libraries.add(str(o + 12, ln));
				o += 12 + ln + (ln & 1);
			}
		}
	}

	public String indexName(int i) {
		Section s = sections.get(i);
		if (s != null) {
			return s.name;
		}
		Symbol y = symbols.get(i);
		return y != null ? y.name : "#" + i;
	}

	// -- init records
	private void initRecords() throws IOException {
		for (Section s : sections.values()) {
			if (!s.inFile()) {
				images.put(s.index, new byte[(int) s.size]);
			}
		}
		long p = initOffset;
		int lastSect = -1;
		long lastOff = 0;
		int lastLen = 0;
		for (int guard = 0;; guard++) {
			if (guard > 10_000_000) {
				throw new IOException("OBJ init records do not end");
			}
			int k = u16(p);
			if (k == 0) {
				int s = u16(p + 2);
				long off = u32(p + 4);
				int n = u16(p + 8);
				need(p + 10, n);
				byte[] img = images.get(s);
				if (img != null) {
					copy(body, p + 10, img, off, n);
				}
				lastSect = s;
				lastOff = off;
				lastLen = n;
				p += 10 + n + (n & 1);
			}
			else if (k == 1) {
				long c = u32(p + 2);
				if (lastSect < 0) {
					throw new IOException("OBJ repeat record without a text record");
				}
				byte[] img = images.get(lastSect);
				long off = lastOff;
				for (long j = 0; j < c - 1; j++) {
					off += lastLen;
					if (img != null) {
						copy(img, lastOff, img, off, lastLen);
					}
				}
				lastOff = off;
				p += 6;
			}
			else if (k == 2) {
				int n = u16(p + 2);
				for (int j = 0; j < n; j++) {
					Reloc r = new Reloc(lastSect, lastOff + s16(p + 4 + 4 * j), u16(p + 6 + 4 * j));
					relocs.add(r);
					relocAt.put(key(r.section(), r.offset()), r.index());
				}
				p += 4 + 4L * n;
			}
			else if (k == 3) {
				initEnd = p + 2;
				break;
			}
			else {
				throw new IOException(
					String.format("OBJ init record kind %d at body+0x%X", k, p));
			}
		}
	}

	private static void copy(byte[] src, long so, byte[] dst, long dof, int n) throws IOException {
		if (so < 0 || dof < 0 || so + n > src.length || dof + n > dst.length) {
			throw new IOException("OBJ text record outside its section");
		}
		System.arraycopy(src, (int) so, dst, (int) dof, n);
	}

	/** The section's bytes as built, before relocation. */
	public byte[] sectionBytes(int i) {
		Section s = sections.get(i);
		if (s.inFile()) {
			return Arrays.copyOfRange(body, (int) s.offset, (int) (s.offset + s.size));
		}
		return images.get(i);
	}

	private final Map<Integer, byte[]> sbCache = new HashMap<>();

	private byte[] bytesOf(int i) {
		return sbCache.computeIfAbsent(i, this::sectionBytes);
	}

	/** The longword at (sect, off) as built (before relocation). */
	public long word(int sect, long off) {
		byte[] b = bytesOf(sect);
		if (off < 0 || off + 4 > b.length) {
			return 0;
		}
		return u32(b, off);
	}

	// -- MIR
	private void mir() throws IOException {
		if (mirOffset == 0) {
			return;
		}
		long o = mirOffset + 4;
		long n = u32(mirOffset);
		for (long i = 0; i < n && i < 256; i++) {
			int k = u16(o), sz = u16(o + 2);
			if (k == 1) {
				makers.add(new Maker(k, str(o + 12, 32), u16(o + 4), u16(o + 6), u32(o + 8)));
			}
			else {
				makers.add(new Maker(k, "mir kind " + k, 0, 0, 0));
			}
			o += sz != 0 ? sz : 44;
		}
	}

	// -- routines
	private void routines() throws IOException {
		if (rtabOffset == 0) {
			return;
		}
		long o = rtabOffset;
		long n = u32(o + 2);
		rtabCount = n;
		for (long i = 0; i < n; i++) {
			long q = o + 6 + ROUTINE_RECORD_SIZE * i;
			Routine r = new Routine(u32(q), u32(q + 4), (int) u32(q + 8), u16(q + 12), u16(q + 14));
			debug(r);
			for (Section s : sections.values()) {
				if (s.inFile() && s.offset <= r.code && r.code < s.offset + s.size) {
					r.section = s;
					r.sectionOffset = r.code - s.offset;
				}
			}
			routines.add(r);
		}
		finishRoutines();
	}

	/**
	 * Version 2 has no routine table (or an empty one); its stubs give each stubbed routine's
	 * code and DEBUG$ records, so those routines are listed from them.
	 */
	private void v2Routines() {
		if (!routines.isEmpty()) {
			return;
		}
		Set<Long> seen = new HashSet<>();
		for (Stub st : stubs) {
			Section cs = sections.get(st.codeSection());
			if (!st.v2() || cs == null || !cs.inFile() || !seen.add(key(st.codeSection(), st.codeOffset()))) {
				continue;
			}
			long dbg = st.debugSection() != 0
					? sections.get(st.debugSection()).offset + st.debugOffset() : 0;
			Routine r = new Routine(cs.offset + st.codeOffset(), dbg, 0, 0, 0);
			if (dbg != 0) {
				debug(r);
			}
			r.section = cs;
			r.sectionOffset = st.codeOffset();
			routines.add(r);
		}
		finishRoutines();
	}

	private void finishRoutines() {
		routines.sort(Comparator.comparingLong(r -> r.code));
		for (int i = 0; i < routines.size(); i++) {
			Routine a = routines.get(i);
			Routine b = i + 1 < routines.size() ? routines.get(i + 1) : null;
			long lim = a.section != null ? a.section.offset + a.section.size
					: a.code + (a.length != null ? a.length : 0);
			a.end = b != null ? Math.min(b.code, lim) : lim;
		}
	}

	/**
	 * Reads r's DEBUG$ records.  A run ends at tag 0; with full (-dba) records
	 * there is no tag 0 and the next routine's name record (tag 1) ends it.
	 * Records that would run past the section holding them end it too.
	 */
	private void debug(Routine r) {
		long p = r.debug;
		long limit = body.length;
		for (Section s : sections.values()) {
			if (s.inFile() && s.offset <= p && p < s.offset + s.size) {
				limit = s.offset + s.size;
			}
		}
		try {
			for (int i = 0; i < 64; i++) {
				if (p + 4 > limit) {
					return;
				}
				int t = u16(p);
				if (t == 0) {
					return;
				}
				if (t == 1) {
					if (r.name != null) {
						return;
					}
					int n = u16(p + 2);
					if (p + 4 + n > limit) {
						return;
					}
					r.name = str(p + 4, n);
					p += 4 + n + (n & 1);
				}
				else if (t == 2) {
					int n = u16(p + 6);
					if (p + 10 + n > limit) {
						return;
					}
					r.length = u32(p + 2);
					r.firstLine = u16(p + 8);
					r.lineSteps = Arrays.copyOfRange(body, (int) p + 10, (int) p + 10 + n);
					p += 10 + n;
				}
				else if (t == 3) {
					int n = u16(p + 2);
					if (p + 4 + n > limit) {
						return;
					}
					r.params = new int[n / 2];
					for (int k = 0; k < n / 2; k++) {
						r.params[k] = u16(p + 4 + 2 * k);
					}
					p += 4 + n;
				}
				else if (t == 4) {
					p += 20;
				}
				else if (t == 5) {
					long n = u32(p + 2);
					if (n == 0) {
						return;
					}
					p += n;
				}
				else if (t == 6) {
					int n = u16(p + 8);
					p += 10 + n + (n & 1);
				}
				else {
					return;
				}
			}
		}
		catch (IOException e) {
			// a malformed run: keep what was read
		}
	}

	// -- entry stubs and modules
	private void findStubs() {
		List<Long> keys = new ArrayList<>(relocAt.keySet());
		Collections.sort(keys);
		for (long kk : keys) {
			int s = (int) (kk >>> 40);
			long off = kk & 0xFFFFFFFFFFL;
			int i = relocAt.get(kk);
			if (!sections.containsKey(i) || !sections.containsKey(s)) {
				continue;
			}
			byte[] data = bytesOf(s);
			if (off >= 2 && off + 4 <= data.length && u16(data, off - 2) == 0x4EF9) {
				long code = word(s, off);
				Integer a5i = relocAt.get(key(s, off - 6));
				if (off >= 8 && u16(data, off - 8) == 0x41F9 && a5i != null) {
					stubs.add(new Stub(s, off - 8, 12, a5i, word(s, off - 6), i, code, false, 0, 0));
					continue;
				}
				Integer v2a5 = relocAt.get(key(s, off + 4));
				if (version == 2 && v2a5 != null && sections.containsKey(v2a5) &&
					!sections.get(v2a5).inFile()) {
					Integer dbg = relocAt.get(key(s, off + 10));
					boolean hasDbg = dbg != null && sections.containsKey(dbg) &&
						sections.get(dbg).inFile();
					stubs.add(new Stub(s, off - 2, 6, v2a5, word(s, off + 4), i, code, true,
						hasDbg ? dbg : 0, hasDbg ? word(s, off + 10) : 0));
				}
				else {
					stubs.add(new Stub(s, off - 2, 6, 0, 0, i, code, false, 0, 0));
				}
			}
		}
	}

	private byte[] codeBytes(Routine r) {
		byte[] b = bytesOf(r.section.index);
		long lo = r.sectionOffset, hi = Math.min(b.length, lo + (r.end - r.code));
		return lo >= hi ? new byte[0] : Arrays.copyOfRange(b, (int) lo, (int) hi);
	}

	/** Section offsets of the routines r reaches by bsr or jsr/jmp (d16,PC). */
	public Set<Long> calls(Routine r) {
		Set<Long> out = new HashSet<>();
		if (r.section == null) {
			return out;
		}
		long base = r.sectionOffset;
		byte[] c = codeBytes(r);
		for (int i = 0; i + 3 < c.length; i += 2) {
			int w = u16(c, i);
			if (w == 0x6100 || w == 0x4EBA) {
				out.add(base + i + 2 + (short) u16(c, i + 2));
			}
			else if ((w & 0xFF00) == 0x6100 && (w & 0xFF) != 0 && (w & 0xFF) != 0xFF) {
				out.add(base + i + 2 + (byte) (w & 0xFF));
			}
		}
		return out;
	}

	/**
	 * [code offset, register, displacement] of each {@code movea.l (d16,A5),An;
	 * jsr (An)} pair in r: a call through the cell at (d,A5).
	 */
	public List<int[]> cellCalls(Routine r) {
		List<int[]> out = new ArrayList<>();
		if (r.section == null) {
			return out;
		}
		byte[] c = codeBytes(r);
		for (int i = 0; i + 5 < c.length; i += 2) {
			int w = u16(c, i);
			if ((w & 0xF1FF) == 0x206D) {
				int an = (w >> 9) & 7;
				if (u16(c, i + 4) == (0x4E90 | an)) {
					out.add(new int[] { i, an, (short) u16(c, i + 2) });
				}
			}
		}
		return out;
	}

	private void findModules() {
		if (routines.isEmpty()) {
			return;
		}
		Map<Long, Routine> byCode = new HashMap<>();
		for (Routine r : routines) {
			if (r.section != null) {
				byCode.put(key(r.section.index, r.sectionOffset), r);
			}
		}
		for (Stub st : stubs) {
			Routine r = byCode.get(key(st.codeSection(), st.codeOffset()));
			if (r != null && st.hasA5()) {
				r.a5Section = st.a5Section();
				r.a5Offset = st.a5Offset();
				r.a5How = "stub";
			}
		}
		// calls: a routine reached by bsr from one with a known A5 shares it
		boolean changed = true;
		while (changed) {
			changed = false;
			for (Routine r : routines) {
				if (!r.hasA5() || r.section == null) {
					continue;
				}
				for (long t : calls(r)) {
					Routine c = byCode.get(key(r.section.index, t));
					if (c != null && !c.hasA5() && !c.entry()) {
						c.a5Section = r.a5Section;
						c.a5Offset = r.a5Offset;
						c.a5How = "call";
						changed = true;
					}
				}
			}
		}
		// neighbours: a run of unknowns takes the A5 of the routine before it
		// unless the line numbers restart (a new source file), else after
		List<Routine> rs = routines;
		for (int k = 0; k < rs.size(); k++) {
			Routine r = rs.get(k);
			if (r.hasA5()) {
				continue;
			}
			int j = k - 1;
			while (j >= 0 && !rs.get(j).hasA5()) {
				j--;
			}
			boolean ok = j >= 0;
			for (int m = Math.max(j, 0); ok && m < k; m++) {
				int a = rs.get(m).firstLine != null ? rs.get(m).firstLine : 0;
				int b = rs.get(m + 1).firstLine != null ? rs.get(m + 1).firstLine : 0;
				ok = b >= a;
			}
			if (ok) {
				r.a5Section = rs.get(j).a5Section;
				r.a5Offset = rs.get(j).a5Offset;
				r.a5How = "before";
				continue;
			}
			j = k + 1;
			while (j < rs.size() && !rs.get(j).hasA5()) {
				j++;
			}
			if (j < rs.size()) {
				r.a5Section = rs.get(j).a5Section;
				r.a5Offset = rs.get(j).a5Offset;
				r.a5How = "after";
			}
		}
		// modules: maximal runs of routines with one A5
		Routine prev = null;
		int mod = -1;
		for (Routine r : rs) {
			if (prev == null || prev.a5Section != r.a5Section || prev.a5Offset != r.a5Offset) {
				moduleFirst.add(r);
				mod++;
			}
			r.module = mod;
			prev = r;
		}
	}

	/** The defined symbol, else the routine, whose address is (sect, off). */
	public String nameAt(int sect, long off) {
		if (symAt == null) {
			symAt = new HashMap<>();
			for (Symbol s : symbols.values()) {
				if (s.defined()) {
					symAt.putIfAbsent(key(s.section, s.value), s.name);
				}
			}
			for (Routine r : routines) {
				if (r.section != null && r.name != null) {
					symAt.putIfAbsent(key(r.section.index, r.sectionOffset), r.name);
				}
			}
		}
		return symAt.get(key(sect, off));
	}

	private Map<Long, String> symAt;

	/** The routine the module's start address enters (through its stub), or null. */
	public Routine startRoutine() {
		for (Stub st : stubs) {
			if (st.section() == startSection && st.offset() == startOffset) {
				for (Routine r : routines) {
					if (r.section != null && r.section.index == st.codeSection() &&
						r.sectionOffset == st.codeOffset()) {
						return r;
					}
				}
			}
		}
		return null;
	}

	/** An Apollo clock's high 32 bits (units of 0.262144 s since 1980) as a date. */
	/** What an attribute record says, as the SR10.2 loader reads it. */
	public static String describe(Attribute a) {
		long v = a.value();
		switch (a.kind()) {
			case 1: {
				List<String> hw = new ArrayList<>();
				String[][] bits = { { "0", "PEB" }, { "1", "DNx60" }, { "2", "68020" },
					{ "15", "FPA" }, { "16", "FPA" }, { "17", "68881" } };
				for (String[] b : bits) {
					if ((v & (1L << Integer.parseInt(b[0]))) != 0 && !hw.contains(b[1])) {
						hw.add(b[1]);
					}
				}
				return "needs " + (hw.isEmpty() ? "nothing listed" : String.join(" ", hw));
			}
			case 2: {
				List<String> f = new ArrayList<>();
				if ((v & 1) != 0) {
					f.add("needs clib");
				}
				if ((v & 4) != 0) {
					f.add("data not placed at the break");
				}
				return "run-time flags" + (f.isEmpty() ? "" : ": " + String.join(", ", f));
			}
			case 3:
				return String.format("run type: selector %d, release %d", v >>> 16, v & 0xFFFF);
			default:
				return "attribute kind " + a.kind();
		}
	}

	public static String clockDate(long t) {
		java.time.LocalDateTime d = java.time.LocalDateTime.of(1980, 1, 1, 0, 0)
				.plusNanos(t * 262144000L);
		return String.format("%04d-%02d-%02d %02d:%02d", d.getYear(), d.getMonthValue(),
			d.getDayOfMonth(), d.getHour(), d.getMinute());
	}
}
