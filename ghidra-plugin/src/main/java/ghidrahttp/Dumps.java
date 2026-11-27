package ghidrahttp;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockSourceInfo;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.util.task.TaskMonitor;

import java.io.IOException;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Whole-program listings for agents that read files, not Ghidra:
 *
 *   /dump_functions  one JSON object per function per line: identity, body, routine-table
 *                    facts, callers, callees, instructions with their references, labels, data
 *                    references, strings, comments, and whether the bytes still match the file.
 *                    No decompiler unless decompile=true.
 *   /xrefs_dump      every reference as a TSV row.
 *
 * Both stream their output, so a library with thousands of functions is not built up in
 * memory first, and take function= (a name or an address in the function) and range=lo-hi.
 */
class Dumps {

    private final GhidraHTTPServer http;
    private final ProgramRegistry registry;
    private final Gson gson = new GsonBuilder().disableHtmlEscaping().create();

    Dumps(GhidraHTTPServer http, ProgramRegistry registry) {
        this.http = http;
        this.registry = registry;
    }

    void register(HttpServer server) {
        server.createContext("/dump_functions", this::handleDumpFunctions);
        server.createContext("/xrefs_dump", this::handleXrefsDump);
    }

    // ---- selection ----

    /** The functions selected by function= and range=, in address order. */
    private List<Function> select(Program program, Map<String, String> p) throws IllegalArgumentException {
        String fn = p.get("function");
        AddressSetView range = range(program, p.get("range"));
        List<Function> out = new ArrayList<>();
        if (fn != null && !fn.isEmpty()) {
            Function f = findFunction(program, fn);
            if (f == null) {
                throw new IllegalArgumentException("No function " + fn);
            }
            out.add(f);
            return out;
        }
        FunctionIterator it = range != null
                ? program.getFunctionManager().getFunctions(range, true)
                : program.getFunctionManager().getFunctions(true);
        for (Function f : it) {
            out.add(f);
        }
        return out;
    }

    private Function findFunction(Program program, String spec) {
        try {
            Address a = http.parseAddress(program, spec);
            if (a != null) {
                Function f = program.getFunctionManager().getFunctionContaining(a);
                if (f != null) {
                    return f;
                }
            }
        } catch (RuntimeException e) {
            // not an address: a name
        }
        for (Function f : program.getFunctionManager().getFunctions(true)) {
            if (f.getName(true).equals(spec) || f.getName().equals(spec)) {
                return f;
            }
        }
        return null;
    }

    private AddressSetView range(Program program, String spec) {
        if (spec == null || spec.isEmpty()) {
            return null;
        }
        String[] lohi = spec.split("-", 2);
        if (lohi.length != 2) {
            throw new IllegalArgumentException("range is lo-hi, e.g. 0x8000-0x9fff");
        }
        Address lo = http.parseAddress(program, lohi[0]);
        Address hi = http.parseAddress(program, lohi[1]);
        if (lo == null || hi == null || hi.compareTo(lo) < 0) {
            throw new IllegalArgumentException("bad range: " + spec);
        }
        return new AddressSet(lo, hi);
    }

    private static String hex(Address a) {
        return a == null ? null : "0x" + Long.toHexString(a.getOffset());
    }

    private static String symbolAt(Program program, Address a) {
        if (a == null) {
            return null;
        }
        Symbol s = program.getSymbolTable().getPrimarySymbol(a);
        if (s != null) {
            return s.getName(true);
        }
        Function f = program.getFunctionManager().getFunctionContaining(a);
        if (f != null) {
            return f.getName(true) + "+0x" + Long.toHexString(a.subtract(f.getEntryPoint()));
        }
        Data d = program.getListing().getDataContaining(a);
        if (d != null && d.isDefined()) {
            Symbol ds = program.getSymbolTable().getPrimarySymbol(d.getMinAddress());
            if (ds != null) {
                return ds.getName(true) + "+0x" + Long.toHexString(a.subtract(d.getMinAddress()));
            }
        }
        return null;
    }

    // ---- reference classification ----

    private static final Pattern A5_OPERAND = Pattern.compile("\\(\\s*(-?(?:0x)?[0-9a-fA-F]+)\\s*,\\s*A5\\s*\\)");
    private static final Pattern PC_OPERAND = Pattern.compile("\\bPC\\b");

    /** The A5 value Ghidra knows at an instruction (set from the routine table), or null. */
    private static Long a5At(Program program, Address a) {
        Register a5 = program.getRegister("A5");
        if (a5 == null) {
            return null;
        }
        BigInteger v = program.getProgramContext().getValue(a5, a, false);
        return v == null ? null : v.longValue();
    }

    /** Kind of a reference made by an operand: call, jump, cell, pcrel-pool, read, write, data-pointer. */
    private static String kind(Reference ref, String operand, boolean callViaCell) {
        RefType t = ref.getReferenceType();
        if (t.isCall()) {
            return callViaCell ? "call-cell" : "call";
        }
        if (t.isJump() || t.isFlow()) {
            return "jump";
        }
        if (operand != null && A5_OPERAND.matcher(operand).find()) {
            return "cell";
        }
        if (operand != null && PC_OPERAND.matcher(operand).find()) {
            return "pcrel-pool";
        }
        if (t.isWrite()) {
            return "write";
        }
        if (t.isRead()) {
            return "read";
        }
        return "data-pointer";
    }

    private static String operandText(Instruction ins, int op) {
        if (op < 0 || op >= ins.getNumOperands()) {
            return null;
        }
        return ins.getDefaultOperandRepresentation(op);
    }

    private static String operands(Instruction ins) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < ins.getNumOperands(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(ins.getDefaultOperandRepresentation(i));
        }
        return sb.toString();
    }

    // ---- /dump_functions ----

    private void handleDumpFunctions(HttpExchange exchange) throws IOException {
        Map<String, String> p = http.parseQueryString(exchange.getRequestURI().getRawQuery());
        Program program = http.resolveProgram(exchange, p);
        if (program == null) {
            return;
        }
        List<Function> functions;
        try {
            functions = select(program, p);
        } catch (IllegalArgumentException e) {
            http.sendError(exchange, 400, e.getMessage());
            return;
        }
        boolean decompile = "true".equalsIgnoreCase(p.get("decompile"));
        exchange.getResponseHeaders().add("Content-Type", "application/x-ndjson; charset=utf-8");
        exchange.sendResponseHeaders(200, 0);
        DecompInterface decompiler = null;
        try (OutputStream os = exchange.getResponseBody();
                Writer w = new OutputStreamWriter(os, StandardCharsets.UTF_8)) {
            if (decompile) {
                decompiler = new DecompInterface();
                decompiler.openProgram(program);
            }
            for (Function f : functions) {
                JsonObject o;
                try {
                    o = describe(program, f, decompiler);
                } catch (Exception e) {
                    o = new JsonObject();
                    o.addProperty("name", f.getName(true));
                    o.addProperty("entry", hex(f.getEntryPoint()));
                    o.addProperty("error", String.valueOf(e));
                }
                w.write(gson.toJson(o));
                w.write('\n');
            }
        } finally {
            if (decompiler != null) {
                decompiler.dispose();
            }
        }
    }

    private static final Pattern PLATE_LEVEL = Pattern.compile("^level (\\d+)(?:, nested in (.+))?$");
    private static final Pattern PLATE_CODE = Pattern.compile(
        "^code length 0x([0-9A-Fa-f]+)(?:, constant pool 0x([0-9A-Fa-f]+)-0x([0-9A-Fa-f]+))?$");

    private JsonObject describe(Program program, Function f, DecompInterface decompiler)
            throws Exception {
        Listing listing = program.getListing();
        JsonObject o = new JsonObject();
        o.addProperty("name", f.getName());
        o.addProperty("namespace", f.getParentNamespace().isGlobal() ? ""
                : f.getParentNamespace().getName(true));
        o.addProperty("full_name", f.getName(true));
        o.addProperty("entry", hex(f.getEntryPoint()));
        JsonArray body = new JsonArray();
        for (AddressRange r : f.getBody()) {
            JsonArray pair = new JsonArray();
            pair.add(hex(r.getMinAddress()));
            pair.add(hex(r.getMaxAddress()));
            body.add(pair);
        }
        o.add("body", body);
        o.addProperty("size", f.getBody().getNumAddresses());
        o.addProperty("signature", f.getSignature().getPrototypeString());
        o.addProperty("calling_convention", f.getCallingConventionName());

        // Routine-table facts, from the plate comment gsk's --names-from-blocks writes.
        String plate = listing.getComment(CommentType.PLATE, f.getEntryPoint());
        if (plate != null) {
            o.addProperty("plate", plate);
            for (String line : plate.split("\n")) {
                Matcher m = PLATE_LEVEL.matcher(line.trim());
                if (m.matches()) {
                    o.addProperty("level", Integer.parseInt(m.group(1)));
                    if (m.group(2) != null) {
                        o.addProperty("parent", m.group(2));
                    }
                }
                m = PLATE_CODE.matcher(line.trim());
                if (m.matches()) {
                    o.addProperty("code_length", Long.parseLong(m.group(1), 16));
                    if (m.group(2) != null) {
                        JsonArray pool = new JsonArray();
                        pool.add("0x" + m.group(2).toLowerCase());
                        pool.add("0x" + m.group(3).toLowerCase());
                        o.add("pool", pool);
                    }
                }
                if (line.startsWith("unit ")) {
                    o.addProperty("unit", line.substring(5));
                }
            }
        }
        Long a5 = a5At(program, f.getEntryPoint());
        if (a5 != null) {
            o.addProperty("a5", "0x" + Long.toHexString(a5));
        }

        // Callers: every call reference to the entry.
        JsonArray callers = new JsonArray();
        for (Reference ref : program.getReferenceManager().getReferencesTo(f.getEntryPoint())) {
            if (!ref.getReferenceType().isCall()) {
                continue;
            }
            JsonObject c = new JsonObject();
            c.addProperty("addr", hex(ref.getFromAddress()));
            Function caller = program.getFunctionManager().getFunctionContaining(ref.getFromAddress());
            c.addProperty("name", caller != null ? caller.getName(true) : null);
            callers.add(c);
        }
        o.add("callers", callers);

        JsonArray callees = new JsonArray();
        JsonArray instructions = new JsonArray();
        JsonArray dataRefs = new JsonArray();
        JsonArray strings = new JsonArray();
        Map<String, Boolean> seenString = new LinkedHashMap<>();
        for (Instruction ins : listing.getInstructions(f.getBody(), true)) {
            JsonObject io = new JsonObject();
            io.addProperty("addr", hex(ins.getMinAddress()));
            StringBuilder bytes = new StringBuilder();
            for (byte b : ins.getBytes()) {
                bytes.append(String.format("%02x", b & 0xff));
            }
            io.addProperty("bytes", bytes.toString());
            io.addProperty("mnem", ins.getMnemonicString());
            io.addProperty("operands", operands(ins));
            addLine(program, io, ins.getMinAddress());
            String eol = listing.getComment(CommentType.EOL, ins.getMinAddress());
            String pre = listing.getComment(CommentType.PRE, ins.getMinAddress());
            if (eol != null) {
                io.addProperty("comment", eol);
            }
            if (pre != null && !ins.getMinAddress().equals(f.getEntryPoint())) {
                io.addProperty("pre_comment", pre);
            }
            Symbol label = program.getSymbolTable().getPrimarySymbol(ins.getMinAddress());
            if (label != null && !ins.getMinAddress().equals(f.getEntryPoint())) {
                io.addProperty("label", label.getName());
            }

            JsonArray refs = new JsonArray();
            boolean isCall = ins.getFlowType().isCall();
            boolean viaCell = false;
            for (int op = 0; op < ins.getNumOperands(); op++) {
                String text = operandText(ins, op);
                Matcher m = text != null ? A5_OPERAND.matcher(text) : null;
                if (m != null && m.find()) {
                    viaCell |= isCall;
                    Long base = a5At(program, ins.getMinAddress());
                    if (base != null) {
                        // (d,A5): resolve to the cell even if analysis made no reference.
                        long d = Long.decode(m.group(1).startsWith("-0x") ? "-" +
                            m.group(1).substring(1) : m.group(1));
                        Address cell = ins.getMinAddress().getNewAddress(base + d);
                        JsonObject r = new JsonObject();
                        r.addProperty("to", hex(cell));
                        r.addProperty("symbol", symbolAt(program, cell));
                        r.addProperty("kind", "cell");
                        r.addProperty("operand", op);
                        refs.add(r);
                    }
                }
            }
            for (Reference ref : ins.getReferencesFrom()) {
                if (!ref.getToAddress().isMemoryAddress()) {
                    continue; // stack frame offsets and registers
                }
                String text = operandText(ins, ref.getOperandIndex());
                String k = kind(ref, text, viaCell);
                if (k.equals("cell") && refs.size() > 0) {
                    continue; // already resolved from A5 above
                }
                JsonObject r = new JsonObject();
                r.addProperty("to", hex(ref.getToAddress()));
                r.addProperty("symbol", symbolAt(program, ref.getToAddress()));
                r.addProperty("kind", k);
                r.addProperty("operand", ref.getOperandIndex());
                refs.add(r);

                if (ref.getReferenceType().isCall()) {
                    JsonObject c = new JsonObject();
                    c.addProperty("addr", hex(ref.getToAddress()));
                    c.addProperty("name", symbolAt(program, ref.getToAddress()));
                    String mnem = ins.getMnemonicString().toLowerCase();
                    c.addProperty("via", viaCell ? "cell" : mnem.startsWith("bsr") ? "bsr" : "jsr");
                    c.addProperty("from", hex(ins.getMinAddress()));
                    callees.add(c);
                } else if (ref.getReferenceType().isData()) {
                    JsonObject d = new JsonObject();
                    d.addProperty("from", hex(ins.getMinAddress()));
                    d.addProperty("to", hex(ref.getToAddress()));
                    d.addProperty("symbol", symbolAt(program, ref.getToAddress()));
                    d.addProperty("access", ref.getReferenceType().isWrite() ? "write"
                            : ref.getReferenceType().isRead() ? "read" : "pointer");
                    dataRefs.add(d);
                    String s = stringAt(program, ref.getToAddress());
                    if (s != null && seenString.putIfAbsent(hex(ref.getToAddress()), true) == null) {
                        JsonObject so = new JsonObject();
                        so.addProperty("addr", hex(ref.getToAddress()));
                        so.addProperty("text", s);
                        strings.add(so);
                    }
                }
            }
            if (isCall && viaCell && ins.getReferencesFrom().length == 0) {
                // A call through a cell analysis could not follow: name the cell.
                for (int i = 0; i < refs.size(); i++) {
                    JsonObject r = refs.get(i).getAsJsonObject();
                    JsonObject c = new JsonObject();
                    c.add("addr", r.get("to"));
                    c.add("name", r.get("symbol"));
                    c.addProperty("via", "cell");
                    c.addProperty("from", hex(ins.getMinAddress()));
                    callees.add(c);
                }
            }
            if (refs.size() > 0) {
                io.add("refs", refs);
            }
            instructions.add(io);
        }
        o.add("callees", callees);
        o.add("instructions", instructions);
        o.add("data_refs", dataRefs);
        o.add("strings", strings);

        JsonArray labels = new JsonArray();
        SymbolIterator syms = program.getSymbolTable().getSymbolIterator(f.getEntryPoint(), true);
        while (syms.hasNext()) {
            Symbol s = syms.next();
            if (!f.getBody().contains(s.getAddress())) {
                if (s.getAddress().compareTo(f.getBody().getMaxAddress()) > 0) {
                    break;
                }
                continue;
            }
            if (s.getAddress().equals(f.getEntryPoint()) && s.getName().equals(f.getName())) {
                continue;
            }
            JsonObject l = new JsonObject();
            l.addProperty("addr", hex(s.getAddress()));
            l.addProperty("name", s.getName(true));
            labels.add(l);
        }
        o.add("labels", labels);

        Boolean match = fileBytesMatch(program, f.getBody());
        if (match != null) {
            o.addProperty("file_bytes_match", match);
        }
        if (decompiler != null) {
            DecompileResults r = decompiler.decompileFunction(f, 60, TaskMonitor.DUMMY);
            o.addProperty("c", r != null && r.decompileCompleted()
                    ? r.getDecompiledFunction().getC() : null);
        }
        return o;
    }

    /**
     * The source line(s) Ghidra's source map gives for an address (the OBJ loader fills it
     * from DEBUG$ line tables): "line" for one, "lines" if several files claim it.
     */
    private static void addLine(Program program, JsonObject io, Address a) {
        List<ghidra.program.model.sourcemap.SourceMapEntry> entries;
        try {
            entries = program.getSourceFileManager().getSourceMapEntries(a);
        } catch (RuntimeException e) {
            return;
        }
        if (entries == null || entries.isEmpty()) {
            return;
        }
        if (entries.size() == 1) {
            io.addProperty("line", entries.get(0).getLineNumber());
            return;
        }
        JsonArray lines = new JsonArray();
        for (ghidra.program.model.sourcemap.SourceMapEntry e : entries) {
            JsonObject l = new JsonObject();
            l.addProperty("file", e.getSourceFile().getPath());
            l.addProperty("line", e.getLineNumber());
            lines.add(l);
        }
        io.add("lines", lines);
    }

    private static String stringAt(Program program, Address a) {
        Data d = program.getListing().getDataAt(a);
        if (d == null || !d.isDefined()) {
            return null;
        }
        if (d.hasStringValue()) {
            Object v = d.getValue();
            return v != null ? v.toString() : null;
        }
        if (d.isArray() && d.getNumComponents() > 0 && d.getComponent(0) != null &&
            d.getComponent(0).getDataType() instanceof ghidra.program.model.data.CharDataType) {
            try {
                byte[] b = d.getBytes();
                int n = 0;
                while (n < b.length && b[n] != 0) {
                    n++;
                }
                return new String(b, 0, n, StandardCharsets.ISO_8859_1);
            } catch (Exception e) {
                return null;
            }
        }
        return null;
    }

    /**
     * Whether the program's bytes over the set are the bytes the file had there (Ghidra keeps
     * the file's own bytes beside what relocation and patching made of them). Null if the set
     * is not backed by file bytes at all.
     */
    static Boolean fileBytesMatch(Program program, AddressSetView set) {
        Memory memory = program.getMemory();
        boolean any = false;
        for (AddressRange r : set) {
            MemoryBlock block = memory.getBlock(r.getMinAddress());
            if (block == null) {
                continue;
            }
            for (MemoryBlockSourceInfo info : block.getSourceInfos()) {
                Optional<FileBytes> fb = info.getFileBytes();
                if (fb.isEmpty()) {
                    continue;
                }
                Address lo = max(r.getMinAddress(), info.getMinAddress());
                Address hi = min(r.getMaxAddress(), info.getMaxAddress());
                if (lo.compareTo(hi) > 0) {
                    continue;
                }
                int n = (int) (hi.subtract(lo) + 1);
                byte[] orig = new byte[n];
                byte[] now = new byte[n];
                try {
                    fb.get().getOriginalBytes(info.getFileBytesOffset(lo), orig);
                    memory.getBytes(lo, now);
                } catch (Exception e) {
                    return null;
                }
                any = true;
                if (!java.util.Arrays.equals(orig, now) &&
                    !onlyExternalFixups(program, lo, orig, now)) {
                    return false;
                }
            }
        }
        return any ? Boolean.TRUE : null;
    }

    /**
     * Whether every byte that differs lies in a relocation whose field was zero in the file:
     * a reference to an undefined external that the loader pointed at its EXTERNAL stub
     * (a transfer-vector slot's jmp), which is not a change to what the file says.
     */
    private static boolean onlyExternalFixups(Program program, Address lo, byte[] orig,
            byte[] now) {
        ghidra.program.model.reloc.RelocationTable table = program.getRelocationTable();
        for (int i = 0; i < orig.length; i++) {
            if (orig[i] == now[i]) {
                continue;
            }
            Address a = lo.add(i);
            boolean covered = false;
            // A 4-byte field starting at most 3 bytes before this one.
            for (int back = 0; back < 4 && !covered; back++) {
                Address start;
                try {
                    start = a.subtract(back);
                } catch (RuntimeException e) {
                    break;
                }
                for (ghidra.program.model.reloc.Relocation r : table.getRelocations(start)) {
                    byte[] ob = r.getBytes();
                    int len = r.getLength() > 0 ? r.getLength() : (ob != null ? ob.length : 0);
                    if (back < len && ob != null && allZero(ob)) {
                        covered = true;
                        break;
                    }
                }
            }
            if (!covered) {
                return false;
            }
        }
        return true;
    }

    private static boolean allZero(byte[] b) {
        for (byte x : b) {
            if (x != 0) {
                return false;
            }
        }
        return true;
    }

    private static Address max(Address a, Address b) {
        return a.compareTo(b) >= 0 ? a : b;
    }

    private static Address min(Address a, Address b) {
        return a.compareTo(b) <= 0 ? a : b;
    }

    // ---- /xrefs_dump ----

    private void handleXrefsDump(HttpExchange exchange) throws IOException {
        Map<String, String> p = http.parseQueryString(exchange.getRequestURI().getRawQuery());
        Program program = http.resolveProgram(exchange, p);
        if (program == null) {
            return;
        }
        AddressSetView set;
        try {
            set = range(program, p.get("range"));
            String fn = p.get("function");
            if (fn != null && !fn.isEmpty()) {
                Function f = findFunction(program, fn);
                if (f == null) {
                    throw new IllegalArgumentException("No function " + fn);
                }
                set = f.getBody();
            }
        } catch (IllegalArgumentException e) {
            http.sendError(exchange, 400, e.getMessage());
            return;
        }
        exchange.getResponseHeaders().add("Content-Type", "text/tab-separated-values; charset=utf-8");
        exchange.sendResponseHeaders(200, 0);
        try (OutputStream os = exchange.getResponseBody();
                Writer w = new OutputStreamWriter(os, StandardCharsets.UTF_8)) {
            w.write("from\tfrom_function\tto\tto_symbol\ttype\toperand\n");
            ghidra.program.model.address.AddressIterator froms = set != null
                    ? program.getReferenceManager().getReferenceSourceIterator(set, true)
                    : program.getReferenceManager().getReferenceSourceIterator(
                        program.getMinAddress(), true);
            Listing listing = program.getListing();
            for (Address from : froms) {
                Function ff = program.getFunctionManager().getFunctionContaining(from);
                Instruction ins = listing.getInstructionAt(from);
                boolean viaCell = false;
                if (ins != null && ins.getFlowType().isCall()) {
                    for (int op = 0; op < ins.getNumOperands(); op++) {
                        String t = operandText(ins, op);
                        viaCell |= t != null && A5_OPERAND.matcher(t).find();
                    }
                }
                for (Reference ref : program.getReferenceManager().getReferencesFrom(from)) {
                    if (!ref.getToAddress().isMemoryAddress()) {
                        continue; // stack frame offsets and registers
                    }
                    String text = ins != null ? operandText(ins, ref.getOperandIndex()) : null;
                    String type = kind(ref, text, viaCell);
                    w.write(String.join("\t", hex(from), ff != null ? ff.getName(true) : "",
                        hex(ref.getToAddress()), nz(symbolAt(program, ref.getToAddress())), type,
                        Integer.toString(ref.getOperandIndex())));
                    w.write('\n');
                }
            }
        }
    }

    private static String nz(String s) {
        return s == null ? "" : s.replace('\t', ' ');
    }
}
