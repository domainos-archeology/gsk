package ghidrahttp;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.util.opinion.LoaderService;
import ghidra.framework.Application;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.DomainObject;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectData;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.CompilerSpecDescription;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageDescription;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.lang.LanguageNotFoundException;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.SystemUtilities;
import ghidra.util.task.TaskMonitor;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

/**
 * Smaller program and project housekeeping the GUI was needed for: creating functions where
 * analysis missed them, memory blocks, changing a program's language, renaming and moving
 * project files, renaming local variables, and a report of what this Ghidra has installed.
 *
 * Nothing here deletes a project file or replaces one: renames and moves refuse an existing
 * target, and a language change is made on a copy.
 */
class ProgramOps {

    /** Bumped when endpoints are added, so a client can tell how new the plugin is. */
    static final int API_LEVEL = 3;

    private final GhidraHTTPServer http;
    private final ProgramRegistry registry;
    private final Jobs jobs;

    ProgramOps(GhidraHTTPServer http, ProgramRegistry registry, Jobs jobs) {
        this.http = http;
        this.registry = registry;
        this.jobs = jobs;
    }

    void register(HttpServer server) {
        server.createContext("/create_function", this::handleCreateFunction);
        server.createContext("/memory_add_block", this::handleAddBlock);
        server.createContext("/memory_move_block", this::handleMoveBlock);
        server.createContext("/memory_rename_block", this::handleRenameBlock);
        server.createContext("/set_language", this::handleSetLanguage);
        server.createContext("/project_mkdir", this::handleMkdir);
        server.createContext("/project_rename", this::handleProjectRename);
        server.createContext("/project_move", this::handleProjectMove);
        server.createContext("/rename_variable", this::handleRenameVariable);
        server.createContext("/server_info", this::handleServerInfo);
    }

    private interface Op {
        /** Returns the success text; throws Failure for an error with an HTTP status. */
        String run(Map<String, String> p) throws Exception;
    }

    private static class Failure extends Exception {
        private static final long serialVersionUID = 1L;
        final int status;

        Failure(int status, String message) {
            super(message);
            this.status = status;
        }
    }

    /** POST-only wrapper: parse the form, run the operation, map exceptions to a reply. */
    private void post(HttpExchange exchange, Op op) throws IOException {
        if (!"POST".equals(exchange.getRequestMethod())) {
            http.sendError(exchange, 405, "Use POST");
            return;
        }
        Map<String, String> p = http.parseFormData(exchange);
        try {
            http.sendResponse(exchange, 200, op.run(p));
        } catch (Failure e) {
            http.sendError(exchange, e.status, e.getMessage());
        } catch (ProgramRegistry.ResolveException e) {
            http.sendError(exchange, e.status, e.getMessage());
        } catch (Exception e) {
            http.sendError(exchange, 500, e.getMessage() != null ? e.getMessage() : e.toString());
        }
    }

    private static String need(Map<String, String> p, String key) throws Failure {
        String v = p.get(key);
        if (v == null || v.isEmpty()) {
            throw new Failure(400, "Missing '" + key + "' parameter");
        }
        return v;
    }

    private Program program(Map<String, String> p) throws ProgramRegistry.ResolveException {
        return registry.resolve(p.get("program"));
    }

    private Address address(Program program, String text) throws Failure {
        Address a = null;
        try {
            a = http.parseAddress(program, text);
        } catch (RuntimeException e) {
            // reported below
        }
        if (a == null) {
            throw new Failure(400, "Invalid address: " + text);
        }
        return a;
    }

    private static long number(String text, String what) throws Failure {
        try {
            String t = text.trim().toLowerCase();
            return t.startsWith("0x") ? Long.parseUnsignedLong(t.substring(2), 16)
                    : Long.parseUnsignedLong(t);
        } catch (NumberFormatException e) {
            throw new Failure(400, "Invalid " + what + ": " + text);
        }
    }

    // ---- functions ----

    /**
     * Create functions at addresses, disassembling first where the bytes are not yet code.
     * Either address (+ optional name), or "entries": lines of "address [name]".
     */
    private void handleCreateFunction(HttpExchange exchange) throws IOException {
        post(exchange, p -> {
            Program program = program(p);
            List<String[]> entries = new ArrayList<>();
            if (p.containsKey("entries")) {
                for (String line : p.get("entries").split("\n")) {
                    line = line.trim();
                    if (line.isEmpty() || line.startsWith("#")) {
                        continue;
                    }
                    String[] f = line.split("\\s+", 2);
                    entries.add(new String[] { f[0], f.length > 1 ? f[1].trim() : null });
                }
            } else {
                entries.add(new String[] { need(p, "address"), p.get("name") });
            }
            if (entries.isEmpty()) {
                throw new Failure(400, "No addresses given");
            }

            StringBuilder out = new StringBuilder();
            int created = 0;
            int existing = 0;
            int failed = 0;
            int tx = program.startTransaction("Create functions");
            try {
                for (String[] e : entries) {
                    String name = e[1] != null && !e[1].isEmpty() ? e[1] : null;
                    String result;
                    try {
                        result = createFunction(program, address(program, e[0]), name);
                        if (result.startsWith("exists")) {
                            existing++;
                        } else {
                            created++;
                        }
                    } catch (Failure f) {
                        result = "FAILED: " + f.getMessage();
                        failed++;
                    }
                    out.append(e[0]).append('\t').append(result).append('\n');
                }
            } finally {
                program.endTransaction(tx, true);
            }
            if (entries.size() > 1 || failed > 0) {
                out.append(String.format("%d created, %d already functions, %d failed\n",
                    created, existing, failed));
            }
            if (failed > 0) {
                throw new Failure(422, out.toString().trim());
            }
            return out.toString();
        });
    }

    private String createFunction(Program program, Address addr, String name) throws Failure {
        if (!program.getMemory().contains(addr)) {
            throw new Failure(400, "address is not in the program's memory");
        }
        Function at = program.getFunctionManager().getFunctionAt(addr);
        if (at != null) {
            if (name != null && !name.equals(at.getName())) {
                try {
                    at.setName(name, SourceType.USER_DEFINED);
                } catch (Exception e) {
                    throw new Failure(400, "function exists; rename failed: " + e.getMessage());
                }
                return "exists, renamed to " + name;
            }
            return "exists as " + at.getName();
        }
        Function inside = program.getFunctionManager().getFunctionContaining(addr);
        if (inside != null) {
            throw new Failure(409, "inside the body of " + inside.getName() + " at " +
                inside.getEntryPoint());
        }
        String cleared = "";
        if (program.getListing().getInstructionAt(addr) == null) {
            if (program.getListing().getDefinedDataContaining(addr) != null) {
                throw new Failure(409, "defined data is here; clear it first (gsk data clear)");
            }
            cleared = clearMisalignedCode(program, addr);
            new DisassembleCommand(addr, null, true).applyTo(program, TaskMonitor.DUMMY);
            if (program.getListing().getInstructionAt(addr) == null) {
                throw new Failure(422, "the bytes here do not disassemble");
            }
        }
        CreateFunctionCmd cmd = new CreateFunctionCmd(name, addr, null,
            name != null ? SourceType.USER_DEFINED : SourceType.DEFAULT);
        if (!cmd.applyTo(program, TaskMonitor.DUMMY) || cmd.getFunction() == null) {
            throw new Failure(422, "could not create a function: " + cmd.getStatusMsg());
        }
        Function f = cmd.getFunction();
        return "created " + f.getName() + " (" + f.getBody().getNumAddresses() + " bytes)" +
            cleared;
    }

    /**
     * Analysis sometimes disassembles a data word that sits just before a routine (a constant
     * pool entry, padding), and the instruction it makes runs over the routine's first bytes,
     * so nothing can be disassembled at the real entry. If an instruction straddles addr and
     * belongs to no function, clear it and the instructions that only follow from it by
     * falling through, so the entry can be disassembled; code the real routine reaches is
     * disassembled again from there. Returns a note for the reply, or "" if nothing was in
     * the way.
     */
    private String clearMisalignedCode(Program program, Address addr) throws Failure {
        ghidra.program.model.listing.Listing listing = program.getListing();
        ghidra.program.model.listing.Instruction first = listing.getInstructionContaining(addr);
        if (first == null) {
            return "";
        }
        Address start = first.getMinAddress();
        Address end = first.getMaxAddress();
        ghidra.program.model.listing.Instruction ins = first;
        for (int n = 0; ins != null && n < 4096; n++) {
            Function owner = program.getFunctionManager().getFunctionContaining(ins.getMinAddress());
            if (owner != null) {
                if (ins == first) {
                    throw new Failure(409, "an instruction at " + start + " runs over this " +
                        "address and belongs to " + owner.getName() + " at " + owner.getEntryPoint());
                }
                break;
            }
            end = ins.getMaxAddress();
            Address next = ins.getFallThrough();
            ins = next != null && next.equals(end.next()) ? listing.getInstructionAt(next) : null;
        }
        listing.clearCodeUnits(start, end, false);
        return "; cleared misaligned instructions " + start + "-" + end + " first";
    }

    // ---- memory blocks ----

    private static String describe(MemoryBlock b) {
        return String.format("%s %s-%s %s%s%s%s", b.getName(), b.getStart(), b.getEnd(),
            b.isRead() ? "r" : "-", b.isWrite() ? "w" : "-", b.isExecute() ? "x" : "-",
            b.isInitialized() ? "" : " uninitialized");
    }

    private MemoryBlock block(Program program, String spec) throws Failure {
        Memory memory = program.getMemory();
        MemoryBlock found = null;
        for (MemoryBlock b : memory.getBlocks()) {
            if (b.getName().equals(spec)) {
                if (found != null) {
                    throw new Failure(400, "More than one block is named " + spec +
                        "; give an address inside the one you mean");
                }
                found = b;
            }
        }
        if (found == null) {
            try {
                Address a = http.parseAddress(program, spec);
                found = a != null ? memory.getBlock(a) : null;
            } catch (RuntimeException e) {
                // reported below
            }
        }
        if (found == null) {
            throw new Failure(404, "No memory block named, or containing, " + spec);
        }
        return found;
    }

    /**
     * Add a memory block: bytes from a file (File > Add To Program), or uninitialized.
     * Refuses an address range that overlaps an existing block.
     */
    private void handleAddBlock(HttpExchange exchange) throws IOException {
        post(exchange, p -> {
            Program program = program(p);
            String name = need(p, "name");
            Address start = address(program, need(p, "address"));
            String perms = p.getOrDefault("perms", "rwx").toLowerCase();
            if (!perms.matches("[rwx-]*")) {
                throw new Failure(400, "perms is a combination of r, w and x");
            }
            String filePath = p.get("file");
            Memory memory = program.getMemory();
            MemoryBlock block;
            int tx = program.startTransaction("Add memory block " + name);
            boolean ok = false;
            try {
                if (filePath == null || filePath.isEmpty()) {
                    long length = number(need(p, "length"), "length");
                    block = memory.createUninitializedBlock(name, start, length, false);
                } else {
                    File file = new File(filePath);
                    if (!file.isAbsolute() || !file.isFile()) {
                        throw new Failure(404, "Not a file (absolute path needed): " + filePath);
                    }
                    long offset = p.containsKey("file_offset")
                            ? number(p.get("file_offset"), "file offset") : 0;
                    if (offset > file.length()) {
                        throw new Failure(400, "File offset is past the end of the file");
                    }
                    long length = p.containsKey("length") ? number(p.get("length"), "length")
                            : file.length() - offset;
                    if (length <= 0 || offset + length > file.length()) {
                        throw new Failure(400, String.format(
                            "Offset 0x%x + length 0x%x is outside the file (0x%x bytes)",
                            offset, length, file.length()));
                    }
                    FileBytes bytes;
                    try (InputStream in = new FileInputStream(file)) {
                        in.skipNBytes(offset);
                        bytes = memory.createFileBytes(file.getName(), offset, length, in,
                            TaskMonitor.DUMMY);
                    }
                    block = memory.createInitializedBlock(name, start, bytes, 0, length, false);
                }
                block.setRead(perms.contains("r"));
                block.setWrite(perms.contains("w"));
                block.setExecute(perms.contains("x"));
                ok = true;
            } catch (ghidra.program.model.mem.MemoryConflictException e) {
                throw new Failure(409, "Overlaps an existing block: " + e.getMessage());
            } finally {
                program.endTransaction(tx, ok);
            }
            return "Added block " + describe(block) + "\n";
        });
    }

    private void handleMoveBlock(HttpExchange exchange) throws IOException {
        post(exchange, p -> {
            Program program = program(p);
            MemoryBlock block = block(program, need(p, "block"));
            Address to = address(program, need(p, "address"));
            String before = describe(block);
            int tx = program.startTransaction("Move memory block");
            boolean ok = false;
            try {
                program.getMemory().moveBlock(block, to, TaskMonitor.DUMMY);
                ok = true;
            } catch (ghidra.program.model.mem.MemoryConflictException e) {
                throw new Failure(409, "Overlaps an existing block: " + e.getMessage());
            } catch (IllegalStateException | ghidra.framework.store.LockException e) {
                throw new Failure(409, "Cannot move the block: " + e.getMessage() +
                    " (moving needs the program closed in every CodeBrowser and not shared)");
            } finally {
                program.endTransaction(tx, ok);
            }
            return "Moved block " + before + " -> " + describe(block) + "\n";
        });
    }

    private void handleRenameBlock(HttpExchange exchange) throws IOException {
        post(exchange, p -> {
            Program program = program(p);
            MemoryBlock block = block(program, need(p, "block"));
            String name = need(p, "name");
            String old = block.getName();
            int tx = program.startTransaction("Rename memory block");
            boolean ok = false;
            try {
                block.setName(name);
                ok = true;
            } finally {
                program.endTransaction(tx, ok);
            }
            return "Renamed block " + old + " -> " + describe(block) + "\n";
        });
    }

    // ---- language ----

    /**
     * File > Set Language, on a copy. Ghidra's own action changes the program in place and
     * cannot be undone, so this copies the program to "as" beside it first and converts the
     * copy; the original is not touched.
     */
    private void handleSetLanguage(HttpExchange exchange) throws IOException {
        if (!"POST".equals(exchange.getRequestMethod())) {
            http.sendError(exchange, 405, "Use POST");
            return;
        }
        Map<String, String> p = http.parseFormData(exchange);
        try {
            DomainFile source = registry.findFile(need(p, "program"));
            if (!ProgramRegistry.isProgramFile(source)) {
                throw new Failure(400, "Not a program: " + source.getPathname());
            }
            String newName = need(p, "as");
            if (newName.contains("/")) {
                throw new Failure(400, "'as' is a plain name; the copy goes beside the original");
            }
            DomainFolder folder = source.getParent();
            if (folder.getFile(newName) != null || folder.getFolder(newName) != null) {
                throw new Failure(409, "Already in the project: " +
                    folder.getPathname() + "/" + newName);
            }
            Language language;
            try {
                language = DefaultLanguageService.getLanguageService()
                    .getLanguage(new LanguageID(need(p, "language")));
            } catch (LanguageNotFoundException e) {
                throw new Failure(400, e.getMessage());
            }
            CompilerSpecID cspec = new CompilerSpecID(need(p, "cspec"));
            boolean known = false;
            List<String> offered = new ArrayList<>();
            for (CompilerSpecDescription d : language.getCompatibleCompilerSpecDescriptions()) {
                offered.add(d.getCompilerSpecID().getIdAsString());
                known |= d.getCompilerSpecID().equals(cspec);
            }
            if (!known) {
                throw new Failure(400, "Language " + language.getLanguageID() +
                    " has no compiler spec '" + cspec + "'. It has: " + String.join(", ", offered));
            }
            Program open = (Program) source.getOpenedDomainObject(this);
            if (open != null) {
                boolean changed = open.isChanged();
                open.release(this);
                if (changed) {
                    throw new Failure(409, source.getPathname() +
                        " has unsaved changes; save it first so the copy includes them");
                }
            }

            String target = (folder.getPathname().equals("/") ? "" : folder.getPathname()) +
                "/" + newName;
            Jobs.Job job = jobs.submit("set-language", source.getPathname() + " -> " + target,
                j -> setLanguageOnCopy(j, source, folder, newName, language, cspec));
            http.sendResponse(exchange, 202, "job " + job.id + "\n");
        } catch (Failure e) {
            http.sendError(exchange, e.status, e.getMessage());
        } catch (ProgramRegistry.ResolveException e) {
            http.sendError(exchange, e.status, e.getMessage());
        }
    }

    private void setLanguageOnCopy(Jobs.Job job, DomainFile source, DomainFolder folder,
            String newName, Language language, CompilerSpecID cspec) throws Exception {
        if (folder.getFile(newName) != null) {
            throw new Jobs.JobFailure("Already in the project: " + newName);
        }
        DomainFile copy = source.copyTo(folder, job.monitor);
        copy = copy.setName(newName);
        job.println("Copied " + source.getPathname() + " to " + copy.getPathname());
        DomainObject obj = copy.getDomainObject(this, true, false, job.monitor);
        try {
            Program program = (Program) obj;
            String before = program.getLanguageID() + " / " +
                program.getCompilerSpec().getCompilerSpecID();
            int tx = program.startTransaction("Set Language");
            boolean ok = false;
            try {
                program.setLanguage(language, cspec, false, job.monitor);
                ok = true;
            } finally {
                program.endTransaction(tx, ok);
            }
            program.save("Set language", job.monitor);
            job.println("Language " + before + " -> " + program.getLanguageID() + " / " +
                program.getCompilerSpec().getCompilerSpecID());
            job.println("Saved " + copy.getPathname() + "; " + source.getPathname() +
                " is unchanged");
        } finally {
            obj.release(this);
        }
    }

    // ---- project files ----

    private ProjectData projectData() throws Failure {
        Project project = registry.getProject();
        if (project == null) {
            throw new Failure(503, "No project is open in Ghidra");
        }
        return project.getProjectData();
    }

    private static String folderPath(String path) {
        String f = path.startsWith("/") ? path : "/" + path;
        while (f.length() > 1 && f.endsWith("/")) {
            f = f.substring(0, f.length() - 1);
        }
        return f;
    }

    private DomainFolder makeFolders(ProjectData pd, String path) throws Exception {
        DomainFolder folder = pd.getRootFolder();
        for (String part : folderPath(path).split("/")) {
            if (part.isEmpty()) {
                continue;
            }
            if (folder.getFile(part) != null) {
                throw new Failure(409, folder.getPathname() + (folder.getPathname().endsWith("/")
                        ? "" : "/") + part + " is a file, not a folder");
            }
            DomainFolder next = folder.getFolder(part);
            folder = next != null ? next : folder.createFolder(part);
        }
        return folder;
    }

    private void handleMkdir(HttpExchange exchange) throws IOException {
        post(exchange, p -> {
            ProjectData pd = projectData();
            String path = folderPath(need(p, "folder"));
            boolean existed = pd.getFolder(path) != null;
            DomainFolder folder = makeFolders(pd, path);
            return (existed ? "Folder exists: " : "Created folder ") + folder.getPathname() + "\n";
        });
    }

    /**
     * Let go of the server's own hold on a file so it can be renamed or moved. A program with
     * unsaved changes, or one open in a CodeBrowser, stays as it is and the caller is told.
     */
    private void releaseForChange(DomainFile df) throws Failure {
        String path = df.getPathname();
        try {
            registry.close(path, false);
        } catch (ProgramRegistry.ResolveException e) {
            if (e.status == 409) {
                throw new Failure(409, e.getMessage());
            }
            // 404: the server was not holding it
        }
        if (!df.getConsumers().isEmpty() || df.isBusy()) {
            throw new Failure(409, path + " is open in Ghidra (a CodeBrowser window has it); " +
                "close it there first");
        }
    }

    private void handleProjectRename(HttpExchange exchange) throws IOException {
        post(exchange, p -> {
            DomainFile df = registry.findFile(need(p, "path"));
            String name = need(p, "name");
            if (name.contains("/")) {
                throw new Failure(400, "'name' is a plain name; use move to change the folder");
            }
            DomainFolder parent = df.getParent();
            if (parent.getFile(name) != null || parent.getFolder(name) != null) {
                throw new Failure(409, "Already in the project: " + parent.getPathname() +
                    (parent.getPathname().endsWith("/") ? "" : "/") + name +
                    ". Nothing was renamed.");
            }
            String old = df.getPathname();
            releaseForChange(df);
            DomainFile renamed = df.setName(name);
            return "Renamed " + old + " -> " + renamed.getPathname() + "\n";
        });
    }

    private void handleProjectMove(HttpExchange exchange) throws IOException {
        post(exchange, p -> {
            ProjectData pd = projectData();
            DomainFile df = registry.findFile(need(p, "path"));
            String to = folderPath(need(p, "folder"));
            DomainFolder existing = pd.getFolder(to);
            if (existing != null && (existing.getFile(df.getName()) != null ||
                existing.getFolder(df.getName()) != null)) {
                throw new Failure(409, "Already in the project: " + to + "/" + df.getName() +
                    ". Nothing was moved.");
            }
            String old = df.getPathname();
            releaseForChange(df);
            DomainFolder folder = makeFolders(pd, to);
            DomainFile moved = df.moveTo(folder);
            return "Moved " + old + " -> " + moved.getPathname() + "\n";
        });
    }

    // ---- variables ----

    /**
     * Rename a parameter or local of a function. Variables stored in the program are renamed
     * directly; ones that exist only in the decompiler's output (most locals) are found by
     * decompiling and then committed to the program under the new name.
     */
    private void handleRenameVariable(HttpExchange exchange) throws IOException {
        post(exchange, p -> {
            Program program = program(p);
            Address addr = address(program, need(p, "function_address"));
            String oldName = need(p, "old_name");
            String newName = need(p, "new_name");
            Function function = program.getFunctionManager().getFunctionContaining(addr);
            if (function == null) {
                throw new Failure(404, "No function at " + addr);
            }
            int tx = program.startTransaction("Rename variable");
            boolean ok = false;
            try {
                for (Variable v : function.getAllVariables()) {
                    if (v.getName().equals(oldName)) {
                        v.setName(newName, SourceType.USER_DEFINED);
                        ok = true;
                        return "Renamed " + oldName + " -> " + newName + " in " +
                            function.getName() + "\n";
                    }
                }
                DecompInterface decompiler = new DecompInterface();
                try {
                    decompiler.openProgram(program);
                    DecompileResults results =
                        decompiler.decompileFunction(function, 60, TaskMonitor.DUMMY);
                    HighFunction high = results != null ? results.getHighFunction() : null;
                    if (high == null) {
                        throw new Failure(500, "Decompile failed for " + function.getName() +
                            (results != null ? ": " + results.getErrorMessage() : ""));
                    }
                    TreeSet<String> names = new TreeSet<>();
                    HighSymbol target = null;
                    Iterator<HighSymbol> it = high.getLocalSymbolMap().getSymbols();
                    while (it.hasNext()) {
                        HighSymbol s = it.next();
                        names.add(s.getName());
                        if (s.getName().equals(oldName)) {
                            target = s;
                        }
                    }
                    if (target == null) {
                        throw new Failure(404, "No variable " + oldName + " in " +
                            function.getName() + ". It has: " + String.join(", ", names));
                    }
                    if (names.contains(newName)) {
                        throw new Failure(409, function.getName() + " already has a variable " +
                            newName);
                    }
                    HighFunctionDBUtil.updateDBVariable(target, newName, null,
                        SourceType.USER_DEFINED);
                    ok = true;
                    return "Renamed " + oldName + " -> " + newName + " in " +
                        function.getName() + "\n";
                } finally {
                    decompiler.dispose();
                }
            } catch (ghidra.util.exception.DuplicateNameException
                    | ghidra.util.exception.InvalidInputException e) {
                throw new Failure(409, "Cannot rename to " + newName + ": " + e.getMessage());
            } finally {
                program.endTransaction(tx, ok);
            }
        });
    }

    // ---- what this Ghidra has ----

    private void handleServerInfo(HttpExchange exchange) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("api: ").append(API_LEVEL).append('\n');
        sb.append("ghidra: ").append(Application.getApplicationVersion()).append('\n');
        sb.append("mode: ").append(SystemUtilities.isInHeadlessMode() ? "headless" : "gui")
          .append('\n');
        sb.append("java: ").append(System.getProperty("java.version")).append(" (")
          .append(System.getProperty("java.home")).append(")\n");
        sb.append("install: ").append(Application.getInstallationDirectory()).append('\n');
        sb.append("settings: ").append(Application.getUserSettingsDirectory()).append('\n');
        Project project = registry.getProject();
        sb.append("project: ").append(project != null
                ? project.getProjectLocator().toString() : "(none open)").append('\n');
        sb.append("programs_open: ").append(registry.listOpen().size()).append('\n');
        int running = 0;
        for (Jobs.Job job : jobs.list()) {
            if (!job.getStatus().isFinal()) {
                running++;
            }
        }
        sb.append("jobs_active: ").append(running).append('\n');
        sb.append("loaders: ").append(String.join(", ", LoaderService.getAllLoaderNames()))
          .append('\n');
        // Which 68000-family variants offer the Apollo compiler spec, if any.
        List<String> apollo = new ArrayList<>();
        for (LanguageDescription d : DefaultLanguageService.getLanguageService()
                .getLanguageDescriptions(false)) {
            if (!d.getLanguageID().getIdAsString().startsWith("68000:")) {
                continue;
            }
            for (CompilerSpecDescription c : d.getCompatibleCompilerSpecDescriptions()) {
                if (c.getCompilerSpecID().getIdAsString().equals("apollo")) {
                    apollo.add(d.getLanguageID().getIdAsString());
                }
            }
        }
        sb.append("apollo_cspec: ").append(apollo.isEmpty() ? "(not installed)"
                : String.join(", ", apollo)).append('\n');
        http.sendResponse(exchange, 200, sb.toString());
    }
}
