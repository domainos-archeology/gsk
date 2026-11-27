package ghidrahttp;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import generic.stl.Pair;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.plugin.core.analysis.AutoAnalysisManagerListener;
import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.FileByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.importer.ProgramLoader;
import ghidra.app.util.opinion.LoadResults;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loaded;
import ghidra.app.util.opinion.Loader;
import ghidra.app.util.opinion.LoaderMap;
import ghidra.app.util.opinion.LoaderService;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectData;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.util.GhidraProgramUtilities;

import java.io.File;
import java.io.IOException;
import java.nio.file.AccessMode;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import org.apache.commons.io.FilenameUtils;

/**
 * Endpoints for the steps that used to need the Ghidra GUI: importing a file into the project
 * and running auto-analysis, plus the job endpoints those long operations report through.
 *
 * Nothing here replaces or deletes a project file. An import whose target name already exists
 * is refused.
 */
class Automation {

    /** Prefix of form parameters that carry loader options: "larg:Base Address=0x800000". */
    static final String LOADER_ARG_PREFIX = "larg:";

    private final GhidraHTTPServer http;
    private final ProgramRegistry registry;
    private final Jobs jobs = new Jobs();

    Automation(GhidraHTTPServer http, ProgramRegistry registry) {
        this.http = http;
        this.registry = registry;
    }

    void register(HttpServer server) {
        server.createContext("/import", this::handleImport);
        server.createContext("/import_probe", this::handleProbe);
        server.createContext("/analyze_program", this::handleAnalyze);
        server.createContext("/run_script", this::handleRunScript);
        server.createContext("/job", this::handleJob);
        server.createContext("/jobs", this::handleJobs);
        server.createContext("/job_cancel", this::handleJobCancel);
        new ProgramOps(http, registry, jobs).register(server);
        new Dumps(http, registry).register(server);
    }

    void shutdown() {
        jobs.shutdown();
    }

    Jobs getJobs() {
        return jobs;
    }

    private Map<String, String> params(HttpExchange exchange) throws IOException {
        return "POST".equals(exchange.getRequestMethod())
            ? http.parseFormData(exchange)
            : http.parseQueryString(exchange.getRequestURI().getRawQuery());
    }

    private static boolean isTrue(String s) {
        return "true".equalsIgnoreCase(s) || "1".equals(s);
    }

    private void started(HttpExchange exchange, Jobs.Job job) throws IOException {
        http.sendResponse(exchange, 202, "job " + job.id + "\n");
    }

    // ---- jobs ----

    private static String describe(Jobs.Job job) {
        return String.format("%d\t%s\t%s\t%.1fs\t%s", job.id, job.kind,
            job.getStatus().name().toLowerCase(), job.elapsedMillis() / 1000.0, job.title);
    }

    private void handleJobs(HttpExchange exchange) throws IOException {
        StringBuilder sb = new StringBuilder();
        for (Jobs.Job job : jobs.list()) {
            sb.append(describe(job)).append('\n');
        }
        if (sb.length() == 0) {
            sb.append("No jobs\n");
        }
        http.sendResponse(exchange, 200, sb.toString());
    }

    private Jobs.Job jobParam(HttpExchange exchange, Map<String, String> p) throws IOException {
        Jobs.Job job = null;
        try {
            job = jobs.get(Integer.parseInt(p.getOrDefault("id", "")));
        } catch (NumberFormatException e) {
            // falls through to the error below
        }
        if (job == null) {
            http.sendError(exchange, 404, "No such job: " + p.get("id"));
        }
        return job;
    }

    /**
     * Job status and log. "offset" is how much of the log the caller already has; "wait" is how
     * many seconds to hold the request open until there is something new (at most 30).
     * The reply is a header block, a "---" line, then the log text from offset.
     */
    private void handleJob(HttpExchange exchange) throws IOException {
        Map<String, String> p = params(exchange);
        Jobs.Job job = jobParam(exchange, p);
        if (job == null) {
            return;
        }
        int offset = 0;
        int wait = 0;
        try {
            offset = Integer.parseInt(p.getOrDefault("offset", "0"));
            wait = Integer.parseInt(p.getOrDefault("wait", "0"));
        } catch (NumberFormatException e) {
            http.sendError(exchange, 400, "offset and wait must be numbers");
            return;
        }
        if (wait > 0) {
            job.await(offset, Math.min(wait, 30) * 1000L);
        }
        String status;
        String text;
        int next;
        synchronized (job) {
            status = job.getStatus().name().toLowerCase();
            text = job.logFrom(offset);
            next = job.logLength();
        }
        StringBuilder sb = new StringBuilder();
        sb.append("job: ").append(job.id).append('\n');
        sb.append("kind: ").append(job.kind).append('\n');
        sb.append("title: ").append(job.title).append('\n');
        sb.append("status: ").append(status).append('\n');
        sb.append("message: ").append(job.getMessage().replace('\n', ' ')).append('\n');
        sb.append("next: ").append(next).append('\n');
        sb.append("---\n").append(text);
        http.sendResponse(exchange, 200, sb.toString());
    }

    private void handleJobCancel(HttpExchange exchange) throws IOException {
        Map<String, String> p = params(exchange);
        Jobs.Job job = jobParam(exchange, p);
        if (job == null) {
            return;
        }
        job.monitor.cancel();
        http.sendResponse(exchange, 200, "Cancel requested for job " + job.id + "\n");
    }

    // ---- import ----

    private static String normalizeFolder(String folder) {
        if (folder == null || folder.isEmpty()) {
            return "/";
        }
        String f = folder.startsWith("/") ? folder : "/" + folder;
        while (f.length() > 1 && f.endsWith("/")) {
            f = f.substring(0, f.length() - 1);
        }
        return f;
    }

    private static String join(String folder, String name) {
        return folder.endsWith("/") ? folder + name : folder + "/" + name;
    }

    /** The project path a Loaded will be saved at (mirrors what Loaded.save does). */
    private static String targetPath(Loaded<Program> loaded) {
        String name = loaded.getName();
        String folder = normalizeFolder(
            join(normalizeFolder(loaded.getProjectFolderPath()), FilenameUtils.getFullPath(name)));
        return join(folder, FilenameUtils.getName(name));
    }

    private static boolean exists(ProjectData pd, String path) {
        return pd.getFile(path) != null || pd.getFolder(path) != null;
    }

    private Project requireProject(HttpExchange exchange) throws IOException {
        Project project = registry.getProject();
        if (project == null) {
            http.sendError(exchange, 503, "No project is open in Ghidra");
        }
        return project;
    }

    private File requireFile(HttpExchange exchange, Map<String, String> p) throws IOException {
        String path = p.get("file");
        if (path == null || path.isEmpty()) {
            http.sendError(exchange, 400, "Missing 'file' parameter");
            return null;
        }
        File file = new File(path);
        if (!file.isAbsolute()) {
            http.sendError(exchange, 400, "'file' must be an absolute path: " + path);
            return null;
        }
        if (!file.isFile() || !file.canRead()) {
            http.sendError(exchange, 404, "Not a readable file: " + path);
            return null;
        }
        return file;
    }

    private void handleImport(HttpExchange exchange) throws IOException {
        if (!"POST".equals(exchange.getRequestMethod())) {
            http.sendError(exchange, 405, "Use POST");
            return;
        }
        Map<String, String> p = params(exchange);
        File file = requireFile(exchange, p);
        if (file == null) {
            return;
        }
        Project project = requireProject(exchange);
        if (project == null) {
            return;
        }
        String folder = normalizeFolder(p.get("folder"));
        String name = p.get("name");
        if (name != null && (name.isEmpty() || name.contains("/"))) {
            http.sendError(exchange, 400, "'name' must be a plain file name; use 'folder' for the path");
            return;
        }
        String loader = p.get("loader");
        if (loader != null && !loader.isEmpty() && LoaderService.getLoaderClassByName(loader) == null) {
            http.sendError(exchange, 400, "No such loader: " + loader + ". Loaders: " +
                String.join(", ", LoaderService.getAllLoaderNames()));
            return;
        }
        // Early refusal when the target is already known; checked again after loading.
        String likely = join(folder, name != null ? name : file.getName());
        if (exists(project.getProjectData(), likely)) {
            http.sendError(exchange, 409, "Already in the project: " + likely +
                ". Nothing was imported; pass a different name to import beside it.");
            return;
        }
        List<Pair<String, String>> loaderArgs = new ArrayList<>();
        for (Map.Entry<String, String> e : p.entrySet()) {
            if (e.getKey().startsWith(LOADER_ARG_PREFIX)) {
                loaderArgs.add(new Pair<>(e.getKey().substring(LOADER_ARG_PREFIX.length()), e.getValue()));
            }
        }
        boolean analyze = isTrue(p.get("analyze"));

        Jobs.Job job = jobs.submit("import", file.getPath() + " -> " + likely, j -> {
            String path = doImport(j, project, file, folder, name, loader, p.get("language"),
                p.get("cspec"), loaderArgs);
            if (analyze) {
                Program program = registry.resolve(path);
                doAnalyze(j, program);
                registry.save(program);
                j.println("Saved " + path);
            }
        });
        started(exchange, job);
    }

    private String doImport(Jobs.Job job, Project project, File file, String folder, String name,
            String loader, String language, String cspec, List<Pair<String, String>> loaderArgs)
            throws Exception {
        MessageLog log = new MessageLog();
        ProgramLoader.Builder b = ProgramLoader.builder()
            .source(file)
            .project(project)
            .projectFolderPath(folder)
            .log(log)
            .monitor(job.monitor);
        if (name != null) {
            b.name(name);
        }
        if (loader != null && !loader.isEmpty()) {
            b.loaders(loader);
        }
        if (language != null && !language.isEmpty()) {
            b.language(language);
        }
        if (cspec != null && !cspec.isEmpty()) {
            b.compiler(cspec);
        }
        if (!loaderArgs.isEmpty()) {
            b.loaderArgs(resolveLoaderArgs(file, loader, language, loaderArgs));
        }

        ProjectData pd = project.getProjectData();
        String primaryPath;
        LoadResults<Program> loadResults;
        try {
            loadResults = b.load();
        } catch (ghidra.program.model.lang.LanguageNotFoundException
                | ghidra.app.util.opinion.LoadException e) {
            // Wrong language, compiler or loader for this file: the message says it all.
            throw new Jobs.JobFailure(e.getMessage());
        }
        try (LoadResults<Program> results = loadResults) {
            for (Loaded<Program> loaded : results) {
                String target = targetPath(loaded);
                if (exists(pd, target)) {
                    throw new Jobs.JobFailure("Already in the project: " + target +
                        ". Nothing was imported; pass a different name to import beside it.");
                }
            }
            results.save(job.monitor);
            DomainFile primary = results.getPrimary().getSavedDomainFile();
            primaryPath = primary.getPathname();
            for (Loaded<Program> loaded : results) {
                DomainFile df = loaded.getSavedDomainFile();
                job.println("Imported " + df.getPathname());
                loaded.apply(program -> describeProgram(job, program));
            }
        }
        if (log.hasMessages()) {
            job.println("Loader messages:");
            for (String line : log.toString().split("\n")) {
                job.println("  " + line);
            }
        }
        return primaryPath;
    }

    /**
     * Turn loader options given by their Ghidra name ("Base Address") or command-line name
     * ("-loader-baseAddr") into the command-line form ProgramLoader matches on, refusing
     * options the loader does not have and values it cannot parse. ProgramLoader itself only
     * logs a warning and carries on, which would import at the wrong address unnoticed.
     */
    private List<Pair<String, String>> resolveLoaderArgs(File file, String loaderName,
            String language, List<Pair<String, String>> args) throws Exception {
        Class<? extends Loader> wanted = loaderName != null && !loaderName.isEmpty()
                ? LoaderService.getLoaderClassByName(loaderName) : null;
        try (ByteProvider provider = new FileByteProvider(file,
                FileSystemService.getInstance().getLocalFSRL(file), AccessMode.READ)) {
            LoaderMap map = LoaderService.getSupportedLoadSpecs(provider,
                l -> wanted == null || l.getClass().equals(wanted));
            if (map.isEmpty()) {
                throw new Jobs.JobFailure(wanted != null
                        ? "Loader " + loaderName + " does not accept this file"
                        : "No loader accepts this file");
            }
            Map.Entry<Loader, Collection<LoadSpec>> entry = map.entrySet().iterator().next();
            Loader loader = entry.getKey();
            LoadSpec spec = null;
            for (LoadSpec candidate : entry.getValue()) {
                if (spec == null || (candidate.isPreferred() && !spec.isPreferred())) {
                    spec = candidate;
                }
            }
            if (spec == null) {
                throw new Jobs.JobFailure("Loader " + loader.getName() + " offers no language");
            }
            String languageId = language != null && !language.isEmpty() ? language
                    : (spec.getLanguageCompilerSpec() != null
                            ? spec.getLanguageCompilerSpec().languageID.getIdAsString() : null);
            ghidra.program.model.address.AddressFactory addrFactory = null;
            if (languageId != null) {
                addrFactory = ghidra.program.util.DefaultLanguageService.getLanguageService()
                    .getLanguage(new ghidra.program.model.lang.LanguageID(languageId))
                    .getAddressFactory();
            }
            List<Option> options = loader.getDefaultOptions(provider, spec, null, false, false);
            List<Pair<String, String>> out = new ArrayList<>();
            for (Pair<String, String> arg : args) {
                Option match = null;
                for (Option option : options) {
                    String cmd = option.getArg();
                    if (arg.first.equalsIgnoreCase(option.getName()) ||
                        (cmd != null && (arg.first.equalsIgnoreCase(cmd) ||
                            ("-loader-" + arg.first).equalsIgnoreCase(cmd)))) {
                        match = option;
                        break;
                    }
                }
                if (match == null || match.getArg() == null) {
                    List<String> names = new ArrayList<>();
                    for (Option option : options) {
                        if (option.getArg() != null) {
                            names.add('"' + option.getName() + '"');
                        }
                    }
                    throw new Jobs.JobFailure("Loader " + loader.getName() +
                        (match == null ? " has no option \"" : " cannot set option \"") +
                        arg.first + "\". Its options: " + String.join(", ", names));
                }
                if (!match.parseAndSetValueByType(arg.second, addrFactory)) {
                    throw new Jobs.JobFailure("Bad value for loader option \"" + match.getName() +
                        "\": " + arg.second);
                }
                out.add(new Pair<>(match.getArg(), arg.second));
            }
            // Raw Binary keeps Length at the whole file when only an offset is given, and then
            // rejects the pair. An offset alone means "from there to the end".
            Option offsetOpt = null;
            Option lengthOpt = null;
            boolean lengthGiven = false;
            for (Option option : options) {
                if (option.getName().equals("File Offset")) {
                    offsetOpt = option;
                } else if (option.getName().equals("Length")) {
                    lengthOpt = option;
                }
            }
            for (Pair<String, String> o : out) {
                lengthGiven |= lengthOpt != null && o.first.equals(lengthOpt.getArg());
            }
            if (offsetOpt != null && lengthOpt != null && !lengthGiven &&
                offsetOpt.getValue() instanceof ghidra.app.util.HexLong off &&
                off.longValue() > 0 && off.longValue() < file.length()) {
                String rest = "0x" + Long.toHexString(file.length() - off.longValue());
                lengthOpt.parseAndSetValueByType(rest, addrFactory);
                out.add(new Pair<>(lengthOpt.getArg(), rest));
            }
            String problem = loader.validateOptions(provider, spec, options, null);
            if (problem != null) {
                throw new Jobs.JobFailure("Loader options rejected: " + problem);
            }
            return out;
        }
    }

    private static void describeProgram(Jobs.Job job, Program program) {
        job.println("  format:   " + program.getExecutableFormat());
        job.println("  language: " + program.getLanguageID() + "  compiler: " +
            program.getCompilerSpec().getCompilerSpecID());
        job.println("  image base: " + program.getImageBase());
        for (MemoryBlock block : program.getMemory().getBlocks()) {
            job.println(String.format("  block %-12s %s-%s  %s%s%s%s", block.getName(),
                block.getStart(), block.getEnd(),
                block.isRead() ? "r" : "-", block.isWrite() ? "w" : "-",
                block.isExecute() ? "x" : "-", block.isInitialized() ? "" : "  uninitialized"));
        }
    }

    /**
     * Report what Ghidra would do with a file without importing it: every loader that accepts
     * it, the language/compiler pairs each offers, and each loader's options.
     */
    private void handleProbe(HttpExchange exchange) throws IOException {
        Map<String, String> p = params(exchange);
        File file = requireFile(exchange, p);
        if (file == null) {
            return;
        }
        StringBuilder sb = new StringBuilder();
        sb.append("File: ").append(file.getPath()).append(" (").append(file.length()).append(" bytes)\n");
        try (ByteProvider provider = new FileByteProvider(file,
                FileSystemService.getInstance().getLocalFSRL(file), AccessMode.READ)) {
            LoaderMap map = LoaderService.getAllSupportedLoadSpecs(provider);
            if (map.isEmpty()) {
                sb.append("No loader accepts this file\n");
            }
            boolean first = true;
            for (Map.Entry<Loader, Collection<LoadSpec>> e : map.entrySet()) {
                Loader loader = e.getKey();
                sb.append('\n').append("Loader: ").append(loader.getName())
                  .append("  (--loader ").append(loader.getClass().getSimpleName()).append(")")
                  .append(first ? "  [default]" : "").append('\n');
                first = false;
                LoadSpec preferred = null;
                int shown = 0;
                int total = e.getValue().size();
                for (LoadSpec spec : e.getValue()) {
                    if (spec.isPreferred() && preferred == null) {
                        preferred = spec;
                    }
                }
                for (LoadSpec spec : e.getValue()) {
                    // Raw Binary offers every language Ghidra has; list only preferred ones then.
                    if (total > 12 && !spec.isPreferred()) {
                        continue;
                    }
                    LanguageCompilerSpecPair pair = spec.getLanguageCompilerSpec();
                    sb.append("  language: ")
                      .append(pair != null ? pair.languageID + "  compiler: " + pair.compilerSpecID : "(none)")
                      .append(spec.isPreferred() ? "  [preferred]" : "").append('\n');
                    shown++;
                }
                if (shown < total) {
                    sb.append("  (").append(total - shown)
                      .append(" more language/compiler pairs; pass --language and --cspec)\n");
                }
                LoadSpec forOptions = preferred != null ? preferred
                        : (e.getValue().isEmpty() ? null : e.getValue().iterator().next());
                if (forOptions != null) {
                    try {
                        List<Option> options =
                            loader.getDefaultOptions(provider, forOptions, null, false, false);
                        for (Option option : options) {
                            sb.append("  option: ").append(option.getName()).append(" = ")
                              .append(String.valueOf(option.getValue()))
                              .append(option.getArg() == null ? "  (cannot be set)" : "")
                              .append('\n');
                        }
                    } catch (Exception ex) {
                        sb.append("  (options unavailable: ").append(ex.getMessage()).append(")\n");
                    }
                }
            }
        } catch (Exception e) {
            http.sendError(exchange, 500, "Probe failed: " + e);
            return;
        }
        http.sendResponse(exchange, 200, sb.toString());
    }

    // ---- analysis ----

    private void handleAnalyze(HttpExchange exchange) throws IOException {
        if (!"POST".equals(exchange.getRequestMethod())) {
            http.sendError(exchange, 405, "Use POST");
            return;
        }
        Map<String, String> p = params(exchange);
        Program program = http.resolveProgram(exchange, p);
        if (program == null) {
            return;
        }
        boolean save = isTrue(p.get("save"));
        String path = ProgramRegistry.pathOf(program);
        Jobs.Job job = jobs.submit("analyze", path, j -> {
            doAnalyze(j, program);
            if (save) {
                registry.save(program);
                j.println("Saved " + path);
            } else {
                j.println("Not saved; run 'gsk program save' to keep the result");
            }
        });
        started(exchange, job);
    }

    // ---- scripts ----

    /**
     * Run a Ghidra script against a program. "script" is an absolute path or the name of a
     * script in Ghidra's script directories; "arg.0", "arg.1", ... are its arguments.
     */
    private void handleRunScript(HttpExchange exchange) throws IOException {
        if (!"POST".equals(exchange.getRequestMethod())) {
            http.sendError(exchange, 405, "Use POST");
            return;
        }
        Map<String, String> p = params(exchange);
        String scriptSpec = p.get("script");
        if (scriptSpec == null || scriptSpec.isEmpty()) {
            http.sendError(exchange, 400, "Missing 'script' parameter");
            return;
        }
        generic.jar.ResourceFile source;
        try {
            source = ScriptRunner.locate(scriptSpec);
        } catch (Jobs.JobFailure e) {
            http.sendError(exchange, 404, e.getMessage());
            return;
        }
        List<String> args = new ArrayList<>();
        for (int i = 0; p.containsKey("arg." + i); i++) {
            args.add(p.get("arg." + i));
        }
        Program program = http.resolveProgram(exchange, p);
        if (program == null) {
            return;
        }
        boolean save = isTrue(p.get("save"));
        String path = ProgramRegistry.pathOf(program);
        Jobs.Job job = jobs.submit("script", source.getName() + " on " + path, j -> {
            if (program.isClosed()) {
                throw new Jobs.JobFailure("Program was closed before the script started");
            }
            j.println("Running " + source.getAbsolutePath() + " on " + path);
            ScriptRunner.run(j, source, args.toArray(new String[0]), program,
                registry.getProject(), registry.toolFor(program));
            if (j.monitor.isCancelled()) {
                return;
            }
            j.println("Script finished");
            if (save) {
                registry.save(program);
                j.println("Saved " + path);
            } else if (program.isChanged()) {
                j.println("Not saved; run 'gsk program save' to keep the changes");
            }
        });
        started(exchange, job);
    }

    /** Run Ghidra's auto-analysis over the whole program and wait for it to finish. */
    private void doAnalyze(Jobs.Job job, Program program) throws Exception {
        if (program.isClosed()) {
            throw new Jobs.JobFailure("Program was closed before analysis started");
        }
        String path = ProgramRegistry.pathOf(program);
        AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(program);
        if (mgr.isAnalyzing()) {
            throw new Jobs.JobFailure("Analysis is already running on " + path);
        }
        int before = program.getFunctionManager().getFunctionCount();
        long start = System.currentTimeMillis();
        job.println("Analyzing " + path + " (" + before + " functions before)");

        CountDownLatch ended = new CountDownLatch(1);
        AutoAnalysisManagerListener listener = (m, cancelled) -> ended.countDown();
        mgr.addListener(listener);
        int tx = program.startTransaction("Auto Analysis");
        try {
            mgr.initializeOptions();
            mgr.reAnalyzeAll(null);
            // With the program open in a CodeBrowser this hands the work to that tool's
            // background thread and returns at once; otherwise it runs here to completion.
            boolean inTool = mgr.getAnalysisTool() != null;
            mgr.startAnalysis(job.monitor);
            if (inTool) {
                int idle = 0;
                while (!ended.await(500, TimeUnit.MILLISECONDS)) {
                    if (job.monitor.isCancelled()) {
                        mgr.cancelQueuedTasks();
                        break;
                    }
                    // Guard against a missed end notification.
                    idle = mgr.isAnalyzing() ? 0 : idle + 1;
                    if (idle > 20) {
                        break;
                    }
                }
            }
            if (!job.monitor.isCancelled()) {
                GhidraProgramUtilities.markProgramAnalyzed(program);
            }
        } finally {
            mgr.removeListener(listener);
            program.endTransaction(tx, true);
        }
        if (job.monitor.isCancelled()) {
            job.println("Analysis cancelled; what it had done so far is kept");
            return;
        }
        int after = program.getFunctionManager().getFunctionCount();
        job.println(String.format("Analysis finished in %.1fs: %d functions (%+d)",
            (System.currentTimeMillis() - start) / 1000.0, after, after - before));
    }
}
