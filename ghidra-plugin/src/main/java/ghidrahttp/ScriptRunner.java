package ghidrahttp;

import generic.jar.ResourceFile;
import ghidra.app.plugin.core.osgi.BundleHost;
import ghidra.app.plugin.core.osgi.GhidraBundle;
import ghidra.app.plugin.core.osgi.GhidraSourceBundle;
import ghidra.app.script.GhidraScript;
import ghidra.app.script.GhidraScriptProvider;
import ghidra.app.script.GhidraScriptUtil;
import ghidra.app.script.GhidraState;
import ghidra.app.script.ScriptControls;
import ghidra.framework.model.Project;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramLocation;
import ghidra.util.ErrorDisplay;
import ghidra.util.ErrorLogger;
import ghidra.util.Msg;

import java.awt.Component;
import java.io.File;
import java.io.PrintWriter;
import java.io.Writer;
import java.lang.reflect.Field;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Runs a Ghidra script against a program from a job, the way the Script Manager or
 * analyzeHeadless -postScript would, and sends what the script prints to the job's log.
 *
 * The script's directory does not have to be registered beforehand: it is added to Ghidra's
 * script directories (the Bundle Manager list) on first use. The script is compiled by the
 * running Ghidra, on its own JDK.
 *
 * In the GUI a script's popup() opens a dialog and waits for someone to press OK. While a
 * script runs here, message dialogs raised on the script's thread are written to the job's log
 * instead. Dialogs that ask for input (askFile, askString, ...) cannot be answered this way:
 * a script run through this class must take its inputs from its arguments.
 */
class ScriptRunner {

    /** Script threads whose message dialogs go to a job log rather than the screen. */
    private static final Map<Thread, Jobs.Job> scriptThreads = new ConcurrentHashMap<>();
    private static boolean displayHooked;

    /** A Writer that appends to a job's log. */
    private static class JobWriter extends Writer {
        private final Jobs.Job job;

        JobWriter(Jobs.Job job) {
            this.job = job;
        }

        @Override
        public void write(char[] buf, int off, int len) {
            job.print(new String(buf, off, len));
        }

        @Override
        public void flush() {
            // nothing buffered
        }

        @Override
        public void close() {
            // the job owns the log
        }
    }

    /** Find a script from an absolute path, or by name in Ghidra's script directories. */
    static ResourceFile locate(String script) throws Jobs.JobFailure {
        File file = new File(script);
        if (file.isAbsolute()) {
            if (!file.isFile()) {
                throw new Jobs.JobFailure("Script not found: " + script);
            }
            return new ResourceFile(file).getCanonicalFile();
        }
        BundleHost host = GhidraScriptUtil.acquireBundleHostReference();
        try {
            ResourceFile found = GhidraScriptUtil.findScriptByName(script);
            if (found == null) {
                throw new Jobs.JobFailure("No script named " + script +
                    " in Ghidra's script directories; give its full path instead");
            }
            return found;
        } finally {
            GhidraScriptUtil.releaseBundleHostReference();
        }
    }

    static void run(Jobs.Job job, ResourceFile source, String[] args, Program program,
            Project project, PluginTool tool) throws Exception {
        PrintWriter writer = new PrintWriter(new JobWriter(job), true);

        // The bundle host must exist before the providers are asked for: the Java provider
        // takes the host when it is constructed, and the providers are created once and
        // cached. With no Script Manager open (a project window with no CodeBrowser) the host
        // only exists while someone holds a reference.
        BundleHost host = GhidraScriptUtil.acquireBundleHostReference();
        try {
            GhidraScriptProvider provider = GhidraScriptUtil.getProvider(source);
            if (provider == null) {
                throw new Jobs.JobFailure("Ghidra has no script support for " + source.getName() +
                    " (Java scripts end in .java)");
            }
            ResourceFile dir = source.getParentFile();
            GhidraBundle bundle = host.getGhidraBundle(dir);
            if (bundle == null) {
                bundle = host.add(dir, true, false);
                job.println("Added " + dir.getAbsolutePath() + " to Ghidra's script directories");
            } else if (!bundle.isEnabled()) {
                host.enable(bundle);
            }

            GhidraScript script;
            try {
                script = provider.getScriptInstance(source, writer);
            } catch (Exception | LinkageError e) {
                // Classes left in the shared compile cache by another JDK cannot be loaded
                // ("class file version"). Rebuild this directory's bundle once and retry.
                if (!(bundle instanceof GhidraSourceBundle) || !looksStale(e)) {
                    throw loadFailure(source, e);
                }
                job.println("Compiled classes for this script directory are stale; rebuilding");
                ((GhidraSourceBundle) bundle).clean();
                try {
                    script = provider.getScriptInstance(source, writer);
                } catch (Exception | LinkageError e2) {
                    throw loadFailure(source, e2);
                }
            }
            script.setScriptArgs(args);

            ProgramLocation location = program.getMinAddress() != null
                    ? new ProgramLocation(program, program.getMinAddress()) : null;
            GhidraState state = new GhidraState(tool, project, program, location, null, null);

            hookErrorDisplay();
            Thread thread = Thread.currentThread();
            scriptThreads.put(thread, job);
            try {
                script.execute(state, new ScriptControls(writer, writer, job.monitor));
            } finally {
                scriptThreads.remove(thread);
                writer.flush();
            }
        } finally {
            GhidraScriptUtil.releaseBundleHostReference();
        }
    }

    private static boolean looksStale(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            String m = String.valueOf(t.getMessage());
            if (t instanceof UnsupportedClassVersionError || m.contains("class file version") ||
                m.contains("activation error")) {
                return true;
            }
            if (t.getCause() == t) {
                break;
            }
        }
        return false;
    }

    private static Jobs.JobFailure loadFailure(ResourceFile source, Throwable e) {
        // Compiler errors were already written to the job log through the writer.
        return new Jobs.JobFailure("Could not load script " + source.getName() + ": " +
            (e.getMessage() != null ? e.getMessage() : e.toString()));
    }

    /**
     * Wrap Ghidra's message-dialog display once, so that dialogs raised on a script thread are
     * logged to its job. Every other thread sees the display it had before.
     */
    private static synchronized void hookErrorDisplay() {
        if (displayHooked) {
            return;
        }
        displayHooked = true;
        try {
            Field field = Msg.class.getDeclaredField("errorDisplay");
            field.setAccessible(true);
            ErrorDisplay original = (ErrorDisplay) field.get(null);
            Msg.setErrorDisplay(new ErrorDisplay() {
                private Jobs.Job job() {
                    return scriptThreads.get(Thread.currentThread());
                }

                private void log(Jobs.Job job, String kind, String title, Object message,
                        Throwable t) {
                    job.println("[" + kind + " dialog] " + title + ": " + message +
                        (t != null ? " (" + t + ")" : ""));
                }

                @Override
                public void displayInfoMessage(ErrorLogger logger, Object originator,
                        Component parent, String title, Object message) {
                    Jobs.Job job = job();
                    if (job != null) {
                        log(job, "info", title, message, null);
                    } else {
                        original.displayInfoMessage(logger, originator, parent, title, message);
                    }
                }

                @Override
                public void displayErrorMessage(ErrorLogger logger, Object originator,
                        Component parent, String title, Object message, Throwable throwable) {
                    Jobs.Job job = job();
                    if (job != null) {
                        log(job, "error", title, message, throwable);
                    } else {
                        original.displayErrorMessage(logger, originator, parent, title, message,
                            throwable);
                    }
                }

                @Override
                public void displayWarningMessage(ErrorLogger logger, Object originator,
                        Component parent, String title, Object message, Throwable throwable) {
                    Jobs.Job job = job();
                    if (job != null) {
                        log(job, "warning", title, message, throwable);
                    } else {
                        original.displayWarningMessage(logger, originator, parent, title,
                            message, throwable);
                    }
                }
            });
        } catch (ReflectiveOperationException | RuntimeException e) {
            Msg.warn(ScriptRunner.class,
                "Could not redirect script dialogs; a script's popup() will wait for a click: " + e);
        }
    }
}
