package ghidrahttp;

import ghidra.GhidraApplicationLayout;
import ghidra.GhidraLaunchable;
import ghidra.app.script.GhidraScriptUtil;
import ghidra.base.project.GhidraProject;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.util.Msg;

import java.io.File;

/**
 * Runs the GhidraHTTP server without the Ghidra GUI, over one project.
 *
 * Launched through Ghidra's own launcher so the classpath, extensions and processor modules are
 * the same ones the GUI would use:
 *
 *   support/launch.sh fg jdk GhidraHTTP "" "-Djava.awt.headless=true" \
 *       ghidrahttp.HeadlessServer &lt;project dir&gt; &lt;project name&gt; [--port N] [--create]
 *
 * A Ghidra project can be open in only one process, so this cannot serve a project the GUI has
 * open. The process runs until it is killed; programs with unsaved changes are not saved on
 * exit, as with the GUI server.
 */
public class HeadlessServer implements GhidraLaunchable {

    @Override
    public void launch(GhidraApplicationLayout layout, String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println(
                "usage: HeadlessServer <project dir> <project name> [--port N] [--create]");
            System.exit(2);
        }
        String projectDir = args[0];
        String projectName = args[1];
        int port = 8080;
        boolean create = false;
        for (int i = 2; i < args.length; i++) {
            if (args[i].equals("--port") && i + 1 < args.length) {
                port = Integer.parseInt(args[++i]);
            } else if (args[i].equals("--create")) {
                create = true;
            } else {
                System.err.println("Unknown argument: " + args[i]);
                System.exit(2);
            }
        }

        if (!Application.isInitialized()) {
            Application.initializeApplication(layout, new HeadlessGhidraApplicationConfiguration());
        }

        GhidraProject project;
        File marker = new File(projectDir, projectName + ".gpr");
        if (marker.exists()) {
            project = GhidraProject.openProject(projectDir, projectName);
        } else if (create) {
            new File(projectDir).mkdirs();
            project = GhidraProject.createProject(projectDir, projectName, false);
        } else {
            System.err.println("No project " + marker + " (pass --create to make one)");
            System.exit(1);
            return;
        }

        // Scripts need the OSGi bundle host; in the GUI the Script Manager owns it.
        GhidraScriptUtil.acquireBundleHostReference();

        ProgramRegistry registry = new ProgramRegistry(null, project.getProject());
        GhidraHTTPServer server = new GhidraHTTPServer(port, null, registry);
        server.start();
        Msg.info(this, "GhidraHTTP headless server ready on port " + port + ", project " + marker);
        System.out.println("GhidraHTTP headless server ready on port " + port);

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            server.stop();
            registry.releaseAll();
            project.close();
        }, "GhidraHTTP shutdown"));

        Thread.currentThread().join();
    }
}
