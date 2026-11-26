package ghidrahttp;

import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Long-running operations (import, auto-analysis, scripts) run as jobs so that no HTTP request
 * has to stay open for the minutes they can take. A request creates a job and returns its id;
 * the client then polls the job for status and new log output.
 *
 * Jobs run one at a time on a single worker thread, in the order they were submitted. That
 * keeps two agents from importing into, or analysing, the same project at the same moment.
 */
public class Jobs {

    public enum Status {
        QUEUED, RUNNING, DONE, FAILED, CANCELLED;

        public boolean isFinal() {
            return this == DONE || this == FAILED || this == CANCELLED;
        }
    }

    /** The work of a job. Throwing marks the job failed, with the message in its log. */
    public interface Body {
        void run(Job job) throws Exception;
    }

    public static class Job {
        public final int id;
        public final String kind;
        public final String title;
        public final long created = System.currentTimeMillis();
        private final StringBuilder log = new StringBuilder();
        private Status status = Status.QUEUED;
        private volatile String message = "";
        private long finished;

        public final TaskMonitor monitor = new TaskMonitorAdapter(true) {
            @Override
            public void setMessage(String msg) {
                message = msg != null ? msg : "";
            }
        };

        Job(int id, String kind, String title) {
            this.id = id;
            this.kind = kind;
            this.title = title;
        }

        /** Append a line to the job's log. */
        public synchronized void println(String line) {
            log.append(line).append('\n');
            notifyAll();
        }

        /** Append text to the job's log as is. */
        public synchronized void print(String text) {
            log.append(text);
            notifyAll();
        }

        public synchronized Status getStatus() {
            return status;
        }

        public String getMessage() {
            return message;
        }

        public synchronized int logLength() {
            return log.length();
        }

        public synchronized String logFrom(int offset) {
            if (offset < 0) {
                offset = 0;
            }
            return offset >= log.length() ? "" : log.substring(offset);
        }

        public synchronized long elapsedMillis() {
            return (status.isFinal() ? finished : System.currentTimeMillis()) - created;
        }

        private synchronized void setStatus(Status s) {
            status = s;
            if (s.isFinal()) {
                finished = System.currentTimeMillis();
            }
            notifyAll();
        }

        /**
         * Block until the log grows past offset or the job reaches a final status, for at most
         * timeoutMillis.
         */
        public synchronized void await(int offset, long timeoutMillis) {
            long deadline = System.currentTimeMillis() + timeoutMillis;
            while (!status.isFinal() && log.length() <= offset) {
                long left = deadline - System.currentTimeMillis();
                if (left <= 0) {
                    return;
                }
                try {
                    wait(left);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        }
    }

    private static final int KEEP = 200;

    private final Map<Integer, Job> jobs = new LinkedHashMap<>();
    private final ExecutorService worker = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "GhidraHTTP job worker");
        t.setDaemon(true);
        return t;
    });
    private int nextId = 1;

    public synchronized Job submit(String kind, String title, Body body) {
        Job job = new Job(nextId++, kind, title);
        jobs.put(job.id, job);
        while (jobs.size() > KEEP) {
            Integer oldest = jobs.keySet().iterator().next();
            if (!jobs.get(oldest).getStatus().isFinal()) {
                break;
            }
            jobs.remove(oldest);
        }
        worker.submit(() -> run(job, body));
        return job;
    }

    private void run(Job job, Body body) {
        if (job.monitor.isCancelled()) {
            job.println("Cancelled before it started");
            job.setStatus(Status.CANCELLED);
            return;
        }
        job.setStatus(Status.RUNNING);
        Msg.info(this, "GhidraHTTP job " + job.id + " started: " + job.title);
        try {
            body.run(job);
            if (job.monitor.isCancelled()) {
                job.println("Cancelled");
                job.setStatus(Status.CANCELLED);
            } else {
                job.setStatus(Status.DONE);
            }
        } catch (ghidra.util.exception.CancelledException e) {
            job.println("Cancelled");
            job.setStatus(Status.CANCELLED);
        } catch (Throwable t) {
            String msg = t.getMessage() != null ? t.getMessage() : t.toString();
            job.println("Error: " + msg);
            if (!(t instanceof JobFailure)) {
                StringWriter sw = new StringWriter();
                t.printStackTrace(new PrintWriter(sw));
                job.print(sw.toString());
            }
            job.setStatus(Status.FAILED);
        }
        Msg.info(this, "GhidraHTTP job " + job.id + " " + job.getStatus().name().toLowerCase() +
            ": " + job.title);
    }

    public synchronized Job get(int id) {
        return jobs.get(id);
    }

    public synchronized List<Job> list() {
        return new ArrayList<>(jobs.values());
    }

    public void shutdown() {
        for (Job job : list()) {
            if (!job.getStatus().isFinal()) {
                job.monitor.cancel();
            }
        }
        worker.shutdownNow();
    }

    /** A failure that is fully described by its message: no stack trace goes to the log. */
    public static class JobFailure extends Exception {
        private static final long serialVersionUID = 1L;

        public JobFailure(String message) {
            super(message);
        }
    }
}
