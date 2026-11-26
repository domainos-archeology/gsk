package cli

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

// Long operations (import, auto-analysis) run on the server as jobs. A request
// starts one and returns its id; the client then polls for status and log
// output, so no single HTTP request has to outlive the operation.

// call performs a request with no program targeting and turns an HTTP error
// status into a Go error carrying the server's message.
func (c *GhidraClient) call(method, endpoint string, data url.Values) ([]byte, error) {
	var resp *http.Response
	var err error
	if method == http.MethodPost {
		resp, err = c.http.Post(c.baseURL+endpoint, "application/x-www-form-urlencoded",
			strings.NewReader(data.Encode()))
	} else {
		if len(data) > 0 {
			endpoint += "?" + data.Encode()
		}
		resp, err = c.http.Get(c.baseURL + endpoint)
	}
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		msg := strings.TrimSpace(string(body))
		msg = strings.TrimPrefix(msg, "Error: ")
		if resp.StatusCode == http.StatusNotFound && strings.Contains(msg, "No context found") {
			path, _, _ := strings.Cut(endpoint, "?")
			msg = "the GhidraHTTP plugin running in Ghidra is too old for this command (no " +
				path + " endpoint); install the current plugin and restart Ghidra"
		}
		return nil, fmt.Errorf("%s", msg)
	}
	return body, nil
}

// parseJobID reads the "job N" reply of an endpoint that starts a job.
func parseJobID(body []byte) (int, error) {
	fields := strings.Fields(string(body))
	if len(fields) == 2 && fields[0] == "job" {
		if id, err := strconv.Atoi(fields[1]); err == nil {
			return id, nil
		}
	}
	return 0, fmt.Errorf("unexpected reply from server: %q", strings.TrimSpace(string(body)))
}

// JobState is one poll of a job.
type JobState struct {
	ID      int
	Kind    string
	Title   string
	Status  string // queued, running, done, failed, cancelled
	Message string
	Next    int    // log offset to pass to the next poll
	Log     string // log text since the offset that was asked for
}

// Final reports whether the job has stopped.
func (s JobState) Final() bool {
	return s.Status == "done" || s.Status == "failed" || s.Status == "cancelled"
}

func parseJobState(body string) (JobState, error) {
	var st JobState
	head, log, found := strings.Cut(body, "---\n")
	if !found {
		return st, fmt.Errorf("unexpected job reply: %q", body)
	}
	st.Log = log
	for line := range strings.SplitSeq(head, "\n") {
		key, value, ok := strings.Cut(line, ": ")
		if !ok {
			key, value = strings.TrimSuffix(line, ":"), ""
		}
		switch key {
		case "job":
			st.ID, _ = strconv.Atoi(value)
		case "kind":
			st.Kind = value
		case "title":
			st.Title = value
		case "status":
			st.Status = value
		case "message":
			st.Message = value
		case "next":
			st.Next, _ = strconv.Atoi(value)
		}
	}
	if st.Status == "" {
		return st, fmt.Errorf("job reply has no status: %q", body)
	}
	return st, nil
}

// PollJob asks for a job's state and its log from offset on, holding the
// request open up to wait seconds until there is something new.
func (c *GhidraClient) PollJob(id, offset, wait int) (JobState, error) {
	q := url.Values{}
	q.Set("id", strconv.Itoa(id))
	q.Set("offset", strconv.Itoa(offset))
	q.Set("wait", strconv.Itoa(wait))
	body, err := c.call(http.MethodGet, "/job", q)
	if err != nil {
		return JobState{}, err
	}
	return parseJobState(string(body))
}

// WaitJob follows a job to its end, copying its log to out as it grows and
// progress messages to progress. It returns an error if the job did not finish
// successfully.
func (c *GhidraClient) WaitJob(id int, out, progress io.Writer) error {
	offset := 0
	lastMessage := ""
	for {
		st, err := c.PollJob(id, offset, 20)
		if err != nil {
			return err
		}
		if st.Log != "" {
			fmt.Fprint(out, st.Log)
		} else if progress != nil && !st.Final() && st.Message != "" && st.Message != lastMessage {
			fmt.Fprintf(progress, "... %s\n", st.Message)
			lastMessage = st.Message
		}
		offset = st.Next
		if st.Final() {
			if st.Status != "done" {
				return fmt.Errorf("job %d %s", id, st.Status)
			}
			return nil
		}
	}
}

// ListJobs returns the server's job table.
func (c *GhidraClient) ListJobs() ([]byte, error) {
	return c.call(http.MethodGet, "/jobs", nil)
}

// CancelJob asks a job to stop.
func (c *GhidraClient) CancelJob(id int) ([]byte, error) {
	data := url.Values{}
	data.Set("id", strconv.Itoa(id))
	return c.call(http.MethodPost, "/job_cancel", data)
}

// runJob starts a job with start and, unless noWait, follows it to the end.
// It exits the process with status 1 on any failure.
func runJob(client *GhidraClient, noWait bool, start func() ([]byte, error)) {
	body, err := start()
	if err != nil {
		fail(err)
	}
	id, err := parseJobID(body)
	if err != nil {
		fail(err)
	}
	if noWait {
		fmt.Printf("job %d started; follow it with: gsk job wait %d\n", id, id)
		return
	}
	if err := client.WaitJob(id, os.Stdout, os.Stderr); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintf(os.Stderr, "Error: %v\n", err)
	os.Exit(1)
}

func jobIDArg(arg string) int {
	id, err := strconv.Atoi(arg)
	if err != nil {
		fail(fmt.Errorf("job id must be a number, got %q", arg))
	}
	return id
}

var jobCmd = &cobra.Command{
	Use:   "job",
	Short: "Follow long-running operations (import, analysis)",
	Long: `Imports and auto-analysis run inside Ghidra as jobs, one at a time in the
order they were started. The commands that start them wait and print the
job's output by default; with --no-wait they print the job id instead.

Examples:
  gsk job list           # every job this Ghidra session has run
  gsk job wait 3         # follow job 3 to its end (exit status 1 if it failed)
  gsk job status 3       # where job 3 is now, with its output so far
  gsk job cancel 3
`,
}

var jobListCmd = &cobra.Command{
	Use:   "list",
	Short: "List jobs: id, kind, status, elapsed time, title",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		body, err := newClient().ListJobs()
		if err != nil {
			fail(err)
		}
		fmt.Print(string(body))
	},
}

var jobWaitCmd = &cobra.Command{
	Use:   "wait <id>",
	Short: "Follow a job to its end, printing its output",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		if err := newClient().WaitJob(jobIDArg(args[0]), os.Stdout, os.Stderr); err != nil {
			fail(err)
		}
	},
}

var jobStatusCmd = &cobra.Command{
	Use:   "status <id>",
	Short: "Show a job's status and its output so far",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		st, err := newClient().PollJob(jobIDArg(args[0]), 0, 0)
		if err != nil {
			fail(err)
		}
		fmt.Printf("job %d (%s): %s\n%s\n", st.ID, st.Kind, st.Status, st.Title)
		if !st.Final() && st.Message != "" {
			fmt.Printf("now: %s\n", st.Message)
		}
		if st.Log != "" {
			fmt.Printf("\n%s", st.Log)
		}
	},
}

var jobCancelCmd = &cobra.Command{
	Use:   "cancel <id>",
	Short: "Ask a job to stop",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		body, err := newClient().CancelJob(jobIDArg(args[0]))
		if err != nil {
			fail(err)
		}
		fmt.Print(string(body))
	},
}

func init() {
	jobCmd.AddCommand(jobListCmd, jobWaitCmd, jobStatusCmd, jobCancelCmd)
	rootCmd.AddCommand(jobCmd)
}
