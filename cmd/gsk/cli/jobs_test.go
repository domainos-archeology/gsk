package cli

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestParseJobID(t *testing.T) {
	if id, err := parseJobID([]byte("job 12\n")); err != nil || id != 12 {
		t.Errorf("parseJobID = %d, %v; want 12, nil", id, err)
	}
	for _, bad := range []string{"", "OK", "job", "job x", "<h1>404 Not Found</h1>"} {
		if _, err := parseJobID([]byte(bad)); err == nil {
			t.Errorf("parseJobID(%q) succeeded, want an error", bad)
		}
	}
}

func TestParseJobState(t *testing.T) {
	body := "job: 3\nkind: import\ntitle: /tmp/a -> /x/a\nstatus: running\n" +
		"message: Analyze: step 2\nnext: 42\n---\nImported /x/a\n---\nnot a separator\n"
	st, err := parseJobState(body)
	if err != nil {
		t.Fatal(err)
	}
	if st.ID != 3 || st.Kind != "import" || st.Status != "running" || st.Next != 42 {
		t.Errorf("unexpected state: %+v", st)
	}
	if st.Title != "/tmp/a -> /x/a" || st.Message != "Analyze: step 2" {
		t.Errorf("unexpected title/message: %+v", st)
	}
	if st.Log != "Imported /x/a\n---\nnot a separator\n" {
		t.Errorf("log = %q", st.Log)
	}
	if st.Final() {
		t.Error("running job reported as final")
	}
	if _, err := parseJobState("garbage"); err == nil {
		t.Error("parseJobState accepted a reply with no separator")
	}
}

func TestParseJobStateEmptyMessage(t *testing.T) {
	st, err := parseJobState("job: 1\nkind: analyze\ntitle: /a\nstatus: done\nmessage: \nnext: 0\n---\n")
	if err != nil {
		t.Fatal(err)
	}
	if st.Message != "" || !st.Final() || st.Log != "" {
		t.Errorf("unexpected state: %+v", st)
	}
}

// jobServer serves /job from a scripted sequence of (status, full log so far).
func jobServer(t *testing.T, steps [][2]string) *GhidraClient {
	poll := 0
	ts := testServerWithHandler(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/job" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		step := steps[min(poll, len(steps)-1)]
		poll++
		var offset int
		fmt.Sscan(r.URL.Query().Get("offset"), &offset)
		log := step[1]
		fmt.Fprintf(w, "job: 7\nkind: import\ntitle: t\nstatus: %s\nmessage: working\nnext: %d\n---\n%s",
			step[0], len(log), log[min(offset, len(log)):])
	})
	t.Cleanup(ts.Close)
	return clientFromTestServer(ts)
}

func TestWaitJobStreamsLogOnce(t *testing.T) {
	client := jobServer(t, [][2]string{
		{"queued", ""},
		{"running", "one\n"},
		{"running", "one\n"},
		{"done", "one\ntwo\n"},
	})
	var out, progress bytes.Buffer
	if err := client.WaitJob(7, &out, &progress); err != nil {
		t.Fatal(err)
	}
	if out.String() != "one\ntwo\n" {
		t.Errorf("output = %q, want each log line exactly once", out.String())
	}
	if strings.Count(progress.String(), "working") != 1 {
		t.Errorf("progress = %q, want the unchanged message printed once", progress.String())
	}
}

func TestWaitJobReportsFailure(t *testing.T) {
	for _, status := range []string{"failed", "cancelled"} {
		client := jobServer(t, [][2]string{{status, "Error: boom\n"}})
		var out bytes.Buffer
		err := client.WaitJob(7, &out, nil)
		if err == nil || !strings.Contains(err.Error(), status) {
			t.Errorf("status %s: err = %v, want an error naming it", status, err)
		}
		if out.String() != "Error: boom\n" {
			t.Errorf("status %s: output = %q", status, out.String())
		}
	}
}

func TestCallTurnsHTTPErrorsIntoErrors(t *testing.T) {
	ts := testServer(t, "/import", "Error: Already in the project: /a/b", http.StatusConflict)
	defer ts.Close()
	_, err := clientFromTestServer(ts).ImportFile(ImportOptions{File: "/tmp/b"})
	if err == nil || err.Error() != "Already in the project: /a/b" {
		t.Errorf("err = %v, want the server's message without the Error: prefix", err)
	}
}

func TestCallExplainsOldPlugin(t *testing.T) {
	ts := testServer(t, "", "<h1>404 Not Found</h1>No context found for request", http.StatusNotFound)
	defer ts.Close()
	_, err := clientFromTestServer(ts).ProbeFile("/tmp/b")
	if err == nil || !strings.Contains(err.Error(), "too old") ||
		!strings.Contains(err.Error(), "/import_probe endpoint") {
		t.Errorf("err = %v, want a message that the plugin is too old", err)
	}
}

func TestImportFileSendsOptions(t *testing.T) {
	var got map[string]string
	ts := testServerWithHandler(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		got = map[string]string{}
		for k := range r.PostForm {
			got[k] = r.PostForm.Get(k)
		}
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprint(w, "job 1\n")
	})
	defer ts.Close()
	// A program selected with -p must not leak into an import request.
	client := clientFromTestServer(ts).WithProgram("/other/program")
	body, err := client.ImportFile(ImportOptions{
		File: "/r/sys/boot_shell", Folder: "/SR 10.2/sys", Language: "68000:BE:32:MC68030",
		Cspec: "apollo", Loader: "BinaryLoader", Analyze: true,
		LoaderArgs: map[string]string{"Base Address": "0x800000"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if id, err := parseJobID(body); err != nil || id != 1 {
		t.Errorf("job id = %d, %v", id, err)
	}
	want := map[string]string{
		"file": "/r/sys/boot_shell", "folder": "/SR 10.2/sys", "language": "68000:BE:32:MC68030",
		"cspec": "apollo", "loader": "BinaryLoader", "analyze": "true",
		"larg:Base Address": "0x800000",
	}
	if len(got) != len(want) {
		t.Errorf("form = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("form[%q] = %q, want %q", k, got[k], v)
		}
	}
}

func TestAnalyzeProgramSendsProgramAndSave(t *testing.T) {
	var program, save string
	ts := testServerWithHandler(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		program, save = r.PostForm.Get("program"), r.PostForm.Get("save")
		fmt.Fprint(w, "job 2\n")
	})
	defer ts.Close()
	if _, err := clientFromTestServer(ts).AnalyzeProgram("/SR 10.2/com/cpf", true); err != nil {
		t.Fatal(err)
	}
	if program != "/SR 10.2/com/cpf" || save != "true" {
		t.Errorf("program = %q, save = %q", program, save)
	}
}

func TestParseLoaderArgs(t *testing.T) {
	got, err := parseLoaderArgs([]string{"Base Address=0x800000", "Block Name=a=b", "Length="})
	if err != nil {
		t.Fatal(err)
	}
	if got["Base Address"] != "0x800000" || got["Block Name"] != "a=b" {
		t.Errorf("got %v", got)
	}
	if v, ok := got["Length"]; !ok || v != "" {
		t.Errorf("an empty value should be kept, got %v", got)
	}
	for _, bad := range []string{"noequals", "=value"} {
		if _, err := parseLoaderArgs([]string{bad}); err == nil {
			t.Errorf("parseLoaderArgs(%q) succeeded, want an error", bad)
		}
	}
}

func TestRunScriptSendsArgsInOrder(t *testing.T) {
	var form map[string]string
	ts := testServerWithHandler(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		form = map[string]string{}
		for k := range r.PostForm {
			form[k] = r.PostForm.Get(k)
		}
		fmt.Fprint(w, "job 4\n")
	})
	defer ts.Close()
	_, err := clientFromTestServer(ts).RunScript("/SR 10.2/sau7/domain_os",
		"/t/LayoutApolloRfc.java", []string{"/r/sau7/domain_os.map", "", "x y"}, false)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"script": "/t/LayoutApolloRfc.java", "program": "/SR 10.2/sau7/domain_os",
		"arg.0": "/r/sau7/domain_os.map", "arg.1": "", "arg.2": "x y",
	}
	if len(form) != len(want) {
		t.Errorf("form = %v, want %v", form, want)
	}
	for k, v := range want {
		if got, ok := form[k]; !ok || got != v {
			t.Errorf("form[%q] = %q (present %v), want %q", k, got, ok, v)
		}
	}
}
