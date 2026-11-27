package cli

import (
	"bytes"
	"fmt"
	"net/http"
	"net/url"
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

// formServer records the path and form of the last POST and replies with reply.
func formServer(t *testing.T, reply string) (*GhidraClient, *string, *url.Values) {
	var path string
	var form url.Values
	ts := testServerWithHandler(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		path, form = r.URL.Path, r.PostForm
		fmt.Fprint(w, reply)
	})
	t.Cleanup(ts.Close)
	return clientFromTestServer(ts), &path, &form
}

func TestProgramOpsTargetTheSelectedProgram(t *testing.T) {
	client, path, form := formServer(t, "ok\n")
	client.WithProgram("/SR 10.2/sau7/invol")

	if _, err := client.CreateFunction("0x1020a4c", "init_bcac"); err != nil {
		t.Fatal(err)
	}
	if *path != "/create_function" || form.Get("program") != "/SR 10.2/sau7/invol" ||
		form.Get("address") != "0x1020a4c" || form.Get("name") != "init_bcac" {
		t.Errorf("create: path %s form %v", *path, *form)
	}

	if _, err := client.CreateFunctions("0x10 a\n0x20\n"); err != nil {
		t.Fatal(err)
	}
	if form.Get("entries") != "0x10 a\n0x20\n" || form.Has("address") {
		t.Errorf("create --from: form %v", *form)
	}

	if _, err := client.RenameVariable("0x1020a4c", "uVar1", "count"); err != nil {
		t.Fatal(err)
	}
	if *path != "/rename_variable" || form.Get("old_name") != "uVar1" ||
		form.Get("new_name") != "count" || form.Get("program") == "" {
		t.Errorf("varname: path %s form %v", *path, *form)
	}

	_, err := client.AddMemoryBlock(BlockOptions{Name: "COLD", Address: "0x101400",
		File: "/r/sau5/domain_os", Length: "0x800"})
	if err != nil {
		t.Fatal(err)
	}
	if *path != "/memory_add_block" || form.Get("file") != "/r/sau5/domain_os" ||
		form.Get("length") != "0x800" || form.Has("file_offset") || form.Has("perms") {
		t.Errorf("memory add: path %s form %v", *path, *form)
	}
}

func TestProjectOpsIgnoreTheSelectedProgram(t *testing.T) {
	client, path, form := formServer(t, "ok\n")
	client.WithProgram("/some/other/program")

	if _, err := client.ProjectRename("/SR 10.2/sau9/domain_os_new", "domain_os"); err != nil {
		t.Fatal(err)
	}
	if *path != "/project_rename" || form.Get("path") != "/SR 10.2/sau9/domain_os_new" ||
		form.Get("name") != "domain_os" || form.Has("program") {
		t.Errorf("rename: path %s form %v", *path, *form)
	}
	if _, err := client.SetLanguage("/a/p", "68000:BE:32:MC68020", "apollo", "p-apollo"); err != nil {
		t.Fatal(err)
	}
	if *path != "/set_language" || form.Get("program") != "/a/p" || form.Get("as") != "p-apollo" {
		t.Errorf("set-language: path %s form %v", *path, *form)
	}
}

func TestDoctor(t *testing.T) {
	info := "api: 3\nghidra: 12.0\nmode: gui\njava: 21\ninstall: /g\nsettings: /s\n" +
		"project: /p/work\nprograms_open: 2\njobs_active: 0\n" +
		"loaders: Raw Binary, Apollo OBJ (pre-SR10 object module)\napollo_cspec: 68000:BE:32:MC68030\n"
	cases := []struct {
		name            string
		health, info    string
		infoStatus      int
		usable          bool
		want, mustNotBe string
	}{
		{"healthy", "OK", info, 200, true, "ok   compiler spec 'apollo' on: 68000:BE:32:MC68030", "FAIL"},
		{"no project", "OK", strings.Replace(info, "/p/work", "(none open)", 1), 200, false,
			"FAIL no project is open", ""},
		{"no apollo", "OK", strings.Replace(strings.Replace(info, "68000:BE:32:MC68030", "(not installed)", 1),
			", Apollo OBJ (pre-SR10 object module)", "", 1), 200, true,
			"WARN compiler spec 'apollo' is not installed", "ok   Apollo OBJ"},
		{"plugin before import", "OK", "<h1>404 Not Found</h1>No context found for request", 404, true,
			"WARN the plugin predates import", "FAIL"},
		{"other web server", "<html>hello</html>", "", 200, false, "not GhidraHTTP", "ok   "},
	}
	for _, c := range cases {
		ts := testServerWithHandler(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/health" {
				fmt.Fprint(w, c.health)
				return
			}
			w.WriteHeader(c.infoStatus)
			fmt.Fprint(w, c.info)
		})
		var out bytes.Buffer
		usable := runDoctor(clientFromTestServer(ts), "host:1", &out)
		ts.Close()
		if usable != c.usable {
			t.Errorf("%s: usable = %v, want %v\n%s", c.name, usable, c.usable, out.String())
		}
		if !strings.Contains(out.String(), c.want) {
			t.Errorf("%s: report lacks %q:\n%s", c.name, c.want, out.String())
		}
		if c.mustNotBe != "" && strings.Contains(out.String(), c.mustNotBe) {
			t.Errorf("%s: report has %q:\n%s", c.name, c.mustNotBe, out.String())
		}
	}

	// Nothing listening at all.
	ts := testServerWithHandler(func(w http.ResponseWriter, r *http.Request) {})
	client := clientFromTestServer(ts)
	ts.Close()
	var out bytes.Buffer
	if runDoctor(client, "host:1", &out) || !strings.Contains(out.String(), "nothing is listening") {
		t.Errorf("closed port: report = %s", out.String())
	}
}

func TestDoctorPluginWithImportButNoServerInfo(t *testing.T) {
	ts := testServerWithHandler(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			fmt.Fprint(w, "OK")
		case "/jobs":
			fmt.Fprint(w, "No jobs\n")
		default:
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, "<h1>404 Not Found</h1>No context found for request")
		}
	})
	defer ts.Close()
	var out bytes.Buffer
	if !runDoctor(clientFromTestServer(ts), "host:1", &out) {
		t.Errorf("an older but working plugin should count as usable:\n%s", out.String())
	}
	report := out.String()
	if !strings.Contains(report, "has import, probe, analyze and job") ||
		!strings.Contains(report, "script run") || strings.Contains(report, "predates import") {
		t.Errorf("report should name what is present and what is missing:\n%s", report)
	}
}

func TestUnitNamespace(t *testing.T) {
	for in, want := range map[string]string{
		"//us/us/com/fu/src/chn.pas": "chn", "history.pas": "history", "/a/b/x.ins.pas": "x",
		"": "", "plain": "plain",
		"//us/us/com/swt/system/dseepool/src/edstr.rat/h0001d59c.002.ftn": "edstr",
		"/x/swtcl.rat/h1.ftn": "swtcl", "/x/notrat/h1.ftn": "h1",
	} {
		if got := unitNamespace(in); got != want {
			t.Errorf("unitNamespace(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestImportedPath(t *testing.T) {
	log := "Imported /SR 10.2/com/chn\n  format: COFF\nImported /SR 10.2/com/other\n"
	if got := importedPath(log); got != "/SR 10.2/com/chn" {
		t.Errorf("importedPath = %q", got)
	}
}

func TestReportRelocCheck(t *testing.T) {
	var out bytes.Buffer
	if !reportRelocCheck(&out, "/p", nil, 0) || out.Len() != 0 {
		t.Errorf("nothing checked should print nothing: %q", out.String())
	}
	out.Reset()
	bad := []relocMismatch{{0x81da, 0x10004, 0x20004, ".text"}}
	if reportRelocCheck(&out, "/p", bad, 10) || !strings.Contains(out.String(), "1 of 10 relocated words") ||
		!strings.Contains(out.String(), "+0x10000") {
		t.Errorf("report = %q", out.String())
	}
}

func TestStreamCopiesAndReportsErrors(t *testing.T) {
	ts := testServerWithHandler(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("program") != "/p+q" || r.URL.Query().Get("range") != "0x10-0x20" {
			t.Errorf("query = %s", r.URL.RawQuery)
		}
		fmt.Fprint(w, "{\"name\":\"a\"}\n{\"name\":\"b\"}\n")
	})
	defer ts.Close()
	var out bytes.Buffer
	q := url.Values{}
	q.Set("range", "0x10-0x20")
	if err := clientFromTestServer(ts).WithProgram("/p+q").stream("/dump_functions", q, &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "{\"name\":\"a\"}\n{\"name\":\"b\"}\n" {
		t.Errorf("out = %q", out.String())
	}

	old := testServer(t, "", "<h1>404 Not Found</h1>No context found for request", http.StatusNotFound)
	defer old.Close()
	err := clientFromTestServer(old).stream("/xrefs_dump", url.Values{}, &out)
	if err == nil || !strings.Contains(err.Error(), "too old") {
		t.Errorf("err = %v", err)
	}
}
