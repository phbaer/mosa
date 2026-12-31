package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const (
	bom    = `{"bomFormat": "CycloneDX", "specVersion": "1.6"}`
	stored = `{"upload_id":"u","key":"shop@1","project":"Shop API","version":"1","components":3}`
)

type reply struct {
	status  int
	body    string
	headers map[string]string
}

type fixture struct {
	t              *testing.T
	dir            string
	env            map[string]string
	server         *httptest.Server
	replies        []reply
	requests       []*http.Request
	bodies         []string
	waits          []time.Duration
	stdin          string
	stdout, stderr bytes.Buffer
}

func setup(t *testing.T, replies ...reply) *fixture {
	f := &fixture{t: t, dir: t.TempDir(), replies: replies}
	f.server = httptest.NewServer(http.HandlerFunc(f.answer))
	t.Cleanup(f.server.Close)
	f.env = map[string]string{
		"MOSA_URL": f.server.URL + "/mosa/", "MOSA_PROJECT": "Shop API", "MOSA_VERSION": "1",
		"MOSA_UPLOAD_TOKEN": "secret-token",
	}
	return f
}

func (f *fixture) answer(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.requests, f.bodies = append(f.requests, r), append(f.bodies, string(body))
	if len(f.replies) == 0 {
		w.WriteHeader(http.StatusTeapot)
		return
	}
	next := f.replies[0]
	f.replies = f.replies[1:]
	for key, value := range next.headers {
		w.Header().Set(key, value)
	}
	w.WriteHeader(next.status)
	io.WriteString(w, next.body)
}

func (f *fixture) file(name, content string) string {
	path := filepath.Join(f.dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		f.t.Fatal(err)
	}
	return path
}

func (f *fixture) run(want int, args ...string) {
	f.t.Helper()
	a := app{strings.NewReader(f.stdin), &f.stdout, &f.stderr, func(name string) string { return f.env[name] },
		func(d time.Duration) { f.waits = append(f.waits, d) }}
	if got := a.run(args); got != want {
		f.t.Fatalf("exit code %d, want %d; stderr: %s", got, want, &f.stderr)
	}
	if strings.Contains(f.stdout.String()+f.stderr.String(), "secret-token") {
		f.t.Fatal("the log holds the token")
	}
}

func (f *fixture) sent(want int) {
	f.t.Helper()
	if len(f.requests) != want {
		f.t.Fatalf("%d requests, want %d", len(f.requests), want)
	}
}

func contains(t *testing.T, text, want string) {
	t.Helper()
	if !strings.Contains(text, want) {
		t.Fatalf("%q does not contain %q", text, want)
	}
}

func TestTheEnvironmentAndAFileAreEnough(t *testing.T) {
	f := setup(t, reply{201, stored, nil})
	f.run(exitStored, f.file("bom.json", bom))
	f.sent(1)
	r := f.requests[0]
	if r.RequestURI != "/mosa/api/direct/projects/Shop%20API/versions/1/sboms?source=ci" || r.Method != "POST" {
		t.Fatal(r.Method, r.RequestURI)
	}
	if r.Header.Get("Authorization") != "Bearer secret-token" || f.bodies[0] != bom {
		t.Fatal("wrong token or body")
	}
	contains(t, f.stdout.String(), "stored as shop@1 in Shop API 1 (3 components)")
}

func TestOptionsMayFollowFilesAndReplaceTheEnvironment(t *testing.T) {
	f := setup(t, reply{201, stored, nil}, reply{201, stored, nil})
	f.run(exitStored, f.file("a.json", bom), "--version", "a/b", f.file("b.json", bom), "--json", "--source=ci/web")
	f.sent(2)
	contains(t, f.requests[1].RequestURI, "/versions/a%2Fb/sboms?source=ci%2Fweb")
	var answer map[string]any
	if json.Unmarshal([]byte(strings.SplitN(f.stdout.String(), "\n", 2)[0]), &answer) != nil || answer["key"] != "shop@1" {
		t.Fatal(f.stdout.String())
	}
}

func TestFilesComeFromPatternsTheEnvironmentAndStandardInput(t *testing.T) {
	ok := reply{201, stored, nil}
	f := setup(t, ok, ok, ok, ok)
	f.file("a.cdx.json", bom)
	f.file("b c.cdx.json", bom)
	f.run(exitStored, filepath.Join(f.dir, "*.cdx.json"))
	f.sent(2)
	f.env["MOSA_FILES"] = "\r\n  " + filepath.Join(f.dir, "b c.cdx.json") + "\r\n"
	f.run(exitStored)
	f.sent(3)
	f.stdin = "\xef\xbb\xbf" + bom // the mark of Windows tools is not sent
	f.run(exitStored, "-")
	if f.bodies[3] != bom {
		t.Fatalf("%q", f.bodies[3])
	}
}

func TestABusyServerIsAskedAgainAfterTheTimeItNames(t *testing.T) {
	f := setup(t, reply{429, `{"detail":"busy"}`, map[string]string{"Retry-After": "60"}},
		reply{503, "<html>", nil}, reply{502, "", map[string]string{"Retry-After": "99999999"}}, reply{201, stored, nil})
	f.run(exitStored, f.file("bom.json", bom))
	if want := []time.Duration{60 * time.Second, 4 * time.Second, maxWait}; !reflect.DeepEqual(f.waits, want) {
		t.Fatal(f.waits)
	}
}

func TestAnOutageHasItsOwnExitCodeAndCanBeAllowed(t *testing.T) {
	down := reply{503, "", nil}
	f := setup(t, down, down, down, down)
	name := f.file("bom.json", bom)
	f.run(exitUnavailable, name, "--retries", "2")
	f.sent(3)
	f.env["MOSA_ALLOW_UNAVAILABLE"], f.env["MOSA_RETRIES"], f.env["GITHUB_ACTIONS"] = "true", "0", "true"
	f.run(exitStored, name)
	contains(t, f.stdout.String(), "::warning::")
	f.server.Close()
	f.run(exitStored, name)
	f.replies = nil
}

func TestARefusalIsNotRepeatedOrAllowedAndGivesTheReason(t *testing.T) {
	for _, c := range []struct {
		reply reply
		want  string
	}{
		{reply{403, `{"detail":"This token may not\u001b[2J"}`, nil}, "HTTP 403: This token may not [2J"},
		{reply{422, `{"detail":[{"msg":"bad"}]}`, nil}, `HTTP 422: [{"msg":"bad"}]`},
		{reply{507, `{"detail":"quota"}`, nil}, "HTTP 507: quota"},
		{reply{307, "", map[string]string{"Location": "/elsewhere"}}, "redirects are not followed"},
		{reply{200, "<html>sign in</html>", nil}, "not from mosa"},
	} {
		f := setup(t, c.reply, reply{201, stored, nil})
		f.env["MOSA_ALLOW_UNAVAILABLE"] = "true"
		// The next file is still uploaded.
		f.run(exitRefused, f.file("a.json", bom), f.file("b.json", bom))
		f.sent(2)
		contains(t, f.stderr.String(), c.want)
	}
}

func TestUnusableSettingsAndFilesSendNothing(t *testing.T) {
	for name, change := range map[string]func(*fixture) []string{
		"no token":       func(f *fixture) []string { f.env["MOSA_UPLOAD_TOKEN"] = " "; return nil },
		"token in lines": func(f *fixture) []string { f.env["MOSA_UPLOAD_TOKEN"] = "a\nb"; return nil },
		"no version":     func(f *fixture) []string { f.env["MOSA_VERSION"] = ""; return nil },
		"plain http":     func(f *fixture) []string { f.env["MOSA_URL"] = "http://mosa.example.org"; return nil },
		"no scheme":      func(f *fixture) []string { f.env["MOSA_URL"] = "mosa.example.org"; return nil },
		"retries":        func(f *fixture) []string { return []string{"--retries=-1"} },
		"unknown option": func(f *fixture) []string { return []string{"--token=x"} },
		"missing file":   func(f *fixture) []string { return []string{filepath.Join(f.dir, "none.json")} },
		"no match":       func(f *fixture) []string { return []string{filepath.Join(f.dir, "*.xml")} },
		"xml":            func(f *fixture) []string { return []string{f.file("x.json", "<bom/>")} },
		"other json":     func(f *fixture) []string { return []string{f.file("x.json", "{}")} },
		"utf-16":         func(f *fixture) []string { return []string{f.file("x.json", "\xff\xfe{\x00}\x00")} },
		"ca file":        func(f *fixture) []string { return []string{"--ca-file", f.file("ca.pem", "x")} },
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			f.run(exitUsage, append([]string{f.file("good.json", bom)}, change(f)...)...)
			f.sent(0)
		})
	}
	setup(t).run(exitUsage) // no file at all
}

func TestATokenFileWrittenOnWindowsWorks(t *testing.T) {
	f := setup(t, reply{201, stored, nil})
	delete(f.env, "MOSA_UPLOAD_TOKEN")
	f.env["MOSA_UPLOAD_TOKEN_FILE"] = f.file("token", "\xef\xbb\xbfsecret-token\r\n")
	f.run(exitStored, f.file("bom.json", bom))
	if f.requests[0].Header.Get("Authorization") != "Bearer secret-token" {
		t.Fatal("wrong token")
	}
}

func TestAnUnknownCertificateIsAWrongSettingUntilItsAuthorityIsNamed(t *testing.T) {
	f := setup(t, reply{201, stored, nil})
	secure := httptest.NewTLSServer(http.HandlerFunc(f.answer))
	defer secure.Close()
	secure.Config.ErrorLog = nil
	f.env["MOSA_URL"], f.env["MOSA_ALLOW_UNAVAILABLE"] = secure.URL, "true"
	name := f.file("bom.json", bom)
	f.run(exitUsage, name)
	contains(t, f.stderr.String(), "MOSA_CA_FILE")
	f.sent(0)
	f.env["MOSA_CA_FILE"] = f.file("ca.pem", string(pem.EncodeToMemory(
		&pem.Block{Type: "CERTIFICATE", Bytes: secure.Certificate().Raw})))
	f.run(exitStored, name)
	f.sent(1)
}

func TestTheActionGetsItsOutputs(t *testing.T) {
	f := setup(t, reply{201, stored, nil}, reply{403, "", nil})
	output := f.file("output", "")
	f.env["GITHUB_OUTPUT"] = output
	name := f.file("bom.json", bom)
	f.env["MOSA_ACTION_OUTPUT"] = "true"
	f.run(exitRefused, name, name)
	raw, _ := os.ReadFile(output)
	head, rest, _ := strings.Cut(string(raw), "\n")
	line := strings.Split(rest, "\n")
	if head != "result=refused" || len(line) != 4 || line[0] != "uploads<<END_OF_UPLOADS" || line[2] != "END_OF_UPLOADS" {
		t.Fatalf("%q", raw)
	}
	contains(t, line[1], `"upload_id":"u"`)
}
