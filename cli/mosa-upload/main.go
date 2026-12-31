// Command mosa-upload uploads CycloneDX SBOMs to a direct project of mosa. It
// is made for CI pipelines: one file without dependencies for Linux and
// Windows, set up through the environment. Guide: docs/ci-upload.md.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	exitStored      = 0
	exitRefused     = 1
	exitUsage       = 2
	exitUnavailable = 3

	maxWait        = 120 * time.Second
	maxAnswerBytes = 64 * 1024
)

// version is set by the release build.
var version = "development"

type usageError struct{ error }
type refusedError struct{ error }
type unavailableError struct{ error }

func usagef(format string, args ...any) error { return usageError{fmt.Errorf(format, args...)} }

// app holds what a test replaces.
type app struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	env            func(string) string
	sleep          func(time.Duration)
}

type options struct {
	url, project, version, source, tokenFile, caFile string
	retries                                          int
	timeout                                          time.Duration
	allowHTTP, allowUnavailable, json, cliVersion    bool
	files                                            []string
}

type sbom struct {
	name string
	raw  []byte
}

func main() {
	a := app{os.Stdin, os.Stdout, os.Stderr, os.Getenv, time.Sleep}
	os.Exit(a.run(os.Args[1:]))
}

func (a app) log(format string, args ...any) {
	fmt.Fprintln(a.stderr, "mosa-upload: "+printable(fmt.Sprintf(format, args...)))
}

func (a app) run(args []string) int {
	opts, err := a.parse(args)
	if errors.Is(err, flag.ErrHelp) {
		return exitStored
	}
	if err == nil && opts.cliVersion {
		fmt.Fprintln(a.stdout, version)
		return exitStored
	}
	var answers []string
	code := exitUsage
	if err != nil {
		a.log("%v", err)
	} else {
		code, answers = a.upload(opts)
	}
	if err := a.writeActionOutput(code, answers); err != nil {
		a.log("The outputs of the step cannot be written: %v", err)
		return exitUsage
	}
	if code == exitUnavailable && opts.allowUnavailable {
		a.log("The upload was not confirmed, and this is allowed. Run the job again later")
		if a.env("GITHUB_ACTIONS") == "true" {
			fmt.Fprintln(a.stdout, "::warning::mosa was busy or unreachable. The SBOM upload was not confirmed.")
		}
		return exitStored
	}
	return code
}

func (a app) parse(args []string) (options, error) {
	var o options
	set := flag.NewFlagSet("mosa-upload", flag.ContinueOnError)
	set.SetOutput(io.Discard)
	set.StringVar(&o.url, "url", a.env("MOSA_URL"), "address of mosa (MOSA_URL)")
	set.StringVar(&o.project, "project", a.env("MOSA_PROJECT"), "direct project, without direct: (MOSA_PROJECT)")
	set.StringVar(&o.version, "version", a.env("MOSA_VERSION"), "project version (MOSA_VERSION)")
	set.StringVar(&o.source, "source", a.envOr("MOSA_SOURCE", "ci"), "label shown with the upload (MOSA_SOURCE)")
	set.StringVar(&o.tokenFile, "token-file", a.env("MOSA_UPLOAD_TOKEN_FILE"), "file that holds the token (MOSA_UPLOAD_TOKEN_FILE)")
	set.StringVar(&o.caFile, "ca-file", a.env("MOSA_CA_FILE"), "PEM file with further certificate authorities to trust (MOSA_CA_FILE)")
	retries := set.String("retries", a.envOr("MOSA_RETRIES", "4"), "further attempts when mosa is busy or unreachable (MOSA_RETRIES)")
	set.DurationVar(&o.timeout, "timeout", 2*time.Minute, "time to wait for an answer")
	allow := set.String("allow-unavailable", a.envOr("MOSA_ALLOW_UNAVAILABLE", "false"), "true: exit with 0 when mosa stays busy or unreachable (MOSA_ALLOW_UNAVAILABLE)")
	set.BoolVar(&o.allowHTTP, "allow-http", false, "send the token without TLS to a host other than this one")
	set.BoolVar(&o.json, "json", false, "print mosa's answer for each SBOM as one line of JSON")
	set.BoolVar(&o.cliVersion, "cli-version", false, "print the version of this program")
	// Options may also follow file names, which package flag alone does not take.
	for rest := args; ; {
		if err := set.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				a.help(set)
				return o, err
			}
			return o, usagef("%v; see mosa-upload --help", err)
		}
		left := set.Args()
		if used := len(rest) - len(left); used > 0 && rest[used-1] == "--" {
			o.files = append(o.files, left...)
			break
		}
		if len(left) == 0 {
			break
		}
		o.files = append(o.files, left[0])
		rest = left[1:]
	}
	var err error
	if o.allowUnavailable, err = strconv.ParseBool(strings.TrimSpace(*allow)); err != nil {
		return o, usagef("--allow-unavailable (MOSA_ALLOW_UNAVAILABLE) must be true or false")
	}
	if o.retries, err = strconv.Atoi(strings.TrimSpace(*retries)); err != nil || o.retries < 0 {
		return o, usagef("--retries (MOSA_RETRIES) must be 0 or a positive number")
	}
	if o.timeout <= 0 {
		return o, usagef("--timeout must be positive")
	}
	if len(o.files) == 0 {
		for line := range strings.Lines(a.env("MOSA_FILES")) {
			if line = strings.TrimSpace(line); line != "" {
				o.files = append(o.files, line)
			}
		}
	}
	return o, nil
}

func (a app) envOr(name, fallback string) string {
	if value := a.env(name); value != "" {
		return value
	}
	return fallback
}

func (a app) help(set *flag.FlagSet) {
	fmt.Fprint(a.stdout, `Upload CycloneDX JSON SBOMs to a direct project of mosa.

  mosa-upload [options] SBOM...

SBOM is a file, a pattern such as "out/*.cdx.json", or - for standard input.
Without one, MOSA_FILES names them, one per line. The token is read from
MOSA_UPLOAD_TOKEN or from --token-file.

Exit codes: 0 stored, 1 refused, 2 wrong setting or file, 3 mosa busy or
unreachable after all attempts.

`)
	set.SetOutput(a.stdout)
	set.PrintDefaults()
}

func (a app) upload(o options) (int, []string) {
	target, err := uploadURL(o)
	var token string
	var client *http.Client
	var sboms []sbom
	if err == nil {
		token, err = a.token(o.tokenFile)
	}
	if err == nil {
		client, err = newClient(o)
	}
	if err == nil {
		// Every file is read before the first is sent: a missing one sends nothing.
		sboms, err = a.read(o.files)
	}
	if err != nil {
		a.log("%v", err)
		return exitUsage, nil
	}

	code := exitStored
	var answers []string
	for _, item := range sboms {
		body, err := a.send(client, o, target, token, item.raw)
		var refused refusedError
		switch {
		case err == nil:
			answers = append(answers, a.report(o, item.name, body))
		case errors.As(err, &refused):
			a.log("%s was refused: %v", item.name, err)
			code = exitRefused
		case errors.As(err, new(usageError)):
			a.log("%v", err)
			return exitUsage, answers
		default:
			a.log("%s was not confirmed: %v", item.name, err)
			// The remaining files would wait through the same retries.
			if code == exitStored {
				code = exitUnavailable
			}
			return code, answers
		}
	}
	return code, answers
}

// report prints a stored upload and returns mosa's answer as one line.
func (a app) report(o options, name string, answer map[string]any) string {
	line, _ := json.Marshal(answer)
	if o.json {
		fmt.Fprintln(a.stdout, string(line))
	} else {
		fmt.Fprintln(a.stdout, printable(fmt.Sprintf("%s: stored as %v in %v %v (%v components)",
			name, answer["key"], answer["project"], answer["version"], answer["components"])))
	}
	return string(line)
}

func uploadURL(o options) (string, error) {
	for _, setting := range [][2]string{{"url", o.url}, {"project", o.project}, {"version", o.version}} {
		if strings.TrimSpace(setting[1]) == "" {
			return "", usagef("No %s: set --%s or MOSA_%s", setting[0], setting[0], strings.ToUpper(setting[0]))
		}
	}
	base, err := url.Parse(strings.TrimSpace(o.url))
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Hostname() == "" ||
		base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return "", usagef("The address of mosa must look like https://mosa.example.org, with its path if it has one")
	}
	host := base.Hostname()
	if base.Scheme == "http" && host != "localhost" && host != "127.0.0.1" && host != "::1" && !o.allowHTTP {
		return "", usagef("The address of mosa uses http, which sends the token unprotected. Use https, or --allow-http")
	}
	return fmt.Sprintf("%s://%s%s/api/direct/projects/%s/versions/%s/sboms?%s", base.Scheme, base.Host,
		strings.TrimRight(base.EscapedPath(), "/"), url.PathEscape(strings.TrimSpace(o.project)),
		url.PathEscape(strings.TrimSpace(o.version)), url.Values{"source": {o.source}}.Encode()), nil
}

func (a app) token(file string) (string, error) {
	token := a.env("MOSA_UPLOAD_TOKEN")
	if file != "" {
		raw, err := os.ReadFile(file)
		if err != nil {
			return "", usagef("The token file cannot be read: %v", err)
		}
		token = string(withoutBOM(raw))
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return "", usagef("No token: set MOSA_UPLOAD_TOKEN or --token-file. " +
			"Many CI systems give no secrets to pull requests from forks")
	}
	if strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return "", usagef("The token holds characters a token cannot have")
	}
	return token, nil
}

func newClient(o options) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if o.caFile != "" {
		pem, err := os.ReadFile(o.caFile)
		if err != nil {
			return nil, usagef("The file of certificate authorities cannot be read: %v", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, usagef("%s holds no PEM certificate", o.caFile)
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{
		Transport: transport,
		Timeout:   o.timeout,
		// A redirect would send the token to an address nobody configured.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// withoutBOM drops the UTF-8 mark that Windows tools put before a text.
func withoutBOM(raw []byte) []byte { return bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")) }

func (a app) read(names []string) ([]sbom, error) {
	var found []sbom
	for _, name := range names {
		paths := []string{name}
		if name != "-" && strings.ContainsAny(name, "*?[") {
			// The shells of Windows leave patterns to the program. A file of
			// exactly this name comes first.
			if _, err := os.Stat(name); err != nil {
				matches, err := filepath.Glob(name)
				if err != nil || len(matches) == 0 {
					return nil, usagef("No file matches %s", name)
				}
				paths = matches
			}
		}
		for _, path := range paths {
			item, err := a.readOne(path)
			if err != nil {
				return nil, err
			}
			found = append(found, item)
		}
	}
	if len(found) == 0 {
		return nil, usagef("No SBOM: name a CycloneDX JSON file, or set MOSA_FILES")
	}
	return found, nil
}

func (a app) readOne(path string) (sbom, error) {
	var raw []byte
	var err error
	if path == "-" {
		path = "standard input"
		raw, err = io.ReadAll(a.stdin)
	} else {
		raw, err = os.ReadFile(path)
	}
	if err != nil {
		return sbom{}, usagef("The SBOM cannot be read: %v", err)
	}
	raw = withoutBOM(raw)
	if bytes.HasPrefix(raw, []byte("\xff\xfe")) || bytes.HasPrefix(raw, []byte("\xfe\xff")) {
		return sbom{}, usagef("%s is UTF-16, as Windows PowerShell writes with >. Write it as UTF-8", path)
	}
	var document map[string]json.RawMessage
	if json.Unmarshal(raw, &document) != nil || string(document["bomFormat"]) != `"CycloneDX"` {
		return sbom{}, usagef("%s is not a CycloneDX JSON SBOM", path)
	}
	return sbom{path, raw}, nil
}

// send uploads one SBOM. mosa keeps an identical upload once, so repeating a
// request whose outcome is unknown stores nothing twice.
func (a app) send(client *http.Client, o options, target, token string, raw []byte) (map[string]any, error) {
	for attempt := 0; ; attempt++ {
		answer, retryAfter, err := post(client, target, token, raw)
		var temporary unavailableError
		if err == nil || !errors.As(err, &temporary) || attempt >= o.retries {
			return answer, err
		}
		wait := min(time.Duration(1<<min(attempt+1, 10))*time.Second, maxWait)
		if seconds, bad := strconv.Atoi(strings.TrimSpace(retryAfter)); bad == nil && seconds >= 0 {
			wait = min(time.Duration(min(seconds, 3600))*time.Second, maxWait)
		}
		a.log("%v; next attempt in %v (%d of %d)", err, wait, attempt+1, o.retries)
		a.sleep(wait)
	}
}

func post(client *http.Client, target, token string, raw []byte) (map[string]any, string, error) {
	request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, target, bytes.NewReader(raw))
	if err != nil {
		return nil, "", usagef("The address of mosa cannot be used: %v", err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "mosa-upload")
	response, err := client.Do(request)
	if err != nil {
		if certificate := new(tls.CertificateVerificationError); errors.As(err, &certificate) {
			return nil, "", usagef("The certificate of mosa is not trusted: %v. For a private certificate "+
				"authority set MOSA_CA_FILE", certificate.Err)
		}
		return nil, "", unavailableError{errors.Unwrap(err)}
	}
	defer response.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(response.Body, maxAnswerBytes))
	var answer map[string]any
	parseErr := json.Unmarshal(body, &answer)

	status := response.StatusCode
	switch {
	case status == http.StatusCreated && readErr != nil:
		return nil, "", unavailableError{fmt.Errorf("the answer broke off: %w", readErr)}
	case status == http.StatusCreated && parseErr == nil && answer["upload_id"] != nil:
		return answer, "", nil
	case status < 300:
		// For example the sign-in page of a proxy, or a wrong path.
		return nil, "", refusedError{fmt.Errorf("the answer (HTTP %d) is not from mosa's upload route; check the address", status)}
	case status < 400:
		return nil, "", refusedError{fmt.Errorf("HTTP %d: the address redirects, and redirects are not followed; set the final address of mosa", status)}
	}
	problem := fmt.Errorf("HTTP %d", status)
	if detail, ok := answer["detail"]; ok {
		text, isText := detail.(string)
		if !isText {
			encoded, _ := json.Marshal(detail)
			text = string(encoded)
		}
		problem = fmt.Errorf("HTTP %d: %s", status, text)
	}
	switch status {
	case 408, 429, 500, 502, 503, 504:
		return nil, response.Header.Get("Retry-After"), unavailableError{problem}
	}
	return nil, "", refusedError{problem}
}

// writeActionOutput gives the outputs of the workflow action (action.yml),
// which asks for them with MOSA_ACTION_OUTPUT.
func (a app) writeActionOutput(code int, answers []string) error {
	path := a.env("GITHUB_OUTPUT")
	if a.env("MOSA_ACTION_OUTPUT") != "true" || path == "" {
		return nil
	}
	result := [...]string{"stored", "refused", "invalid", "unavailable"}[code]
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	// Each answer is one line of JSON that starts with "{": none ends the value early.
	_, err = fmt.Fprintf(file, "result=%s\nuploads<<END_OF_UPLOADS\n%s\nEND_OF_UPLOADS\n", result, strings.Join(answers, "\n"))
	return errors.Join(err, file.Close())
}

// printable makes text of a server or a file safe for the log of the job.
func printable(text string) string {
	text = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, text)
	if runes := []rune(text); len(runes) > 1000 {
		return string(runes[:1000])
	}
	return text
}
