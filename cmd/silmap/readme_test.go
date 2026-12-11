package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"silmap/internal/demo"
)

// readmePath is the repository README, relative to this package directory
// (go test runs each package with its own directory as the working directory).
const readmePath = "../../README.md"

// TestReadmeExampleOutput keeps the README's "## Example output" block in sync
// with the code: it replays the demo capture through run() with -summary, the
// same as `make readme-example`, and compares stdout line by line with the
// documented block (minus the "  Observed:" line, which carries timestamps).
func TestReadmeExampleOutput(t *testing.T) {
	want := readmeExampleBlock(t)
	got := demoSummaryOutput(t)

	for i := 0; i < len(want) || i < len(got); i++ {
		var w, g string
		if i < len(want) {
			w = want[i]
		}
		if i < len(got) {
			g = got[i]
		}
		if w != g {
			t.Fatalf("README \"## Example output\" is out of date (README %d line(s), actual %d); first difference at block line %d:\n"+
				"  README: %q\n  actual: %q\n"+
				"Regenerate it with `make readme-example` and paste the output between the fences of that section.",
				len(want), len(got), i+1, w, g)
		}
	}
}

// readmeExampleBlock returns the lines of the fenced block that follows the
// "## Example output" heading in the README.
func readmeExampleBlock(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile(readmePath)
	if err != nil {
		t.Fatal(err)
	}
	lines := splitLines(string(b))
	i := 0
	for i < len(lines) && lines[i] != "## Example output" {
		i++
	}
	if i == len(lines) {
		t.Fatalf("%s has no \"## Example output\" heading", readmePath)
	}
	for i < len(lines) && lines[i] != "```" {
		i++
	}
	start := i + 1
	end := start
	for end < len(lines) && lines[end] != "```" {
		end++
	}
	if start >= len(lines) || end >= len(lines) {
		t.Fatalf("%s: no complete ``` block after \"## Example output\"", readmePath)
	}
	return lines[start:end]
}

// demoSummaryOutput writes the demo capture, runs it through run() with the
// example ROE and -summary, and returns stdout without the "  Observed:" line.
func demoSummaryOutput(t *testing.T) []string {
	t.Helper()
	dir := t.TempDir()
	pcap := filepath.Join(dir, "demo.pcap")
	if err := demo.Write(pcap); err != nil {
		t.Fatal(err)
	}
	o := options{
		roePath: exampleROE(t), pcapPath: pcap, iface: "eth0",
		format: "text", summary: true, outDir: dir,
	}
	var runErr error
	var out string
	_ = captureStderr(t, func() {
		out = captureStdout(t, func() { runErr = run(o) })
	})
	if runErr != nil {
		t.Fatalf("run: %v", runErr)
	}
	var lines []string
	for _, l := range splitLines(out) {
		if !strings.HasPrefix(l, "  Observed: ") {
			lines = append(lines, l)
		}
	}
	return lines
}

// exampleROE copies configs/roe.example.json (the ROE the README command uses)
// to a temp file with a far-future expiry, so the test keeps the example's
// scope but does not start failing once the example engagement expires.
func exampleROE(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../configs/roe.example.json")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	m["expires_at"] = "2099-12-31T23:59:59Z"
	b, err = json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "roe.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// splitLines splits s into lines, tolerating CRLF line endings (a Windows
// checkout of the README) and ignoring a trailing newline.
func splitLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}
