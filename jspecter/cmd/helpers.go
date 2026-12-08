package cmd

import (
	"bufio"
	crand "crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// osArgs returns the raw CLI args (used to pre-scan --config before flags).
func osArgs() []string { return os.Args[1:] }

// stderr is the pipe-safe error/status stream.
func stderr() io.Writer { return os.Stderr }

// exitWithError prints the error and exits non-zero; used for failures that
// happen before cobra can take over (e.g. unreadable --config file).
func exitWithError(err error) {
	fmt.Fprintln(os.Stderr, "Error:", err)
	os.Exit(1)
}

// readLines reads a file, trimming blanks and # comments.
func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	defer f.Close()
	return scanLines(f), nil
}

// readStdinLines reads targets piped via stdin.
func readStdinLines() ([]string, error) {
	return scanLines(os.Stdin), nil
}

func scanLines(r io.Reader) []string {
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 1024*1024), 1024*1024) // long lines welcome
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}

// indentLines prefixes every line of s with prefix (used for Examples).
func indentLines(s, prefix string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if l != "" {
			lines[i] = prefix + l
		}
	}
	return strings.Join(lines, "\n")
}

// newScanID generates a scan identifier for state saving and diffing.
// The format is fixed now so outputs stay stable across stages:
// 20260101-150405-ab12cd34.
func newScanID() string {
	ts := time.Now().Format("20060102-150405")
	var rnd [4]byte
	if _, err := crand.Read(rnd[:]); err != nil {
		rnd = [4]byte{0, 0, 0, 0}
	}
	return fmt.Sprintf("%s-%s", ts, hex.EncodeToString(rnd[:]))
}
