// Package source finds kernel log text: the live system log by default, or
// the files the caller names.
package source

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

// Log is one place kernel messages came from.
type Log struct {
	Name string
	Text []byte
}

// Load reads the named files, or, when none are named, the first live system
// log it can read. A name of "-" reads standard input.
func Load(names []string, stdin io.Reader) ([]Log, error) {
	if len(names) > 0 {
		logs := make([]Log, 0, len(names))
		for _, name := range names {
			if name == "-" {
				b, err := io.ReadAll(stdin)
				if err != nil {
					return nil, fmt.Errorf("read stdin: %w", err)
				}
				logs = append(logs, Log{Name: "stdin", Text: b})
				continue
			}
			b, err := os.ReadFile(name)
			if err != nil {
				return nil, err
			}
			logs = append(logs, Log{Name: name, Text: b})
		}
		return logs, nil
	}
	return live()
}

// live tries the kernel log sources in the order that needs the least
// privilege first, and returns the first one that works.
func live() ([]Log, error) {
	var tried []string

	if b, err := os.ReadFile("/var/log/kern.log"); err == nil {
		return []Log{{Name: "/var/log/kern.log", Text: b}}, nil
	} else {
		tried = append(tried, "/var/log/kern.log")
	}

	if b, err := run("journalctl", "-k", "--no-pager", "-o", "short-iso"); err == nil {
		return []Log{{Name: "journalctl -k", Text: b}}, nil
	} else {
		tried = append(tried, "journalctl -k")
	}

	if b, err := run("dmesg"); err == nil {
		return []Log{{Name: "dmesg", Text: b}}, nil
	} else {
		tried = append(tried, "dmesg")
	}

	if b, err := os.ReadFile("/var/log/syslog"); err == nil {
		return []Log{{Name: "/var/log/syslog", Text: b}}, nil
	}
	tried = append(tried, "/var/log/syslog")

	return nil, fmt.Errorf("no kernel log could be read, tried %s; run as root, or pass --log FILE", strings.Join(tried, ", "))
}

func run(name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return out.Bytes(), nil
}
