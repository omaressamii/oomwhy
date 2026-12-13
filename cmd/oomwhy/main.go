// Command oomwhy explains why a process on this machine was OOM-killed.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/omaressamii/oomwhy/internal/cgroup"
	"github.com/omaressamii/oomwhy/internal/klog"
	"github.com/omaressamii/oomwhy/internal/report"
	"github.com/omaressamii/oomwhy/internal/source"
)

const version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, os.Stdin))
}

func run(args []string, stdout, stderr io.Writer, stdin io.Reader) int {
	if len(args) == 0 {
		return cmdScan("scan", nil, stdout, stderr, stdin, false)
	}
	switch args[0] {
	case "scan":
		return cmdScan("scan", args[1:], stdout, stderr, stdin, false)
	case "explain":
		return cmdScan("explain", args[1:], stdout, stderr, stdin, true)
	case "cgroup":
		return cmdCgroup(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "oomwhy %s\n", version)
		return 0
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "oomwhy: unknown command %q\n\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `oomwhy explains why a Linux process was OOM-killed.

Usage:
  oomwhy scan     [--log FILE]... [--since DUR] [--json]   find OOM kills in the kernel log
  oomwhy explain  [--log FILE]... [--since DUR] [--json]   scan, and show the cgroup's state now
  oomwhy cgroup   (--pid PID | --path DIR) [--json]        show a cgroup's memory limit and usage
  oomwhy version

Without --log, oomwhy reads the live kernel log: /var/log/kern.log,
journalctl -k, dmesg, then /var/log/syslog, whichever it can read first.

Exit status: 0 on success whether or not kills were found, 1 on error,
2 on a usage error.
`)
}

// logList collects a repeatable --log flag.
type logList []string

func (l *logList) String() string { return strings.Join(*l, ",") }
func (l *logList) Set(v string) error {
	*l = append(*l, v)
	return nil
}

func cmdScan(name string, args []string, stdout, stderr io.Writer, stdin io.Reader, withNow bool) int {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var logs logList
	fs.Var(&logs, "log", "read kernel log from FILE instead of the live system log (repeatable, - for stdin)")
	since := fs.Duration("since", 0, "only report kills from the last duration; events with no wall-clock timestamp are kept")
	asJSON := fs.Bool("json", false, "print JSON instead of text")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	srcs, err := source.Load(logs, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "oomwhy: %v\n", err)
		return 1
	}

	var (
		events []klog.Event
		names  []string
		cutoff time.Time
	)
	if *since > 0 {
		cutoff = time.Now().Add(-*since)
	}
	for _, s := range srcs {
		parsed, err := klog.Parse(strings.NewReader(string(s.Text)))
		if err != nil {
			fmt.Fprintf(stderr, "oomwhy: %s: %v\n", s.Name, err)
			return 1
		}
		events = append(events, klog.FilterSince(parsed, cutoff)...)
		names = append(names, s.Name)
	}

	now := map[string]cgroup.Memory{}
	if withNow {
		for _, e := range events {
			path := e.CgroupPath()
			if path == "" {
				continue
			}
			if _, seen := now[path]; seen {
				continue
			}
			if m, err := cgroup.FromDir(path); err == nil {
				now[path] = m
			}
		}
	}

	if *asJSON {
		if err := report.JSON(stdout, events, names, now); err != nil {
			fmt.Fprintf(stderr, "oomwhy: %v\n", err)
			return 1
		}
		return 0
	}

	if len(events) == 0 {
		fmt.Fprintf(stdout, "no OOM kills found in %s\n", strings.Join(names, ", "))
		return 0
	}
	report.Text(stdout, events, now)
	fmt.Fprintln(stdout)
	sum := report.Summarise(events)
	fmt.Fprintf(stdout, "%d OOM %s in %s: %d cgroup, %d system-wide, %d other\n",
		sum.Total, plural("kill", sum.Total), strings.Join(names, ", "), sum.Memcg, sum.Global, sum.Other+sum.Cpuset)
	return 0
}

func cmdCgroup(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cgroup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pid := fs.Int("pid", 0, "show the cgroup this process runs in")
	path := fs.String("path", "", "show this cgroup directory (e.g. /sys/fs/cgroup/system.slice/foo.service)")
	asJSON := fs.Bool("json", false, "print JSON instead of text")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *pid == 0 && *path == "" {
		fmt.Fprintln(stderr, "oomwhy: cgroup needs --pid or --path")
		return 2
	}

	var (
		m   cgroup.Memory
		err error
	)
	switch {
	case *path != "":
		m, err = cgroup.FromDir(*path)
	default:
		m, err = cgroup.ForPID(*pid)
	}
	if err != nil {
		fmt.Fprintf(stderr, "oomwhy: %v\n", err)
		return 1
	}

	if *asJSON {
		if err := report.CgroupJSON(stdout, m); err != nil {
			fmt.Fprintf(stderr, "oomwhy: %v\n", err)
			return 1
		}
		return 0
	}
	report.CgroupText(stdout, m)
	return 0
}

func plural(word string, n int) string {
	if n == 1 {
		return word
	}
	return word + "s"
}
