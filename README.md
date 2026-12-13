# oomwhy

Explain why a Linux process or container was OOM-killed.

```
2026-12-12T21:14:03+02:00  killed 44211 (node)  rss 1.5 GiB
  scope   cgroup memory limit (memcg OOM)
  cgroup  /kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod8f1e2a1c_4b3d_4a55_9c11_0e7d3f2a1b6c.slice
  pod     8f1e2a1c-4b3d-4a55-9c11-0e7d3f2a1b6c (burstable)
  trigger node invoked the OOM killer
  kernel  constraint=CONSTRAINT_MEMCG oom_score_adj=0
  verdict the burstable pod hit its own memory limit; the node itself was not necessarily under pressure
```

## The problem

A container dies with `OOMKilled` in `kubectl describe`, or a process exits 137, and the
question that matters is which limit it hit: its own container limit, or the whole node
running out. The answer is in the kernel log, but spread over four lines that each carry
half of it:

```
node invoked oom-killer: gfp_mask=0x140cca(...), order=0, oom_score_adj=0
oom-kill:constraint=CONSTRAINT_MEMCG,...,oom_memcg=/kubepods.slice/...,task=node,pid=44211,uid=1000
Memory cgroup out of memory: Killed process 44211 (node) total-vm:3081524kB, anon-rss:1512332kB, ...
oom_reaper: reaped process 44211 (node), now anon-rss:0kB, file-rss:0kB, shmem-rss:0kB
```

Reading that by hand means knowing that `constraint=CONSTRAINT_MEMCG` means a cgroup limit
rather than node pressure, that `oom_memcg` is the cgroup that was charged, and that the
`rss` on the reaper line is already zero because the process is gone. `oomwhy` reads the log
and puts it back together into one record per kill.

## Install

```
go install github.com/omaressamii/oomwhy/cmd/oomwhy@latest
```

Or from a clone:

```
git clone https://github.com/omaressamii/oomwhy
cd oomwhy
go build -o oomwhy ./cmd/oomwhy
```

One static binary, standard library only, so it runs on a node that has no package manager
left to work with.

## Use

Read the live kernel log and report every OOM kill in it:

```
sudo oomwhy scan
```

Without `--log`, `oomwhy` reads the first of these it can: `/var/log/kern.log`,
`journalctl -k`, `dmesg`, `/var/log/syslog`. On most systems that means it needs root or
`CAP_SYSLOG` for `dmesg`, or membership in `systemd-journal` or `adm` for `journalctl`.

Read a saved log, or a log from another machine:

```
oomwhy scan --log /var/log/kern.log
oomwhy scan --log ./node-01-kern.log --since 2h
kubectl logs -n kube-system <node-log-shipper> | oomwhy scan --log -
```

`--since` only filters events that carry a wall-clock timestamp. `dmesg` prints a monotonic
`[ 9021.1]` stamp and no date, so those events are kept rather than guessed at.

Show the current state of a cgroup, which is what you want while the process is still
running and close to its limit:

```
oomwhy cgroup --pid 44211
oomwhy cgroup --path /sys/fs/cgroup/system.slice/app.service
```

```
internal/cgroup/testdata/v2-limited (cgroup v2)
  memory  512.0 MiB of 1.0 GiB (50%)
  peak    768.0 MiB
  events  oom 2, oom_kill 2
  verdict this cgroup has had processes killed by the OOM killer; the count above is cumulative
```

That block is the real output of `oomwhy cgroup --path internal/cgroup/testdata/v2-limited`,
the fixture the tests read.

`explain` does both: it scans, and for each kill it also reads the cgroup the process ran in
to show how full that cgroup is now.

Every command takes `--json` for scripting.

## What the verdict means

| `scope` | Where it came from | What it tells you |
| --- | --- | --- |
| `memcg` | `constraint=CONSTRAINT_MEMCG`, or a `Memory cgroup out of memory:` line | The process hit a cgroup memory limit. Its container limit, not the node, decided the kill. |
| `global` | `constraint=CONSTRAINT_NONE` with `global_oom`, or an `Out of memory:` line | The node ran out of memory overall. The kernel killed the worst-scoring process on the host. |
| `cpuset` | `constraint=CONSTRAINT_CPUSET` | The kill was constrained to a cpuset, so only the memory of the allowed CPUs was reachable. |

On Kubernetes the cgroup path also gives the pod UID and QoS class, which `oomwhy` prints
when it recognises the path (`/kubepods.../pod<uid>/...`, in both the cgroupfs and systemd
driver layouts).

## What it does not do

- It does not watch anything. It reads the log you point it at, once, and exits.
- It does not export metrics or replace a monitoring system.
- It only reads what the kernel logged. If log rotation dropped the lines, there is nothing to find.
- Linux only. There is no macOS or Windows kernel to read.
- `cgroup` needs the memory controller mounted. In a container that does not mount it, the
  command says so instead of printing zeros.

## Exit codes

| code | meaning |
| --- | --- |
| 0 | the log was read, whether or not it held kills |
| 1 | an error: a missing log file, or no kernel log readable at all |
| 2 | a usage error, such as an unknown command or `cgroup` without `--pid`/`--path` |

## Development

```
go test ./...
go vet ./...
```

The parser tests run against sample logs in `internal/klog/testdata`: a cgroup kill on
Kubernetes, a node-wide kill, two incidents that reuse a pid, and a 4.x-era log where the
kill is printed as `Kill process N (comm) score X` followed by a bare `Killed process` line.
The cgroup reader is tested against fixture directories for both cgroup v1 and v2 layouts.

CI runs `gofmt`, `go vet`, `go test -race` and the binary itself against those sample logs on
every push.

## License

MIT. See [LICENSE](LICENSE).
