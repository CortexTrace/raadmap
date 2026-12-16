# RaadMap performance

This page says what sets the speed of a scan, which options change it, how the pace
adapts to the network, and how to measure the engine on your own machine.

## The short version

| Question | Answer |
|---|---|
| What is the default rate? | 100 new connections a second. It is gentle on purpose |
| What is the ceiling? | 10,000 connections a second (`-rate`), a guard against typing slips |
| How do I go faster? | A timing template (`-T4`, `-T5`) or `-rate`, where the owner of the network has agreed to it |
| How do I go slower? | `-T2`, `-T1` or `-T0`, or a lower `-rate` |
| Does a scan keep the rate it was asked for? | Yes, while the machine and the network keep up. When they do not, the pace backs off, as described below |

```sh
# Every port at the pace of a fast and reliable network
raadmap -p- -T4 127.0.0.1

# A fixed pace: with the floor equal to the ceiling the rate never moves
raadmap --rate 500 --min-rate 500 127.0.0.1

# Show every change of pace with its reason
raadmap -vv --rate 2000 127.0.0.1
```

[REFERENCE.md](REFERENCE.md), "Timing and speed", lists every option and the values of
each timing template.

## How a scan spends its time

For a scan of `P` ports on `H` hosts at `R` connections a second, the connect scan takes
about `H x P / R` seconds when every port answers. Three things add to that:

1. **Silent ports.** A port that gives no answer holds its attempt for the whole
   `-timeout`, and is then tried again `-retries` times. The scan keeps its rate through
   this as long as enough attempts may be in flight at once: rate times timeout of them.
   RaadMap sizes `-concurrency` to exactly that by default.
2. **Identification.** Each open port is then asked what it is. That runs beside the
   scan on its own workers (`-identify-concurrency`), so a slow service never holds up
   the ports still to be tried. The test `TestIdentificationDoesNotHoldUpTheScan`
   holds the engine to this.
3. **The start.** A scan asked for more than 100 connections a second begins at 100 and
   doubles every tenth of a second while connections keep being answered. Reaching
   10,000 takes about 0.7 seconds.

## Backing off

A rate is a ceiling, not a promise. The pacer (`internal/scan/pacer.go`) follows the
idea behind TCP's own congestion control (RFC 5681): begin gently, speed up while
nothing goes wrong, halve the pace when what is sent starts going unanswered.

Silence has two causes that look alike: a filter that drops packets, which is normal,
and a host or network that cannot keep up, which is a reason to slow down. The pacer
tells them apart by experiment. When more attempts go unanswered than before, it halves
the rate. If the unanswered share then falls, the pace was the cause and the lower rate
stays. If slowing down twice changes nothing, the silence is filtering: it becomes the
new normal and the earlier rate comes back.

A connection for a service probe counts too. A port that was open a moment ago and now
refuses or stays silent is a sign that the service or the path is no longer keeping up,
and the pacer treats it as an unanswered attempt.

The pacer is tested in simulated time (`internal/scan/pacer_test.go`), where seconds of
scanning take microseconds:

| Situation simulated | What the pacer does |
|---|---|
| Every connection answered, ceiling 10,000 | 100 a second at the start, 10,000 within two seconds |
| A host that answers 250 connections a second, ceiling 5,000 | settles within a factor of two of 250 |
| A filter that drops everything, ceiling 2,000 | stays at 2,000: slowing down cannot cure a filter |
| Answers turn into filtering after three seconds | slows, finds it changes nothing, returns to 2,000 |
| Six silent ports side by side in an answering host | a brief slow-down, back at the ceiling within fifteen seconds |
| `-min-rate 800` with half the connections lost | never below 800 |
| `-min-rate` equal to `-rate` | the rate never moves |

## What limits a scan besides the rate

**Open files.** Each attempt in flight holds one socket. RaadMap reads the process's
limit on open files, keeps 64 back for itself, and never plans more attempts in flight
than the rest allows; when that holds a scan below what the rate needs, it says so
before the scan starts. `ulimit -n` raises the limit.

**Local ports.** Every accepted connection uses a local port, which the operating
system keeps reserved for a while after the connection closes (twice the maximum
segment lifetime, RFC 9293 section 3.6.1: 30 seconds on macOS). macOS has 16,384 such
ports. A scan that finds thousands of open ports within half a minute can run out,
which no real network scan does but a benchmark against a farm of listeners can. When
it happens RaadMap waits and makes the attempts again; it never reports a port as
filtered because this machine could not connect. The closing remarks then say how many
attempts were made again. Closed and filtered ports do not use up local ports.

**The target.** Many hosts limit how fast they refuse connections or answer at all.
That is what the pacer is for; `-v -v` shows each change of rate with its reason.

## Measuring on your own machine

The benchmarks in `internal/scan/bench_test.go` measure the connect scan against
`127.0.0.1` only. Loopback has no latency and loses no packets, so a figure from them
shows what the engine can do on your machine, not what a network will let it do.

```sh
# Everything, about a minute
go test -run '^$' -bench . -benchtime 20x ./internal/scan/

# One group
go test -run '^$' -bench LoopbackFarm -benchtime 20x ./internal/scan/
```

`-benchtime 20x` scans each target twenty times. Each benchmark reports `conn/s`, the
connections made each second, and fails rather than report a figure if any attempt went
wrong: a port in the wrong state, an attempt this machine could not make, or an attempt
it had to make again. A machine that runs short of local ports gives such a run (see
"Local ports" above): run the benchmarks with `-count 1`, and wait a minute between
runs of the farm benchmarks.

| Benchmark | What it measures |
|---|---|
| `BenchmarkEngineInMemory` | The engine alone: the system's dialler is replaced by one that answers "refused" from memory |
| `BenchmarkLimiterWait` | The cost of taking one slot from the rate limiter |
| `BenchmarkLoopbackClosedUnlimited` | The dial path with no rate limit, against 2,000 closed loopback ports |
| `BenchmarkLoopbackFarmUnlimited` | The dial path with no rate limit, against a farm of 128 loopback listeners |
| `BenchmarkLoopbackClosedAtRate`, `BenchmarkLoopbackFarmAtRate` | Whether a requested rate is kept, against closed ports and against the farm |

The closed-port benchmarks use loopback ports 20000 to 21999. That block lies below the
ranges operating systems take the local ports of outgoing connections from, so the
scan's own connections cannot land in it. If something on your machine listens there,
the benchmark stops and says so.

Every connection the benchmarks make goes to `127.0.0.1`. Do not point a benchmark at a
machine you do not own.
