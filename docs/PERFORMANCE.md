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
about `H x P / R` seconds when every port answers. The half-open scan (`-sS`) is paced
by the same rate and waits for a silent port the same way, so the same sums hold for
it; what it saves is the rest of each connection, not the waiting. Three things add to that:

1. **Silent ports.** A port that gives no answer holds its attempt until its wait runs
   out, and is then tried again `-retries` times. The scan keeps its rate through this
   as long as enough attempts may be in flight at once: rate times timeout of them.
   RaadMap sizes `-concurrency` to exactly that by default. When a host answers on some
   ports and is silent on others, the wait for the tries of its silent ports before the
   last shortens to what its answers show is needed (the smoothed round-trip time plus
   four times its variance, as in RFC 6298), never below `-min-rtt-timeout` and never
   above `-timeout`; the last try always waits the whole `-timeout`, and a UDP port is
   waited for the whole `-timeout` on every try unless `-initial-rtt-timeout` or
   `-min-rtt-timeout` is given. With few attempts in flight, where the timeout and not
   the rate sets the speed, that is the largest saving there is: with the default single
   retry, a host that refuses in a millisecond and filters the rest is waited on for
   100ms and then 2s a silent port, instead of 2s twice.

   **Measured.** In our laboratory, two Linux targets and a scanning container on one
   Docker network, every run gave the same state for every port with the adaptive wait
   and the fixed one (`-min-rtt-timeout` equal to `-timeout`). Host A has 31 closed
   ports, 201 a filter drops, a closed port whose reset comes after 0.3 seconds and four
   services, three of them answering after 0.3, 0.8 and 1.3 seconds. Host B has 31
   closed ports, 201 dropped, one service and 17 ports rejected with an ICMP report that
   comes 0.4 seconds late. Seconds, the mean of two runs:

   | Scan | Adaptive wait (the default) | Fixed wait |
   |---|---|---|
   | Host A, 237 TCP ports, `-sT` or `-sS` at `-T3` | 6.5 | 11.3 |
   | Host B, 259 TCP ports, `-sT` or `-sS` at `-T3` | 6.7 | 11.3 |
   | Host A, `-sU -T4`, 239 UDP ports | 6.0 | 6.0 |

   The UDP ports keep the fixed wait at the default, so a UDP scan alone takes the same
   time either way; asking for the adaptive wait (`-min-rtt-timeout 50ms`) took 7.8
   seconds on host A, because each request a silent port was sent on shortened waits
   alone is sent again with the whole wait. Host A's TCP figures were taken with its
   limit on ICMP error messages at the Linux default, the others with that limit off:
   closed UDP ports and rejected TCP ports are reported by ICMP, and the limit makes
   those reports vary by chance from run to run.

   **The retry sample.** `-T4` retries a sample of 64 of a host's silent ports first,
   each waited for the whole `--timeout`, and judges the rest by them: when none of the
   sample answers, the rest are filtered without a retry of their own. A port the
   sample holds back whose only try was shortened is still owed a try of the whole
   `--timeout`, and that try is sent in the same pass as the sample's, so the round
   lasts one `--timeout` however many ports are owed one. Measured on host C, which
   has 200 closed ports, 200 a filter drops and one service, from a container on the
   same Docker network; seconds, five runs of each, every run of a row giving the same
   state for every port:

   | Scan | Adaptive wait (the default) | Fixed wait | The build before the adaptive wait |
   |---|---|---|---|
   | Host C, 401 TCP ports, `-sT -T4` | 2.53 | 3.86 to 3.87 | 3.85 to 3.86 |
   | Host C, the same with `-sS -T4` | 2.52 to 2.53 | 3.85 to 3.86 | |
   | Host C, the same at `-T3` | 8.10 to 8.11 | 12.96 | 12.95 to 12.96 |
   | Host C on 20 closed ports, its service and 1,000 dropped ports, 1,021 TCP ports, `-sT -T4` | 7.79 to 7.80 | 13.65 to 13.66 | 13.65 to 13.66 |

   "The build before the adaptive wait" waited the whole `--timeout` on every try and
   has no `-sS`. A build that sent the owed tries in a pass of their own, after the
   sample's, took 4.16 to 4.17 seconds on the first row and on the second: the
   shortened first tries saved less than the separate wait for the owed tries cost.

2. **Identification.** Each open port is then asked what it is. That runs beside the
   scan on its own workers (`-identify-concurrency`), so a slow service never holds up
   the ports still to be tried. The test `TestIdentificationDoesNotHoldUpTheScan`
   holds the engine to this.
3. **The start.** A scan asked for more than 100 connections a second begins at 100 and
   doubles every tenth of a second while connections keep being answered. Reaching
   10,000 takes about 0.7 seconds.

## Why a UDP scan is slow

A TCP port that is closed says so at once, and as often as it is asked. A UDP port that
is closed says nothing itself: its host answers for it with an ICMP error message,
"port unreachable", and hosts ration those messages. RFC 1812 (section 4.3.2.8) asks
routers to limit the ICMP errors they send and RFC 4443 (section 2.4) requires it of
every IPv6 node; a limit of one message a second for each destination is common.

So a host asked about a hundred closed UDP ports in one second answers for a handful
and is silent about the rest. Silence is also all an open port gives when it does not
understand the request, and all a filter gives. A scanner that took the first silence
at its word would report most closed ports as `open|filtered`.

RaadMap reads the limit from the replies (`internal/scan/udp_pace.go`):

1. The first try of every port and the retries you asked for (`--retries`) go out at
   the scan's rate, each waited for the whole `--timeout` unless you give
   `--initial-rtt-timeout` or `--min-rtt-timeout`: what a host's replies teach is how
   quickly it reports a closed port, and a service may take far longer to answer. A
   host that answers for every closed port is finished here; a UDP scan of such a host
   is as fast as a TCP scan.
2. A port that was silent on one try and is reported closed on a later one shows that
   the host was holding its errors back. So does a port reported unreachable late: a
   filter that rejects with an error message is under the same limit. The datagrams to
   that host are then spaced out: by the time the round took for each late answer,
   which is the rate the host was seen to answer at, never less than 100 milliseconds
   or than twice the spacing before, and never more than 1.1 seconds.

   With the adaptive wait asked for, the silence may have been on a shortened try, and
   two kinds of report then follow it on a later try. A report the host held back comes
   as quickly as its others, well inside the wait the silent try had; a slow report
   comes about as late as that wait, or later, since it missed it. Only the first
   counts: a report on a later try shows a limit when it came within three quarters of
   the longest shortened wait its port was silent on, or when one of the port's silent
   tries waited the whole `--timeout`.

   Shortened tries also end so soon that every try of a port, the last included, may be
   over before the host has an error to spare, and then no report comes late at all.
   So before a port whose tries were shortened is called `open|filtered`, its host is
   given a rest of 1.1 seconds from its latest report, and up to 64 of its silent ports,
   spread over the list, are tried once more on the host's adaptive wait. A report then
   shows the limit, and step 3 follows; silence shows there was none. A host one of
   whose silent tries of the whole `--timeout` was itself sent after such a rest is not
   asked again, and the default fixed wait never needs this.
3. The host's silent ports are tried again, round after round, for as long as a round
   turns some of them into closed ports, and at most ten rounds past the retries. A
   round in which no silent port turns closed ends it: what is still silent is
   reported `open|filtered`.

Other hosts of the same scan are not slowed: the spacing is kept for each host.

**Measured with the adaptive wait asked for.** In our laboratory (a scanning container
and its targets on one Docker network), with `--min-rtt-timeout 50ms`, seconds, the
mean of two runs, every run of a row giving the same state for every port:

| Target and scan | Before this rule | Now | Fixed wait |
|---|---|---|---|
| E, its ICMP limit at the Linux default, 30 closed UDP ports and one service, `-T3` | 2.6, 24 of the closed ports `open\|filtered` | 26.1, all 30 `closed` | 25.0 |
| E, the same at `-T4` | 2.1, 24 `open\|filtered` | 27.3, all 30 `closed` | 25.3 |
| E with `--retries 3`, `-T3` | 3.2, 23 `open\|filtered` | 26.2, all 30 `closed` | |
| E with `--retries 3`, `-T4` | 2.7, 23 `open\|filtered` | 25.0, all 30 `closed` | |
| D, no ICMP limit, 96 ports reported at once, 16 whose report leaves 300 ms late, 189 dropped, one service, `-T3` | 7.1 | 7.1 | 8.9 |
| D, the same at `-T4` | 8.1 | 8.1 | 6.6 |

"Before this rule" is the build that counted a late report only after a silence of
the whole `--timeout`; it was fast on E because it never saw the limit. The build
before that one counted every late report, and on D took 33.1 seconds at `-T3` and 51.1
at `-T4` with the same states, slowing down for reports that were merely slow. On a
second form of D with 20 dropped ports in place of 189, the try after a pause costs 0.7
seconds (4.4 against 3.7 at `-T3`, 3.9 against 3.2 at `-T4`); on the form above, a try
of the whole `--timeout` was already sent after such a rest, and nothing is added. The
default UDP scan, with its fixed wait, took the same time and gave the same states as
before on every target.

**What it costs.** In our laboratory, a Linux host with its default limit and no UDP
service was asked about the 100 most common UDP ports at the default pace: all 100
were reported closed after 1 minute 35 seconds, about a second a port. A host that
drops UDP without a word costs only the timeout for each try: 6 seconds for the same
100 ports, all `open|filtered`. Every port of a host that limits its errors, all
65,535 of them, would take about 18 hours; name the ports you need.

**Asking silent ports in other protocols.** With identification on, the silent UDP
ports that have no request of their own are asked in up to three more passes, one
off-port request each (SNMPv3 discovery, DNS, STUN), and each try waits the whole
`--timeout`: at most 6 seconds more at the default pace, however many such ports there
are, since the ports of a pass are asked side by side at the host's pace. A host with
more than 25 silent UDP ports is not asked, so the host above that drops all 100 costs
nothing more. The UDP example of [OUTPUT.md](OUTPUT.md), one silent port among ten,
took 10.2 seconds against 4.1 before. `--identify=false` sends none of them.

**Bounding it.** `--min-rate N` is the least the scan may slow to, for UDP as for TCP:
the datagrams to one host are never more than one Nth of a second apart. With a host
that allows fewer error messages than that, some closed ports are then reported
`open|filtered`, and with `-v` the scan says so when it stops trying. `--host-timeout` gives up
on a host after a set time and reports what was left untested.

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

Only silence that lasted the whole `-timeout` counts as unanswered. A try of a port
given up sooner, on the adaptive wait, may only have stopped listening before a slow
answer came: it is neutral, and neither speeds the pace up nor slows it down. Counted
as unanswered, the short first tries of a host's filtered ports would halve the pace
again and again, and the tries that must wait the whole `-timeout` would then crawl at
that pace. A UDP scan reads its own signal with the same care: a port reported closed
after a silence counts as a host holding its reports back when that silence lasted the
whole `-timeout`, or when the report came well within the shortened wait of the silence
(see [Why a UDP scan is slow](#why-a-udp-scan-is-slow)). A report that came about as
late as that wait was slow, and does not slow the host.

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
