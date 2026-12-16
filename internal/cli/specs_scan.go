package cli

import (
	"errors"
	"fmt"
	"time"

	"github.com/cortextrace/raadmap/internal/scan"
)

// Bounds on numbers given on the command line.
const (
	// maxConcurrencyFlag is the most attempts in flight a person may ask
	// for; the machine's limit on open files usually bites first.
	maxConcurrencyFlag = 65536
	// maxHostGroup is the largest host group.
	maxHostGroup = 65536
	// maxRetrySample is the largest retry sample.
	maxRetrySample = 65535
)

// identifySpecs are the options that choose the scan and how far service
// identification goes.
func identifySpecs() []*spec {
	return []*spec{
		{
			long: []string{"connect"}, short: []string{"sT"}, topic: topicIdentify,
			help:  "Scan by opening an ordinary TCP connection to each port. It is the only kind of scan RaadMap makes, and needs no special privileges.",
			def:   alwaysOn,
			apply: always("scans by ordinary TCP connection"),
		},
		{
			long: []string{"identify"}, short: []string{"sV"}, topic: topicIdentify,
			help: "Identify the service, product and version behind each open port; -identify=false reports open ports only.",
			def:  "on",
			apply: func(o *Options, v string) error {
				b, err := parseSwitch(v)
				if err != nil {
					return err
				}
				o.Identify.set(b)
				return nil
			},
		},
		{
			long: []string{"depth"}, kind: value, arg: "DEPTH", topic: topicIdentify,
			help: "How far identification goes on each port: light (at most 5s a port), standard (stop at the first match) or full (send every probe, so a later answer can add a version an earlier one lacked).",
			def:  depthNameStandard,
			apply: func(o *Options, v string) error {
				d, err := parseDepth(v)
				if err != nil {
					return err
				}
				o.Depth.set(d)
				return nil
			},
		},
		{
			long: []string{"version-light"}, topic: topicIdentify,
			help:  "The same as -depth light.",
			apply: choose(func(o *Options) { o.Depth.set(DepthLight) }),
		},
		{
			long: []string{"version-all"}, topic: topicIdentify,
			help:  "The same as -depth full.",
			apply: choose(func(o *Options) { o.Depth.set(DepthFull) }),
		},
		{
			long: []string{"version-intensity"}, kind: value, arg: "0-9", topic: topicIdentify,
			help: "Depth on the 0 to 9 scale other tools use. RaadMap has three depths: 0 to 2 is light, 3 to 8 standard and 9 full.",
			apply: func(o *Options, v string) error {
				n, err := parseInt(v, intensityMin, intensityMax)
				if err != nil {
					return err
				}
				o.Depth.set(depthForIntensity(n))
				return nil
			},
		},
		{
			long: []string{"all-detail"}, short: []string{"A"}, topic: topicIdentify,
			help:  "Turn on every kind of detail RaadMap has: identification at full depth and the reason for each port's state. It does not add operating system detection by network stack, scripts or route tracing, which RaadMap does not have.",
			apply: on(func(o *Options) *bool { return &o.Everything }),
		},
		{
			long: []string{"no-capability-questions"}, topic: topicIdentify,
			help:  "Send nothing on a connection a server opened with a greeting. By default a mail or file transfer server that greets is asked the one question its protocol defines for learning what it supports (EHLO for SMTP, FEAT for FTP, CAPA for POP3, CAPABILITY for IMAP) and is then told goodbye; none of the four needs a sign-in or changes anything on the server. With this option the greeting alone is recorded, and the extra information read from the reply is not reported.",
			apply: on(func(o *Options) *bool { return &o.NoCapabilityQuestions }),
		},
		{
			long: []string{"user-agent"}, kind: value, arg: "TEXT", topic: topicIdentify,
			help:  "User-Agent sent with HTTP probes.",
			def:   "RaadMap/<version> (+https://github.com/cortextrace/raadmap)",
			apply: func(o *Options, v string) error { o.UserAgent.set(v); return nil },
		},
		{
			long: []string{"db"}, kind: value, arg: "DIR", topic: topicIdentify,
			help:  "Load fingerprints from the directory DIR instead of the database built into the program.",
			apply: func(o *Options, v string) error { o.DBDir = v; return nil },
		},
		{
			long: []string{"unprivileged"}, topic: topicIdentify,
			help:  "Run without special privileges. RaadMap always does; the option is accepted so existing command lines keep working.",
			def:   alwaysOn,
			apply: always("runs without special privileges"),
		},
	}
}

// timingSpecs are the options that set pace, time limits and retries.
func timingSpecs() []*spec {
	return []*spec{
		{
			long: []string{"timing"}, short: []string{"T"}, kind: value, arg: "0-5", topic: topicTiming,
			help: "Timing template: one number that sets rate, connections in flight, time limits and retries together, from 0 (slowest) to 5 (fastest). Any option below overrides its part of the template.",
			def:  "3",
			apply: func(o *Options, v string) error {
				n, err := parseTiming(v)
				if err != nil {
					return err
				}
				o.Timing.set(n)
				return nil
			},
		},
		{
			long: []string{"rate", "max-rate"}, kind: value, arg: "N", topic: topicTiming,
			help:  fmt.Sprintf("Most new connections a second, service probes included (ceiling %d). A scan starts at %d a second and doubles its pace while connections keep being answered.", scan.MaxRate, scan.DefaultRate),
			def:   "100",
			apply: number(func(o *Options) *setting[int] { return &o.Rate }, 1, scan.MaxRate),
		},
		{
			long: []string{"min-rate"}, kind: value, arg: "N", topic: topicTiming,
			help:  "Never slow below N connections a second, even when connections stop being answered. If N is above -rate the rate is raised to N, which fixes the pace.",
			def:   "1",
			apply: number(func(o *Options) *setting[int] { return &o.MinRate }, 1, scan.MaxRate),
		},
		{
			long: []string{"scan-delay"}, kind: value, arg: "TIME", topic: topicTiming,
			help: "Leave at least TIME between the starts of two connections. It is another way to write -rate: 100ms is 10 a second. The longest delay is 1s.",
			apply: func(o *Options, v string) error {
				d, err := parseSpan(v)
				if err != nil {
					return err
				}
				if d <= 0 || d > time.Second {
					return errors.New("must be more than zero and at most 1s; RaadMap's slowest pace is one connection a second")
				}
				o.Rate.set(min(scan.MaxRate, max(1, int(time.Second/d))))
				return nil
			},
		},
		{
			long: []string{"concurrency", "max-parallelism"}, kind: value, arg: "N", topic: topicTiming,
			help:  "Most connection attempts in flight at once. By default it is sized so the rate can be kept up against ports that never answer: rate times -timeout, at least 50.",
			def:   "from rate and timeout",
			apply: number(func(o *Options) *setting[int] { return &o.Concurrency }, 1, maxConcurrencyFlag),
		},
		{
			long: []string{"min-concurrency", "min-parallelism"}, kind: value, arg: "N", topic: topicTiming,
			help:  "Allow at least N connection attempts in flight, raising -concurrency if it is lower.",
			apply: number(func(o *Options) *setting[int] { return &o.MinConcurrency }, 1, maxConcurrencyFlag),
		},
		{
			long: []string{"identify-concurrency"}, kind: value, arg: "N", topic: topicTiming,
			help:  "Most services identified at once.",
			def:   "50",
			apply: number(func(o *Options) *setting[int] { return &o.IdentifyConcurrency }, 1, maxConcurrencyFlag),
		},
		{
			long: []string{"timeout", "max-rtt-timeout"}, kind: value, arg: "TIME", topic: topicTiming,
			help:  "Longest wait for a port to answer a connection attempt. A port silent for this long is filtered.",
			def:   "2s",
			apply: span(func(o *Options) *setting[time.Duration] { return &o.ConnectTimeout }, false),
		},
		{
			long: []string{"retries", "max-retries"}, kind: value, arg: "N", topic: topicTiming,
			help:  "Try a silent port N more times before calling it filtered. A port that refuses is never retried: a refusal is an answer.",
			def:   "1",
			apply: number(func(o *Options) *setting[int] { return &o.MaxRetries }, 0, scan.MaxRetries),
		},
		{
			long: []string{"retry-sample"}, kind: value, arg: "N", topic: topicTiming,
			help:  "In each retry round, try N of a host's silent ports first; when none answers, take the rest as filtered without trying them. 0 retries every silent port.",
			def:   "0",
			apply: number(func(o *Options) *setting[int] { return &o.RetrySample }, 0, maxRetrySample),
		},
		{
			long: []string{"host-timeout"}, kind: value, arg: "TIME", topic: topicTiming,
			help:  "Give up on a host TIME after its first connection attempt. What was found is kept; ports not reached are left untested and the closing remarks say so. 0 is no limit.",
			def:   "0",
			apply: span(func(o *Options) *setting[time.Duration] { return &o.HostTimeout }, true),
		},
		{
			long: []string{"probe-timeout"}, kind: value, arg: "TIME", topic: topicTiming,
			help:  "Time allowed for each service probe's conversation.",
			def:   "3s",
			apply: span(func(o *Options) *setting[time.Duration] { return &o.ProbeTimeout }, false),
		},
		{
			long: []string{"greeting-wait"}, kind: value, arg: "TIME", topic: topicTiming,
			help:  "How long to wait for a service that speaks first.",
			def:   "2s",
			apply: span(func(o *Options) *setting[time.Duration] { return &o.GreetingWait }, false),
		},
		{
			long: []string{"port-budget"}, kind: value, arg: "TIME", topic: topicTiming,
			help:  "Most time spent identifying one port. The greeting and the probes registered for the port number always run in full; 0 is no limit.",
			def:   "20s",
			apply: span(func(o *Options) *setting[time.Duration] { return &o.PortBudget }, true),
		},
		{
			long: []string{"host-group", "max-hostgroup"}, kind: value, arg: "N", topic: topicTiming,
			help:  "Scan N hosts side by side, taking each port across all of them before the next port, so consecutive connections go to different hosts.",
			def:   "256",
			apply: number(func(o *Options) *setting[int] { return &o.HostGroup }, 1, maxHostGroup),
		},
		{
			long: []string{"min-hostgroup"}, kind: value, arg: "N", topic: topicTiming,
			help:  "Scan at least N hosts side by side, raising -host-group if it is lower.",
			apply: number(func(o *Options) *setting[int] { return &o.MinHostGroup }, 1, maxHostGroup),
		},
	}
}
