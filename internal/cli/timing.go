package cli

import (
	"strings"
	"time"

	"github.com/cortextrace/raadmap/internal/scan"
)

// Template is a timing template: one number that sets every pacing knob
// at once. The values are RaadMap's own choices; docs/REFERENCE.md gives
// the reasoning behind each column.
type Template struct {
	// Number is what follows -T; Name is RaadMap's word for the template
	// and Alias the word other tools use for the same number.
	Number int
	Name   string
	Alias  string
	// Rate is the most new connections a second.
	Rate int
	// Concurrency is the number of connection attempts in flight; zero
	// sizes it from the rate and the connection timeout.
	Concurrency int
	// IdentifyConcurrency is the number of services identified at once.
	IdentifyConcurrency int
	// ConnectTimeout is how long one connection attempt may take.
	ConnectTimeout time.Duration
	// MaxRetries is how many more times a silent port is tried, and
	// RetrySample how many of a host's silent ports each retry round tests
	// before giving up on the rest (zero tests them all).
	MaxRetries  int
	RetrySample int
	// ProbeTimeout, GreetingWait and PortBudget bound identification: one
	// probe, the wait for a service that speaks first, and one port in all.
	ProbeTimeout time.Duration
	GreetingWait time.Duration
	PortBudget   time.Duration
	// Summary says in a few words what the template is for.
	Summary string
}

// DefaultTemplate is the template used when -T is not given.
const DefaultTemplate = 3

// templates are the timing templates, indexed by number.
var templates = []Template{
	{
		Number: 0, Name: "crawl", Alias: "paranoid",
		Rate: 1, Concurrency: 1, IdentifyConcurrency: 1,
		ConnectTimeout: 10 * time.Second, MaxRetries: 3,
		ProbeTimeout: 10 * time.Second, GreetingWait: 5 * time.Second, PortBudget: 60 * time.Second,
		Summary: "one connection a second, for equipment that a busier scan could upset",
	},
	{
		Number: 1, Name: "careful", Alias: "sneaky",
		Rate: 5, Concurrency: 5, IdentifyConcurrency: 2,
		ConnectTimeout: 5 * time.Second, MaxRetries: 2,
		ProbeTimeout: 6 * time.Second, GreetingWait: 3 * time.Second, PortBudget: 40 * time.Second,
		Summary: "five connections a second, for fragile hosts and thin links",
	},
	{
		Number: 2, Name: "gentle", Alias: "polite",
		Rate: 25, IdentifyConcurrency: 10,
		ConnectTimeout: 3 * time.Second, MaxRetries: 2,
		ProbeTimeout: 4 * time.Second, GreetingWait: 2 * time.Second, PortBudget: 30 * time.Second,
		Summary: "a quarter of the normal pace, for production systems in working hours",
	},
	{
		Number: 3, Name: "normal", Alias: "normal",
		Rate: scan.DefaultRate, IdentifyConcurrency: scan.DefaultIdentifyConcurrency,
		ConnectTimeout: scan.DefaultConnectTimeout, MaxRetries: 1,
		ProbeTimeout: scan.DefaultProbeTimeout, GreetingWait: scan.DefaultGreetingWait, PortBudget: scan.DefaultPortBudget,
		Summary: "the default: one hundred connections a second",
	},
	{
		Number: 4, Name: "brisk", Alias: "aggressive",
		Rate: 1000, IdentifyConcurrency: 100,
		ConnectTimeout: 1500 * time.Millisecond, MaxRetries: 1, RetrySample: 64,
		ProbeTimeout: 2 * time.Second, GreetingWait: 1500 * time.Millisecond, PortBudget: 12 * time.Second,
		Summary: "a thousand connections a second, for a fast and reliable network",
	},
	{
		Number: 5, Name: "sprint", Alias: "insane",
		Rate: 5000, IdentifyConcurrency: 200,
		ConnectTimeout: time.Second, MaxRetries: 0,
		ProbeTimeout: 1500 * time.Millisecond, GreetingWait: time.Second, PortBudget: 8 * time.Second,
		Summary: "five thousand connections a second and no retries, for a local network where speed matters more than certainty",
	},
}

// Templates returns the timing templates in order of number.
func Templates() []Template {
	out := make([]Template, len(templates))
	copy(out, templates)
	return out
}

// templateNames lists the names for an error message.
func templateNames() string {
	names := make([]string, len(templates))
	for i, t := range templates {
		names[i] = t.Name
	}
	return strings.Join(names, ", ")
}

// Budgets for one port's identification at the light and full depths.
const (
	// lightPortBudget is the most time a port gets at the light depth:
	// enough for the greeting, the probes registered for the port number,
	// a TLS handshake and GET / from a service that answers promptly.
	lightPortBudget = 5 * time.Second
	// fullPortBudget is the least time a port gets at the full depth, where
	// every probe is sent.
	fullPortBudget = 60 * time.Second
)
