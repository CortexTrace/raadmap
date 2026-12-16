package cli

// This file holds the words of every note a plan gives the operator before
// the scan starts: a setting that was adjusted, an option that has no
// effect here, a network that is left out.
//
// Each sentence of a note begins with a word of RaadMap's own and never
// with a value. A note is printed on a line of its own, where its first
// word is given a capital letter, and an option, an address or a number in
// the place of that word is not a word. So an option is named after "The
// option", and a count comes after the words that say what is counted. A
// note is added with Plan.Notef from a constant of this file and in no
// other way; a test reads this file and holds every constant to the rule
// (see internal/notetest).
const (
	// networksUnlistedNote takes the reason the networks could not be
	// listed.
	networksUnlistedNote = "The networks this machine is attached to could not be listed (%v); hosts are found by connection alone."
	// publicNetworkNote takes a network of public addresses, and then its
	// block as the operator would name it.
	publicNetworkNote = "The network %s is not in a private range, so it is not swept unless you name it: add %s as a target."
	// localOptionsIdleNote takes the options of local network discovery
	// the operator gave, and "has" or "have" to agree with their number.
	localOptionsIdleNote = "Host discovery is skipped with -Pn, so %s %s no effect."
	// rateRaisedNote takes the rate of the timing template, the number of
	// the template and the rate the run is raised to.
	rateRaisedNote = "The rate is raised from the %d a second of timing template %d to %d, to meet --min-rate."
	// nothingToIdentifyNote takes the option that made the run scan no
	// port.
	nothingToIdentifyNote = "Service identification has nothing to work on with %s: no port is scanned."
	// capabilityQuestionsIdleNote is for a run that switched the
	// capability questions off and identifies no service anyway.
	capabilityQuestionsIdleNote = "The option --no-capability-questions has no effect with --identify=false: no service is asked anything."
	// everythingNote is printed when -A is given. People who know the
	// option from another tool expect it to bring features RaadMap does
	// not have, so the run says what it brings here rather than leave them
	// to assume.
	everythingNote = "The option -A turns on every detail RaadMap has: identification at full depth and the reason for each state. " +
		"It does not bring operating system detection by network stack, scripts or route tracing, which RaadMap does not have."
	// noVulnIdleNote is for a run that switched matching off and
	// identifies no service anyway.
	noVulnIdleNote = "The option --no-vuln has no effect here: no service is identified, so there is no product to look up."
	// vulnLimitIdleNote is for a run that set the limit on the
	// vulnerabilities listed for one port and matches none.
	vulnLimitIdleNote = "The option --vuln-limit has no effect here: vulnerabilities are not matched."
	// discoveryPortsIdleNote is for a run that named discovery ports and
	// skips host discovery.
	discoveryPortsIdleNote = "The option --discovery-ports has no effect with -Pn: host discovery is skipped."
	// concurrencyLimitedNote takes the number of connection attempts the
	// run is held to, the number it wanted and the number of sockets this
	// machine allows it.
	concurrencyLimitedNote = "Connection attempts in flight are limited to %d, not %d: this machine allows the scan %d open sockets. " +
		"Against ports that never answer the scan may run below the rate asked for; raise the limit on open files (ulimit -n) to lift this."
)
