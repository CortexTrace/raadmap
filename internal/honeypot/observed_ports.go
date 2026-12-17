package honeypot

// observedPorts are the ports RaadMap saw honeypot programs listen on, each
// program run from its published image in its default configuration on an
// isolated test network and scanned, with the weight a set lends when two
// or more of its ports are open on one host. A set lists only the ports a
// program moves a service to, never a protocol's registered port, which
// every real server of the protocol listens on. Each weight is below
// SharedSign: a real host may run a service on any one of these ports, so
// a set adds to a verdict another sign opens and never opens one.
//
// Cowrie has no set: in its default configuration it listens on one port,
// 2222, and its telnet service is off.
var observedPorts = []portSet{
	{
		Name:     "conpot-observed",
		Ports:    []int{2121, 5020, 8800, 10201},
		Honeypot: "Conpot",
		Note:     "honeynet/conpot@sha256:cd93e88d9e44b020db691fc4c75cb29e76b5e90ddbc408aca26e6c78c5646976 listened on these ports with its default template: file transfer on 2121, Modbus on 5020, web on 8800 and S7 on 10201, each moved from its protocol's registered port",
		Weight:   0.3,
	},
}
