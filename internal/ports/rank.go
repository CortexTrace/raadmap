package ports

// top100Rank orders the ports of top100Ports from the service RaadMap
// expects to find listening most often to the one it expects least often.
// The order is an editorial judgement of ours about how widely each service
// is deployed: the web first, then remote access, mail, file sharing and
// databases, then infrastructure and the older services. It is not taken
// from any other scanner's port-frequency data, and it will be replaced by
// counts from RaadMap's own scans once enough of those exist.
var top100Rank = []int{
	// The web and the two ways people log in to a machine.
	80, 443, 22, 8080, 8443, 3389,
	// File transfer, mail and naming.
	21, 25, 53, 445, 139, 135, 23, 110, 143, 993, 995, 587, 465,
	// Databases and caches.
	3306, 5432, 1433, 6379, 27017, 1521, 9200, 11211,
	// Alternative web ports.
	8000, 8888, 8081, 3000, 5000, 9000, 9090, 8008, 81, 4443, 9443, 10000,
	// Remote access, directory and authentication.
	5900, 5985, 5986, 2222, 389, 636, 88, 111, 2049,
	// Printing, media, sharing and tunnels.
	631, 515, 9100, 548, 554, 873, 990, 179, 1723, 1194, 1080, 3128, 5060, 5061, 6000,
	// Messaging and streaming.
	5672, 5671, 15672, 1883, 8883, 9092, 4222, 5222, 5269, 6667, 61616,
	// Infrastructure and orchestration.
	2181, 2375, 2376, 2379, 6443, 10250, 8500, 5601, 8086, 9042, 7000, 7001, 8009, 8088,
	// Less common databases, directory extras and legacy services.
	5984, 50000, 464, 3268, 3269, 9418, 512, 513, 514, 79, 113, 119,
}

// ranked returns every TCP port from most to least commonly found, by
// RaadMap's ranking: the ranked first hundred, the extra registered
// services in the order they are listed, the remaining System Ports in
// ascending order (RFC 6335 section 6), then every other port in ascending
// order.
func ranked() []int {
	out := make([]int, 0, MaxPort)
	seen := make([]bool, MaxPort+1)
	add := func(p int) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range top100Rank {
		add(p)
	}
	for _, kp := range top1000Extra {
		add(kp.Port)
	}
	for p := MinPort; p <= MaxPort; p++ {
		add(p)
	}
	return out
}

// Top returns the n most commonly found ports by RaadMap's ranking, in
// ascending order. Top(100) is the top100 set and Top(1000) the top1000
// set. n below 1 gives no ports; n above MaxPort gives every port.
func Top(n int) []int {
	if n < 1 {
		return nil
	}
	return sortedUnique(ranked()[:min(n, MaxPort)])
}
