package output

import "strings"

// postQuantumMarkers are the fragments that mark a key exchange name as using
// a post-quantum algorithm, alone or as a hybrid with a classical one. Each is
// the algorithm's own name as its specification spells it, matched without
// regard to case:
//
//   - "mlkem": ML-KEM (NIST FIPS 203), in the TLS groups of the IANA "TLS
//     Supported Groups" registry such as X25519MLKEM768, and in SSH methods
//     such as mlkem768x25519-sha256 (OpenSSH 9.9 release notes);
//   - "kyber": the name ML-KEM carried before it was standardised, still seen
//     in draft groups such as X25519Kyber768Draft00;
//   - "sntrup": Streamlined NTRU Prime, in sntrup761x25519-sha512 (OpenSSH 9.0
//     release notes, where it became the default);
//   - "frodokem" and "mceliece": FrodoKEM and Classic McEliece, offered by
//     experimental builds.
var postQuantumMarkers = []string{"mlkem", "kyber", "sntrup", "frodokem", "mceliece"}

// postQuantum reports whether a key exchange name, from SSH or TLS, names a
// post-quantum algorithm.
func postQuantum(name string) bool {
	lower := strings.ToLower(name)
	for _, marker := range postQuantumMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// postQuantumNames returns the names in list that postQuantum accepts, in the
// order given.
func postQuantumNames(list []string) []string {
	var found []string
	for _, name := range list {
		if postQuantum(name) {
			found = append(found, name)
		}
	}
	return found
}
