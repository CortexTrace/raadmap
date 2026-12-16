package maker

import (
	"testing"

	"github.com/cortextrace/raadmap/internal/output"
)

func TestNormaliseAcceptsEveryWrittenForm(t *testing.T) {
	const want = "3c:22:fb:01:02:03"
	for _, written := range []string{
		"3c:22:fb:01:02:03",
		"3C:22:FB:01:02:03",
		"3c-22-fb-01-02-03",
		"3c22.fb01.0203",
		"3C22FB010203",
		"3c:22:fb:1:2:3",
		"  3c:22:fb:01:02:03\n",
	} {
		got, ok := Normalise(written)
		if !ok || got != want {
			t.Errorf("Normalise(%q) = %q, %v; want %q", written, got, ok, want)
		}
	}
}

func TestNormaliseRefusesWhatIsNotAnAddress(t *testing.T) {
	for _, written := range []string{
		"",
		"3c:22:fb:01:02",
		"3c:22:fb:01:02:03:04",
		"3c:22:fb:01:02:0g",
		"3c:22:fb:01:02:003",
		"3c:22:fb::02:03",
		"3c22.fb01",
		"3c22.fb01.02030",
		"3c22fb01020",
		"3c22fb0102034",
		"192.168.1.1",
		"00:11:22:33:44:55:66:77",
		"\x1b[31m3c:22:fb:01:02:03",
	} {
		if got, ok := Normalise(written); ok {
			t.Errorf("Normalise(%q) = %q; want a refusal", written, got)
		}
	}
}

func TestKindReadsTheFlagBits(t *testing.T) {
	tests := []struct {
		address string
		want    string
	}{
		{"3c:22:fb:01:02:03", output.AddressUniversal},
		{"00:00:00:00:00:01", output.AddressUniversal},
		{"02:00:00:00:00:01", output.AddressLocal},
		{"da:a1:19:12:34:56", output.AddressLocal},
		{"06:11:22:33:44:55", output.AddressLocal},
		{"0a:11:22:33:44:55", output.AddressLocal},
		{"0e:11:22:33:44:55", output.AddressLocal},
		{"01:00:5e:00:00:fb", ""},
		{"33:33:00:00:00:01", ""},
		{"ff:ff:ff:ff:ff:ff", ""},
		{"not an address", ""},
	}
	for _, test := range tests {
		if got := Kind(test.address); got != test.want {
			t.Errorf("Kind(%q) = %q; want %q", test.address, got, test.want)
		}
	}
}
