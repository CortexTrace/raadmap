package cli

import (
	"context"
	"strings"
	"testing"
)

// FuzzParse feeds the parser and the planner arbitrary command lines. Whatever
// it is given, the parser must answer with options or an error, never a
// panic, and options it accepts must plan without a panic too. Run it for
// longer with:
//
//	go test -run '^$' -fuzz FuzzParse -fuzztime 30s ./internal/cli/
func FuzzParse(f *testing.F) {
	seeds := []string{
		"127.0.0.1", "-p- -T4 127.0.0.1", "-sTV -Pn -n6 -vv -oA scan ::1", "-p -", "-", "--", "-- -x",
		"-=", "--=", "-s", "-P", "-o", "-i", "-oX", "-PS", "-PSx", "-p\xff\xfe", "-T", "-T99999999999999999999",
		"--rate -1", "--timeout 1e400", "-iL - --exclude-file -", "-sS", "-D x", "--ports=", "-éé",
		"-sL 127.0.0.0/8", "--max-targets 4294967296 ::/0", "-p top0,-,all,T:1-", "--exclude ::/0 ::1",
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	env := exampleEnv()
	f.Fuzz(func(t *testing.T, line string) {
		opts, err := Parse(strings.Split(line, " "))
		if (opts == nil) == (err == nil) {
			t.Fatalf("Parse(%q) gave options %v and error %v; want exactly one", line, opts, err)
		}
		if err != nil || opts.MaxTargets.Value > fuzzMaxTargets {
			return
		}
		plan, err := Build(context.Background(), opts, env)
		if (plan == nil) == (err == nil) {
			t.Fatalf("Build(%q) gave plan %v and error %v; want exactly one", line, plan, err)
		}
	})
}

// fuzzMaxTargets keeps the fuzzer from asking the planner to expand
// millions of addresses, which is slow rather than wrong.
const fuzzMaxTargets = 1 << 16
