package main

import "testing"

func TestConvertPattern(t *testing.T) {
	cases := []struct {
		in    string
		flags []string
		want  string
	}{
		{`^OpenSSH_([\d\.]+)$`, []string{flagLines}, `(?m)^OpenSSH_([\d\.]+)$`},
		{`^v(\h+)\Z`, nil, `^v([0-9A-Fa-f]+)\n?\z`},
		{`^a{,3}b`, nil, `^a{0,3}b`},
		{`^(?>ab)c++$`, nil, `^(?:ab)c+$`},
		{`(?<ver>[\d.]+)`, nil, `(?P<ver>[\d.]+)`},
		{`(?m:a.b)`, nil, `(?s:a.b)`},
		{`^hôte$`, nil, `^h\xc3\xb4te$`},
		{`^a\ b$`, []string{flagLines, flagCaseless, flagDotAll}, `(?mis)^a b$`},
		{`[\h-]`, nil, `[0-9A-Fa-f-]`},
		{`[]a]`, nil, `[\]a]`},
	}
	for _, c := range cases {
		got, err := convertPattern(c.in, c.flags)
		if err != nil || got != c.want {
			t.Errorf("convertPattern(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
}

func TestConvertPatternRefusesWhatRE2CannotDo(t *testing.T) {
	for _, in := range []string{`(a)\1`, `a(?=b)`, `a(?!b)`, `(?<=a)b`, `(?<!a)b`, `(?x) a b`, `[é]`, `\Gx`} {
		if got, err := convertPattern(in, nil); err == nil {
			t.Errorf("convertPattern(%q) = %q; want a refusal", in, got)
		}
	}
}

func TestNameFrom(t *testing.T) {
	cases := []struct {
		values                       map[string]string
		product, version, os, device string
	}{
		{map[string]string{"service.vendor": "Microsoft", "service.product": "IIS", "service.version": "$1"}, "Microsoft IIS", "$1", "", ""},
		{map[string]string{"service.vendor": "OpenBSD", "service.product": "OpenSSH"}, "OpenBSD OpenSSH", "", "", ""},
		{map[string]string{"service.vendor": "Matt Johnston", "service.product": "Matt Johnston Dropbear"}, "Matt Johnston Dropbear", "", "", ""},
		{map[string]string{"hw.vendor": "DrayTek", "hw.product": "Vigor"}, "DrayTek Vigor SSH server", "", "", ""},
		{map[string]string{"os.vendor": "Microsoft", "os.product": "Windows", "os.version": "10"}, "SSH server", "", "Microsoft Windows 10", ""},
		{map[string]string{"service.product": "lighttpd", "hw.vendor": "Synology", "hw.device": "NAS"}, "lighttpd", "", "", "Synology NAS"},
	}
	for _, c := range cases {
		n := nameFrom(c.values, "SSH server")
		if n.product != c.product || n.version != c.version || n.os != c.os || n.device != c.device {
			t.Errorf("nameFrom(%v) = %+v; want %q %q %q %q", c.values, n, c.product, c.version, c.os, c.device)
		}
	}
}
