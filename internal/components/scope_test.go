package components

import (
	"slices"
	"testing"
)

// The descriptions below are invented. They are written the way published
// descriptions name a product's parts, and hold no real record.

// TestScopeOfOpenSSHDescriptions checks the scope read from descriptions
// that name the programs of the OpenSSH suite.
func TestScopeOfOpenSSHDescriptions(t *testing.T) {
	product := builtInRow(t, idOpenSSH)
	cases := []struct {
		description, want string
	}{
		// Only programs a person runs.
		{"ssh in the suite before 10.4 can free memory twice when a server changes its key.", "client"},
		{"In the suite before 10.3, a file downloaded by scp may keep the wrong mode.", "client"},
		{"In sftp in the suite before 10.6, a server can write outside the directory asked for.", "client"},
		{`sftp does not constrain downloaded files when "sftp server:/path ." is used.`, "client"},
		{"scp.c in the scp client lets a remote host bypass a restriction.", "client"},
		{"In ssh-keygen before 10.6, certificates could carry a wrong expiry time.", "client"},
		{"ssh-add before 9.3 adds keys without the intended constraints.", "client"},
		// A server program is named: no scope, whatever else is.
		{"sshd in the suite before 10.4 mishandles a limit on sign-in attempts.", ""},
		{"A regression was found in the suite's server (sshd).", ""},
		{"In sshd and ssh before 10.6, a packet length is not checked.", ""},
		{"internal-sftp in sshd before 10.4 reads only its first nine arguments.", ""},
		{"When running sftp using sftp-server, a restriction can be bypassed.", ""},
		{"The sshd-session process before 10.1 leaks a descriptor to scp.", ""},
		// The project's page places ssh-agent on the service side.
		{"In ssh-agent before 10.5, some operations can occur remotely.", ""},
		{"ssh-add before 9.3 adds keys to ssh-agent without the intended constraints.", ""},
		// No program is named: a longer name or other capitals are not a
		// program's name.
		{"The SSH transport protocol allows a prefix truncation attack.", ""},
		{"The suite before 10.3 can use unintended algorithms.", ""},
		{"The function ssh_packet_read_poll2 in packet.c reads past a buffer.", ""},
		{"An SFTP connection may be closed early.", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := product.Scope(c.description); got != c.want {
			t.Errorf("Scope(%q) = %q, want %q", c.description, got, c.want)
		}
	}
}

// TestScopeOfApacheDescriptions checks the scope read from descriptions
// that name modules and programs of the Apache HTTP Server.
func TestScopeOfApacheDescriptions(t *testing.T) {
	product := builtInRow(t, idHTTPD)
	cases := []struct {
		description, want string
	}{
		// An optional module, with or without the server program beside it.
		{"A race in the server's mod_http2 in assign_headers() can lead to code execution.", "module:mod_http2"},
		{"mod_proxy in httpd in the server 2.2.9 does not close a backend connection.", "module:mod_proxy"},
		{"In the server httpd 2.4.0 to 2.4.29, mod_session forwards its data to CGI programs.", "module:mod_session"},
		{"mod_rewrite.c in the mod_rewrite module maps a URL to the wrong file.", "module:mod_rewrite"},
		{"The mod_proxy_ajp module with mod_proxy_balancer places a worker into an error state.", "module:mod_proxy_ajp,mod_proxy_balancer"},
		{"mod_mem_cache in release 2.2 keeps a stale header.", "module:mod_mem_cache"},
		// A module whose page gives it the status "Base" is loaded by
		// default: no scope, alone or beside an optional module.
		{"mod_status.c in the mod_status module allows script injection.", ""},
		{"mod_cgid, when using a threaded MPM, mishandles redirect paths.", ""},
		{"mod_alias and mod_rewrite map a crafted URL to the wrong file.", ""},
		// A module whose page says "Deprecated" or "Experimental" is of
		// unstated default: neither status says whether the module is there
		// by default. Alone it gives no scope, and beside an optional
		// module it withholds that module's scope, in whichever order the
		// two are named.
		{"mod_imagemap does not escape a map file's text.", ""},
		{"mod_md, when renewing a certificate, mishandles a challenge.", ""},
		{"mod_sed reads past a buffer when it filters a request body.", ""},
		{"mod_md and mod_ssl mishandle a renewed certificate.", ""},
		{"mod_ssl and mod_md mishandle a renewed certificate.", ""},
		{"mod_proxy with mod_proxy_wstunnel forwards an upgrade request to the wrong backend.", ""},
		{"A fault in modules/filters/mod_sed.c, reached through mod_rewrite, reads past a buffer.", ""},
		// The core is named: no scope.
		{"Faulty input validation in the core of the server lets a backend split responses.", ""},
		{"mod_proxy lets a remote client cause the server to dump core.", ""},
		{"A fault in the core and mod_rewrite maps a URL to the wrong file.", ""},
		// A module the project's index does not list.
		{"A flaw was found in the mod_example_thirdparty module for the server.", ""},
		{"mod_jk before 1.2.50 exposes a status page.", ""},
		// The benchmarking program's two-letter name is not in the table:
		// as a label, as a file name or as a word it gives no scope and
		// withholds none.
		{"A fault in section ab of the request parser ends a worker.", ""},
		{"Buffer overflows in the benchmark support program (ab.c) allow a malicious web server to crash it.", ""},
		{"ab crashes while testing mod_ssl.", "module:mod_ssl"},
		// A module's name is a made-up word: as a file name it still places
		// the fault in the module.
		{"mod_dav.c in the server does not check whether a URI is enabled.", "module:mod_dav"},
		{"A fault in modules/ssl/mod_ssl.c reads past a buffer.", "module:mod_ssl"},
		// Nothing named.
		{"The server 2.4.49 maps a crafted path outside the document root.", ""},
		{"HTTP/2 stream handling in the server allows a denial of service.", ""},
	}
	for _, c := range cases {
		if got := product.Scope(c.description); got != c.want {
			t.Errorf("Scope(%q) = %q, want %q", c.description, got, c.want)
		}
	}
}

// TestScopeOfNginxDescriptions checks the scope read from descriptions that
// name modules of nginx: one a build must ask for gives a scope, and one
// that is built unless switched off withholds it.
func TestScopeOfNginxDescriptions(t *testing.T) {
	product := builtInRow(t, idNginx)
	cases := []struct {
		description, want string
	}{
		// A module that is not built by default.
		{"The server has a fault in the ngx_http_mp4_module module that over-reads memory.", "module:ngx_http_mp4_module"},
		{"A fault in the ngx_http_mp4_module, which might allow an over-read.", "module:ngx_http_mp4_module"},
		{"When built with the ngx_stream_ssl_preread_module module, a crafted greeting ends a worker.", "module:ngx_stream_ssl_preread_module"},
		{"The ngx_http_dav_module and ngx_http_slice_module modules mishandle a range.", "module:ngx_http_dav_module,ngx_http_slice_module"},
		// A module every build has unless it was switched off, alone and
		// beside one that is not built by default.
		{"The server has a fault in the ngx_http_rewrite_module module.", ""},
		{"The server has a fault in the ngx_http_core_module module.", ""},
		{"A fault in the ngx_http_scgi_module and ngx_http_uwsgi_module modules allocates too much memory.", ""},
		{"The ngx_http_rewrite_module and ngx_http_mp4_module modules mishandle a crafted request.", ""},
		// A module the table does not list, and a name cut short.
		{"The server has a fault in the ngx_http_proxy_v2_module module.", ""},
		{"A fault in ngx_http_mp4_mod ends a worker.", ""},
		// Nothing named.
		{"When the server is configured as a mail proxy, undisclosed traffic ends a worker.", ""},
	}
	for _, c := range cases {
		if got := product.Scope(c.description); got != c.want {
			t.Errorf("Scope(%q) = %q, want %q", c.description, got, c.want)
		}
	}
}

// TestScopeIgnoresLooseUsesOfAClientName checks that a client program's
// name gives the scope only where the description uses it as a program: not
// inside a path, a file name or an address, and not in a phrase about the
// protocol in general. Each of these read as client-side before, and each
// is a fault of the server or of no named part.
func TestScopeIgnoresLooseUsesOfAClientName(t *testing.T) {
	product := builtInRow(t, idOpenSSH)
	loose := []string{
		"The suite does not check the keys in ~/.ssh/authorized_keys when a second file is named.",
		"A remote user can bypass a directive by changing the .ssh/rc session file.",
		"A crafted ssh:// address makes the server run a command.",
		"A fault reachable over an ssh connection lets a remote user end other sessions.",
		"The server mishandles scp requests that name a long path.",
		"A local user can run commands by providing them to the ssh daemon.",
		"The process_put function in sftp.c in the suite uses too much memory.",
		"A remote user can read a file uploaded via scp by another user.",
		"A fault in usr.bin/ssh/key.c leaves a field unset.",
		"The --ssh option of the helper is passed on unchecked.",
		"An attacker who controls sftp traffic can stall the server.",
	}
	for _, description := range loose {
		if got := product.Scope(description); got != "" {
			t.Errorf("Scope(%q) = %q, want none: the name is not used as a program here", description, got)
		}
	}
	named := []string{
		"ssh(1) in the suite trusts a host key it has not seen.",
		`The "scp" program follows a link it was told not to.`,
		"A file is written by scp. It may keep the wrong mode.",
		"In the suite before 10.3, the scp client accepts a second name; the legacy scp protocol is needed.",
		"ssh in the suite reads ~/.ssh/config twice.",
	}
	for _, description := range named {
		if got := product.Scope(description); got != "client" {
			t.Errorf("Scope(%q) = %q, want client: the program is named as a program", description, got)
		}
	}
}

// TestALooseUseStillWithholdsTheOtherScope checks the safe direction: a
// client program's name inside an address gives no client scope, and it
// still keeps the description from being read as a module's alone; a
// module's name anywhere keeps it from being read as client-side.
func TestALooseUseStillWithholdsTheOtherScope(t *testing.T) {
	table, err := Parse([]byte(validTable))
	if err != nil {
		t.Fatal(err)
	}
	product, _ := table.Product(idExample)
	cases := []struct{ description, want string }{
		{"example before 2.0 trusts any host.", "client"},
		{"example before 2.0 trusts any host named in modules/mod_one.conf.", ""},
		{"mod_one before 2.0 reads past a buffer.", "module:mod_one"},
		{"mod_one before 2.0 reads past a buffer when asked over example://host.", ""},
	}
	for _, c := range cases {
		if got := product.Scope(c.description); got != c.want {
			t.Errorf("Scope(%q) = %q, want %q", c.description, got, c.want)
		}
	}
}

// TestAModuleOfUnstatedDefaultWithholdsEveryScope checks the kind of entry
// for a module whose project says neither that it is loaded by default nor
// that it is left out. The table claims nothing of it: named alone it gives
// no scope, as a name the table does not know gives none; named beside an
// optional module or a client program it withholds their scope, so the
// match stays in the main list. A name the table does not know, in the same
// places, withholds nothing, which is what tells the two apart.
func TestAModuleOfUnstatedDefaultWithholdsEveryScope(t *testing.T) {
	table, err := Parse([]byte(validTable))
	if err != nil {
		t.Fatal(err)
	}
	product, _ := table.Product(idExample)
	if got := product.kindOf["mod_trial"]; got != kindUnstated {
		t.Fatalf("mod_trial is filed under %q, want %q", got, kindUnstated)
	}
	cases := []struct{ description, want string }{
		{"mod_trial before 2.0 reads past a buffer.", ""},
		{"mod_one before 2.0 reads past a buffer.", "module:mod_one"},
		{"mod_one and mod_trial before 2.0 read past a buffer.", ""},
		{"mod_trial, when used with mod_one and mod_two, reads past a buffer.", ""},
		{"A fault in modules/mod_trial.c is reached through mod_two.", ""},
		{"example before 2.0 trusts any host.", "client"},
		{"example before 2.0 trusts a host that mod_trial named.", ""},
		// A name the table does not know changes nothing.
		{"mod_one and mod_unknown before 2.0 read past a buffer.", "module:mod_one"},
		{"example before 2.0 trusts a host that mod_unknown named.", "client"},
	}
	for _, c := range cases {
		if got := product.Scope(c.description); got != c.want {
			t.Errorf("Scope(%q) = %q, want %q", c.description, got, c.want)
		}
	}
}

// TestMentions checks how a description is cut into words and what is said
// of each: whether it stands on its own, and whether it is part of a phrase
// about the protocol in general.
func TestMentions(t *testing.T) {
	cases := []struct {
		text string
		want []mention
	}{
		{"scp.c in the scp client", []mention{{"scp", false, false}, {"c", false, false}, {"in", true, false},
			{"the", true, false}, {"scp", true, false}, {"client", true, false}}},
		{"ssh-agent, sftp-server and mod_proxy_http2.", []mention{{"ssh-agent", true, false}, {"sftp-server", true, false},
			{"and", true, false}, {"mod_proxy_http2", true, false}}},
		{"~/.ssh/rc", []mention{{"ssh", false, false}, {"rc", false, false}}},
		{"ssh://host", []mention{{"ssh", false, false}, {"host", false, false}}},
		{"an ssh connection", []mention{{"an", true, false}, {"ssh", true, true}, {"connection", true, false}}},
		{"sent via scp", []mention{{"sent", true, false}, {"via", true, false}, {"scp", true, true}}},
		{"ssh. Connection", []mention{{"ssh", true, false}, {"Connection", true, false}}},
		{"--ssh -", []mention{{"ssh", false, false}}},
		{"(ssh)'s", []mention{{"ssh", true, false}, {"s", true, false}}},
		{"café ssh", []mention{{"caf", false, false}, {"ssh", true, false}}},
		{"", []mention{}},
	}
	for _, c := range cases {
		if got := mentions(c.text); !slices.Equal(got, c.want) {
			t.Errorf("mentions(%q) = %+v, want %+v", c.text, got, c.want)
		}
	}
}
