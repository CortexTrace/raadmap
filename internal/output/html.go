package output

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"html/template"
	"io"
	"sync"
)

// This file writes the HTML report: one page a person opens in a browser,
// reads, prints or hands to someone else. The page is one file and asks for
// nothing else: its style sheet and its few lines of script are inside it,
// it names no font, image or address to fetch, and a policy in its head
// forbids the browser to load or run anything that is not in the file. It
// therefore opens with no network and tells nobody that it was opened.
//
// Text a scanned service sent is hostile here as everywhere. Three things
// keep it from acting on a reader:
//
//   - the page is built from a view (htmlPage, in html_page.go) of plain
//     strings, each passed through Sanitise once, so no control character
//     and no character that hides or reorders text reaches the browser;
//   - the view is laid out by html/template, which escapes every value for
//     the place it is written to. No value of a scan is ever given one of
//     the template types that switch the escaping off;
//   - the policy allows the one style sheet and the one script of this
//     package, each by its hash, and nothing else. Markup that slipped
//     through the first two would still not run.
//
// The only links that leave the page are those of vulnerability
// identifiers, and each is built from an identifier that matches the
// published form of one (see recordPage in html_vuln.go).

// FormatHTML is the HTML report: a single page for a browser, with every
// detail the readable report prints at its fullest and the reason for each
// port's state. Like the readable report it leaves out the addresses that
// did not answer beyond its limit, and writes a certificate's dates as a
// person reads them.
const FormatHTML = "html"

// htmlAssets holds the page's template, style sheet and script. They are
// RaadMap's own text and hold nothing of a scan.
//
//go:embed html/report.gohtml html/report.css html/report.js
var htmlAssets embed.FS

// Where the three files are inside htmlAssets.
const (
	htmlTemplateFile = "html/report.gohtml"
	htmlStyleFile    = "html/report.css"
	htmlScriptFile   = "html/report.js"
)

// htmlParts is what every HTML report shares: the parsed template, the
// style sheet and the script as the page carries them, and the policy that
// allows those two and nothing else.
type htmlParts struct {
	// layout is the parsed template of the page.
	layout *template.Template
	// style and script are the text of the page's style and script
	// elements. Their types tell html/template to write them as they are,
	// which is right for them alone: they are files of this package.
	style  template.CSS
	script template.JS
	// policy is the content of the page's Content-Security-Policy.
	policy string
}

// loadHTMLParts reads and parses the embedded files once. A fault in any of
// them is a fault of the build, and is returned to every caller.
var loadHTMLParts = sync.OnceValues(func() (*htmlParts, error) {
	style, err := htmlAssets.ReadFile(htmlStyleFile)
	if err != nil {
		return nil, err
	}
	script, err := htmlAssets.ReadFile(htmlScriptFile)
	if err != nil {
		return nil, err
	}
	layout, err := template.ParseFS(htmlAssets, htmlTemplateFile)
	if err != nil {
		return nil, err
	}
	return &htmlParts{
		layout: layout,
		style:  template.CSS(style),
		script: template.JS(script),
		policy: contentPolicy(style, script),
	}, nil
})

// contentPolicy returns the policy of a page that carries this style sheet
// and this script: nothing may be loaded from anywhere, the page may not
// submit a form or change the address its links are resolved against, and
// the only style and script that apply are the two whose hashes it names.
// A style attribute, an event handler attribute and any other script
// element are refused by the browser, whoever wrote them.
func contentPolicy(style, script []byte) string {
	return "default-src 'none'; style-src " + policyHash(style) + "; script-src " + policyHash(script) +
		"; base-uri 'none'; form-action 'none'"
}

// policyHash returns the source expression that allows one inline element
// by the SHA-256 hash of its text, as a Content-Security-Policy writes it.
func policyHash(text []byte) string {
	sum := sha256.Sum256(text)
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

// writeHTML writes the HTML report of one scan. Of the options it takes
// only the limit on the addresses that did not answer and have nothing else
// to show; in everything else the page carries all a record holds, and it
// always says why each port is in its state. The page
// is laid out in full before any of it is written, so a fault never leaves
// half a page behind.
func writeHTML(w io.Writer, r Report, o TextOptions) error {
	parts, err := loadHTMLParts()
	if err != nil {
		return err
	}
	page := newHTMLPage(r, o)
	page.Style, page.Script, page.Policy = parts.style, parts.script, parts.policy
	var laidOut bytes.Buffer
	if err := parts.layout.Execute(&laidOut, page); err != nil {
		return err
	}
	_, err = w.Write(laidOut.Bytes())
	return err
}
