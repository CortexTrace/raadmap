package scan

import (
	"strings"

	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/probe/httpmsg"
	"github.com/cortextrace/raadmap/internal/probe/safetext"
)

// Bounds on the values reported from a web server's headers.
const (
	// maxHeaderRunes bounds one reported header value. A content security
	// policy can run to thousands of characters; the start says enough.
	maxHeaderRunes = 200
	// headerValueSeparator joins the values of a header sent more than
	// once, as RFC 9110 s5.3 combines them.
	headerValueSeparator = ", "
)

// Header names read into their own HTTPInfo fields.
const (
	headerServer      = "Server"
	headerPoweredBy   = "X-Powered-By"
	headerContentType = "Content-Type"
	headerLocation    = "Location"
	headerSetCookie   = "Set-Cookie"
)

// reportedHeaders are the further response headers copied into
// HTTPInfo.Headers when a server sends them. They are the headers that say
// how the server protects its users or what stands behind it:
//
//   - the browser security policies: Strict-Transport-Security (RFC 6797),
//     Content-Security-Policy and its report-only form (W3C CSP),
//     X-Frame-Options (RFC 7034), X-Content-Type-Options and the
//     Cross-Origin-* and Access-Control-Allow-Origin fields (the WHATWG
//     Fetch and HTML standards), Referrer-Policy and Permissions-Policy
//     (W3C), with the older Feature-Policy and X-XSS-Protection that
//     servers still send;
//   - the authentication a server asks for: WWW-Authenticate and
//     Proxy-Authenticate (RFC 9110 s11.6);
//   - what the answer passed through or was built with: Via (RFC 9110
//     s7.6.3), Alt-Svc (RFC 7838, which also advertises HTTP/3),
//     X-Generator, X-AspNet-Version and X-AspNetMvc-Version.
var reportedHeaders = []string{
	"Strict-Transport-Security", "Content-Security-Policy", "Content-Security-Policy-Report-Only",
	"X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy", "Feature-Policy",
	"Cross-Origin-Opener-Policy", "Cross-Origin-Embedder-Policy", "Cross-Origin-Resource-Policy",
	"Access-Control-Allow-Origin", "X-XSS-Protection",
	"WWW-Authenticate", "Proxy-Authenticate",
	"Via", "Alt-Svc", "X-Generator", "X-AspNet-Version", "X-AspNetMvc-Version",
}

// cleanValue bounds one header value and folds its white space, keeping
// every other character as the server sent it (safetext.Field), for the
// output formats to escape.
func cleanValue(value string, maxRunes int) string {
	return safetext.Field(value, maxRunes)
}

// httpInfo describes a web port from its answer to GET /.
func httpInfo(root httpmsg.Answer) *output.HTTPInfo {
	info := &output.HTTPInfo{
		Status:      root.Status,
		Title:       root.Title(),
		Server:      cleanValue(root.Header(headerServer), maxHeaderRunes),
		PoweredBy:   cleanValue(root.Header(headerPoweredBy), maxHeaderRunes),
		ContentType: cleanValue(root.Header(headerContentType), maxHeaderRunes),
		Generator:   root.Generator(),
		Location:    cleanValue(root.Header(headerLocation), maxHeaderRunes),
	}
	for _, name := range reportedHeaders {
		values := root.HeaderValues(name)
		if len(values) == 0 {
			continue
		}
		setHeader(info, name, cleanValue(strings.Join(values, headerValueSeparator), maxHeaderRunes))
	}
	// Cookie values may be session secrets, so only the names and the
	// security attributes are reported.
	setHeader(info, headerSetCookie, cleanValue(root.CookieSummary(), maxHeaderRunes))
	return info
}

// setHeader records one reported header, skipping an empty value.
func setHeader(info *output.HTTPInfo, name, value string) {
	if value == "" {
		return
	}
	if info.Headers == nil {
		info.Headers = make(map[string]string)
	}
	info.Headers[name] = value
}

// addLandingPage fills the title and the generator from the page GET /
// redirected to, when the redirect answer itself carried none.
func addLandingPage(info *output.HTTPInfo, data []byte) {
	landing, ok := httpmsg.Parse(data)
	if !ok {
		return
	}
	if info.Title == "" {
		info.Title = landing.Title()
	}
	if info.Generator == "" {
		info.Generator = landing.Generator()
	}
}

// addMethods fills the methods the server allows from its answer to
// OPTIONS. An answer that is not HTTP, or names no methods, adds nothing.
func addMethods(info *output.HTTPInfo, data []byte) {
	if answer, ok := httpmsg.Parse(data); ok {
		info.Methods = answer.Methods()
	}
}
