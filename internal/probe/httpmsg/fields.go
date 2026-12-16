package httpmsg

import (
	"strings"

	"github.com/cortextrace/raadmap/internal/probe/safetext"
)

// Limits for the lists read from header fields.
const (
	// MaxMethods is how many request methods are reported.
	MaxMethods = 16
	// maxMethodBytes bounds one method name.
	maxMethodBytes = 24
	// maxCookies is how many cookies are summarised.
	maxCookies = 8
	// maxCookieNameBytes bounds one cookie name.
	maxCookieNameBytes = 48
	// maxCookieAttributeBytes bounds one reported cookie attribute.
	maxCookieAttributeBytes = 24
)

// Header fields that state the methods a server allows.
const (
	// headerAllow lists the methods the target resource supports
	// (RFC 9110 s10.2.1).
	headerAllow = "Allow"
	// headerCORSMethods lists the methods allowed to scripts of another
	// origin (the Fetch standard, "CORS protocol").
	headerCORSMethods = "Access-Control-Allow-Methods"
)

// methodExcluded lists the visible characters a method name may not
// contain (the delimiters of RFC 9110 s5.6.2).
const methodExcluded = `"(),/:;<=>?@[\]{}`

// Methods returns the request methods the answer says the server allows:
// the Allow field, or, when the answer has none, the methods it allows to
// other origins. Names are kept as sent, without repeats, at most
// MaxMethods of them; anything that is not a valid method name is left out.
func (a Answer) Methods() []string {
	values := a.HeaderValues(headerAllow)
	if len(values) == 0 {
		values = a.HeaderValues(headerCORSMethods)
	}
	var out []string
	seen := make(map[string]bool)
	for _, value := range values {
		for _, name := range strings.Split(value, ",") {
			name = strings.TrimSpace(name)
			if len(out) >= MaxMethods {
				return out
			}
			if seen[name] || !safetext.Token(name, maxMethodBytes, methodExcluded) {
				continue
			}
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

// cookieAttributes are the Set-Cookie attributes worth reporting: the ones
// that decide whether a script or a plain-text request can read the cookie
// (RFC 6265 s4.1.2.5 and s4.1.2.6, and SameSite from RFC 6265bis).
var cookieAttributes = []string{"secure", "httponly", "samesite"}

// CookieSummary describes the cookies an answer sets without their values,
// which may be session secrets: each cookie's name followed by its
// security attributes, for example "sid (HttpOnly; SameSite=Lax), lang".
// At most maxCookies cookies are listed.
func (a Answer) CookieSummary() string {
	var parts []string
	for _, value := range a.HeaderValues("Set-Cookie") {
		if len(parts) >= maxCookies {
			break
		}
		if s := summariseCookie(value); s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, ", ")
}

// summariseCookie renders one Set-Cookie value as "name (attributes)".
func summariseCookie(value string) string {
	pieces := strings.Split(value, ";")
	name, _, _ := strings.Cut(pieces[0], "=")
	name = strings.TrimSpace(name)
	if !safetext.Token(name, maxCookieNameBytes, `"(),;=`) {
		return ""
	}
	var attrs []string
	for _, piece := range pieces[1:] {
		piece = strings.TrimSpace(piece)
		key, _, _ := strings.Cut(piece, "=")
		for _, want := range cookieAttributes {
			if strings.EqualFold(strings.TrimSpace(key), want) && safetext.Token(piece, maxCookieAttributeBytes, `"(),;`) {
				attrs = append(attrs, piece)
			}
		}
	}
	if len(attrs) == 0 {
		return name
	}
	return name + " (" + strings.Join(attrs, "; ") + ")"
}
