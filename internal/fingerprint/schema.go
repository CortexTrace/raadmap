// Package fingerprint loads RaadMap's fingerprint database, checks every
// entry against the schema and the clean-room source rules, and matches
// probe answers against it.
package fingerprint

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/cortextrace/raadmap/internal/probe/safetext"
)

// Source kinds a fingerprint may cite. See CONTRIBUTING.md, "The clean-room
// rule".
const (
	KindObserved   = "observed"
	KindRFC        = "rfc"
	KindVendorDocs = "vendor-docs"
	KindThirdParty = "third-party"
)

// digestMarker is the separator every observed image reference must carry,
// so an observation is tied to an exact image build.
const digestMarker = "@sha256:"

// File is one YAML file in db/: a service family and its fingerprints.
type File struct {
	// Family names the service family, for example "redis".
	Family string `yaml:"family"`
	// Observed lists the builds the family's observed entries came from.
	Observed []Observation `yaml:"observed"`
	// Fingerprints are the entries.
	Fingerprints []Entry `yaml:"fingerprints"`
}

// Observation records one build RaadMap's collector was run against.
type Observation struct {
	// Image is "repository:tag@sha256:...".
	Image string `yaml:"image"`
	// Version is what the product reported about itself.
	Version string `yaml:"version"`
	// Date is the observation date, YYYY-MM-DD.
	Date string `yaml:"date"`
	// Notes records how the service was configured.
	Notes string `yaml:"notes,omitempty"`
}

// Entry is one fingerprint.
type Entry struct {
	// ID is unique across the whole database.
	ID string `yaml:"id"`
	// Service is the protocol name reported, for example "http".
	Service string `yaml:"service"`
	// Probe is the probe whose answer this entry matches.
	Probe string `yaml:"probe"`
	// Match is a Go (RE2) regular expression applied to the raw answer.
	Match string `yaml:"match"`
	// Product is the product name; may reference capture groups ($1, ${name}).
	Product string `yaml:"product"`
	// Version is a capture-group template giving the version, or empty.
	Version string `yaml:"version"`
	// OS is the operating system the service states, if any.
	OS string `yaml:"os,omitempty"`
	// Generic marks a protocol-level entry used only when no specific entry
	// matches any probe answer.
	Generic bool `yaml:"generic,omitempty"`
	// Part selects what Match is applied to. Empty means the whole answer.
	// For an HTTP answer it may be PartTitle, PartGenerator or
	// "header:<Name>"; see the Part constants.
	Part string `yaml:"part,omitempty"`
	// Layer is empty for an entry that names the server software, or
	// LayerApplication for one that names the application the server
	// carries. See LayerApplication.
	Layer string `yaml:"layer,omitempty"`
	// Details are further patterns that each add one short statement to
	// the identification, for example the authentication method a
	// database asks for.
	Details []Detail `yaml:"details,omitempty"`
	// Honeypot names the honeypot program whose default answer the entry
	// matches. An entry with Honeypot set is a signature, not an
	// identification: it is never reported as the service's product, and
	// is read only by the honeypot assessment (DB.Signatures), with
	// Weight, between 0 and 1, the weight one match lends to the
	// assessment that the host is a honeypot.
	Honeypot string  `yaml:"honeypot,omitempty"`
	Weight   float64 `yaml:"weight,omitempty"`
	// Source records where the knowledge came from.
	Source Source `yaml:"source"`

	re *regexp.Regexp
	// headerName is the field name of a "header:<Name>" part.
	headerName string
}

// Parts of an HTTP answer an entry's Match may be applied to instead of
// the whole answer. A part is read with package httpmsg, which decodes it
// the way a report shows it, so an entry matches what the operator sees.
const (
	// PartTitle is the text of the page's title element.
	PartTitle = "title"
	// PartGenerator is the content of the page's generator meta element.
	PartGenerator = "generator"
	// PartHeaderPrefix starts a part that names one response header, for
	// example "header:X-Jenkins". Match is tried on each value of it.
	PartHeaderPrefix = "header:"
)

// LayerApplication marks an entry that names an application (a wiki, a
// shop, an administration panel) rather than the web server that carries
// it. One answer can name both: the server in its Server header and the
// application in its page title. When it does, the application is
// reported as the product and the server is kept beside it as the front
// server.
const LayerApplication = "application"

// httpProbePrefix starts the ID of every probe that speaks HTTP; only
// their answers have parts.
const httpProbePrefix = "http-"

// ProbeErrorPage is a probe name an entry may use although no request
// carries it. An entry written for it is tried on the answer to every
// HTTP probe whose status is an error (4xx or 5xx): the page a server
// writes itself when it has nothing at the path asked for. Such a page
// often names the server software or the framework even when every header
// is silent, and it reads the same whichever path drew it, so one entry
// covers GET /, each HTTP follow-up and OPTIONS alike.
const ProbeErrorPage = "http-error-page"

// ProbeJARM is the name an entry uses to be matched against the JARM
// fingerprint of a TLS server: 62 characters that sum up how the server
// answered ten crafted TLS client hellos (internal/jarm). No single request
// carries it; the scanner records the fingerprint under this name.
const ProbeJARM = "tls-jarm"

// recordedOnly reports whether probeID names something the scanner records
// rather than a request it sends: the error page, the certificate and the
// JARM fingerprint of a TLS server.
func recordedOnly(probeID string) bool {
	return probeID == ProbeErrorPage || probeID == ProbeCertificate || probeID == ProbeJARM
}

// Bounds on an entry's details.
const (
	// maxDetails is how many details one entry may carry.
	maxDetails = 8
	// maxHeaderNameBytes bounds the header name of a "header:<Name>" part.
	maxHeaderNameBytes = 64
)

// Detail is one further pattern of an entry. When Match is found in the
// whole answer, Text (a template over Match's capture groups) is added to
// the identification's extra information; when it is not found, Otherwise
// is added instead, if the detail has one.
type Detail struct {
	// Match is a Go (RE2) regular expression applied to the whole answer.
	Match string `yaml:"match"`
	// Text is what to report; it may reference Match's capture groups.
	Text string `yaml:"text"`
	// Otherwise is what to report when Match is not found, for a fact
	// that an answer states by leaving something out (a server that asks
	// for no sign-in says so by not asking). It is literal text: there is
	// no match for it to take a capture group from.
	Otherwise string `yaml:"otherwise,omitempty"`
	// OnPart applies Match to the part of the answer the entry matched
	// (see Entry.Part) instead of the whole answer, so that a detail can
	// read the same field the entry was written for. It needs an entry
	// with a part.
	OnPart bool `yaml:"on_part,omitempty"`

	re *regexp.Regexp
}

// Source is the provenance of an entry.
type Source struct {
	// Kind is one of observed, rfc, vendor-docs or third-party.
	Kind string `yaml:"kind"`
	// Image is "repository:tag@sha256:..." for observed entries.
	Image string `yaml:"image,omitempty"`
	// RFC is the RFC number for rfc entries.
	RFC int `yaml:"rfc,omitempty"`
	// URL is the document for vendor-docs entries.
	URL string `yaml:"url,omitempty"`
	// Entry names the THIRD_PARTY.md entry for third-party entries.
	Entry string `yaml:"entry,omitempty"`
	// Detail is free text: section numbers, observation notes.
	Detail string `yaml:"detail,omitempty"`
}

// templateRef finds $1, ${1} and ${name} references in a template.
var templateRef = regexp.MustCompile(`\$(\d+|\{[A-Za-z0-9_]+\})`)

// Validate checks one entry: required fields, a compiling regex, template
// references to groups that exist, a known probe and a valid source.
func (e *Entry) Validate(knownProbes []string) error {
	var errs []error
	for field, value := range map[string]string{"id": e.ID, "service": e.Service, "probe": e.Probe, "match": e.Match, "product": e.Product} {
		if strings.TrimSpace(value) == "" {
			errs = append(errs, fmt.Errorf("missing %s", field))
		}
	}
	if e.Probe != "" && !recordedOnly(e.Probe) && !slices.Contains(knownProbes, e.Probe) {
		errs = append(errs, fmt.Errorf("unknown probe %q", e.Probe))
	}
	re, err := regexp.Compile(e.Match)
	if err != nil {
		errs = append(errs, fmt.Errorf("match does not compile: %w", err))
	} else {
		e.re = re
		for _, tpl := range []string{e.Product, e.Version, e.OS} {
			if err := checkTemplate(re, tpl); err != nil {
				errs = append(errs, err)
			}
		}
	}
	errs = append(errs, e.validatePartAndLayer()...)
	switch {
	case e.Honeypot == "" && e.Weight != 0:
		errs = append(errs, errors.New("weight is for a honeypot signature, which names its honeypot"))
	case e.Honeypot != "" && (e.Weight <= 0 || e.Weight > 1):
		errs = append(errs, fmt.Errorf("a honeypot signature needs a weight above 0 and at most 1, not %v", e.Weight))
	}
	errs = append(errs, e.validateDetails()...)
	if err := e.Source.Validate(); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return fmt.Errorf("fingerprint %q: %w", e.ID, errors.Join(errs...))
	}
	return nil
}

// validatePartAndLayer checks the part an entry matches on and its layer.
func (e *Entry) validatePartAndLayer() []error {
	var errs []error
	field, isField := fieldParts[e.Part]
	switch {
	case e.Part == "":
	case isField:
		if !slices.Contains(field.probes, e.Probe) {
			errs = append(errs, fmt.Errorf("part %q is read only from the answers to %s, not %q", e.Part, strings.Join(field.probes, ", "), e.Probe))
		}
	case !speaksHTTPFormat(e.Probe):
		errs = append(errs, fmt.Errorf("part %q needs an HTTP probe, not %q", e.Part, e.Probe))
	case e.Part == PartTitle, e.Part == PartGenerator:
	case strings.HasPrefix(e.Part, PartHeaderPrefix):
		e.headerName = strings.TrimPrefix(e.Part, PartHeaderPrefix)
		if !safetext.Token(e.headerName, maxHeaderNameBytes, ":") {
			errs = append(errs, fmt.Errorf("part %q does not name a header", e.Part))
		}
	default:
		errs = append(errs, fmt.Errorf("unknown part %q (want %s, %s or %s<Name>)", e.Part, PartTitle, PartGenerator, PartHeaderPrefix))
	}
	if e.Layer != "" && e.Layer != LayerApplication {
		errs = append(errs, fmt.Errorf("unknown layer %q (want %s or nothing)", e.Layer, LayerApplication))
	}
	if e.Layer == LayerApplication && e.Generic {
		errs = append(errs, errors.New("an application entry cannot be generic"))
	}
	return errs
}

// validateDetails compiles every detail and checks its template.
func (e *Entry) validateDetails() []error {
	var errs []error
	if len(e.Details) > maxDetails {
		errs = append(errs, fmt.Errorf("%d details, at most %d allowed", len(e.Details), maxDetails))
	}
	for i := range e.Details {
		d := &e.Details[i]
		if strings.TrimSpace(d.Text) == "" {
			errs = append(errs, fmt.Errorf("detail %d: missing text", i+1))
		}
		if utf8.RuneCountInString(d.Text) > maxFieldRunes || utf8.RuneCountInString(d.Otherwise) > maxFieldRunes {
			errs = append(errs, fmt.Errorf("detail %d: text is longer than the %d characters reported", i+1, maxFieldRunes))
		}
		if d.OnPart && e.Part == "" {
			errs = append(errs, fmt.Errorf("detail %d: on_part needs an entry with a part", i+1))
		}
		if templateRef.MatchString(d.Otherwise) {
			errs = append(errs, fmt.Errorf("detail %d: otherwise is literal text and cannot reference a capture group", i+1))
		}
		if d.Match == "" {
			errs = append(errs, fmt.Errorf("detail %d: missing match", i+1))
			continue
		}
		re, err := regexp.Compile(d.Match)
		if err != nil {
			errs = append(errs, fmt.Errorf("detail %d: match does not compile: %w", i+1, err))
			continue
		}
		d.re = re
		if err := checkTemplate(re, d.Text); err != nil {
			errs = append(errs, fmt.Errorf("detail %d: %w", i+1, err))
		}
	}
	return errs
}

// checkTemplate makes sure every group a template names exists in re.
func checkTemplate(re *regexp.Regexp, tpl string) error {
	for _, m := range templateRef.FindAllStringSubmatch(tpl, -1) {
		ref := strings.Trim(m[1], "{}")
		if n, ok := groupNumber(ref); ok {
			if n > re.NumSubexp() {
				return fmt.Errorf("template %q references group %d but the regex has %d", tpl, n, re.NumSubexp())
			}
			continue
		}
		if re.SubexpIndex(ref) < 0 {
			return fmt.Errorf("template %q references unknown group %q", tpl, ref)
		}
	}
	return nil
}

// groupNumber parses a numeric group reference.
func groupNumber(ref string) (int, bool) {
	n := 0
	for _, r := range ref {
		if r < '0' || r > '9' {
			return 0, false
		}
		n = n*10 + int(r-'0')
	}
	return n, ref != ""
}

// Validate applies the clean-room source rules.
func (s Source) Validate() error {
	switch s.Kind {
	case KindObserved:
		if !strings.Contains(s.Image, digestMarker) {
			return fmt.Errorf("observed source needs image as repository:tag%s<digest>, got %q", digestMarker, s.Image)
		}
	case KindRFC:
		if s.RFC <= 0 {
			return errors.New("rfc source needs a positive rfc number")
		}
	case KindVendorDocs:
		u, err := url.Parse(s.URL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("vendor-docs source needs an https url, got %q", s.URL)
		}
	case KindThirdParty:
		if strings.TrimSpace(s.Entry) == "" {
			return errors.New("third-party source needs the THIRD_PARTY.md entry name")
		}
	case "":
		return errors.New("missing source")
	default:
		return fmt.Errorf("unknown source kind %q", s.Kind)
	}
	return nil
}
