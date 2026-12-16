package scan

import (
	"github.com/cortextrace/raadmap/internal/output"
	"github.com/cortextrace/raadmap/internal/probe"
)

// maxAnswers bounds how many probe answers a record of an unidentified
// service quotes. Each is itself bounded to output.EvidenceMaxBytes.
const maxAnswers = 20

// AddDetail copies into rec what the identification learnt beyond the
// service, product and version the scanner has already set: the extra
// information for the version column, the SSH and HTTP details, the front
// server's version, and, for a port nothing specific matched, every
// probe's answer and the service its number is registered for.
//
// Call it after rec.Service is set: the registered-service guess is given
// only for a service reported as unknown, so it is never mistaken for an
// identification.
func (r Identification) AddDetail(rec *output.Record) {
	rec.Info = r.Info
	rec.SSH = r.SSH
	rec.HTTP = r.HTTP
	if rec.Via != nil && r.Via != nil {
		rec.Via.Version = r.Via.Version
	}
	if r.Match == nil || r.Match.Generic {
		rec.Answers = r.answers()
	}
	if rec.Service == output.ServiceUnknown {
		rec.ServiceGuess = registeredGuess(r.Port)
	}
}

// registeredGuess names the service a TCP port is registered or documented
// for, or "" when the registry names none. It is the one source of every
// Record.ServiceGuess: for an open port nothing identified, for an open port
// nothing was asked of, and for a closed or filtered port. It is a guess
// from the port number alone and is always reported as one.
func registeredGuess(port int) string {
	reg, ok := probe.Registered(port)
	if !ok {
		return ""
	}
	return reg.Name
}

// answers quotes every non-empty probe answer, in the order received, up
// to maxAnswers. They let an operator, or the database's maintainers, see
// what an unidentified service said to each question.
func (r Identification) answers() []output.Evidence {
	var out []output.Evidence
	for _, resp := range r.Responses {
		if len(out) >= maxAnswers {
			break
		}
		if e := output.NewEvidence(resp.Probe, resp.TLS, resp.Data); e != nil {
			out = append(out, *e)
		}
	}
	return out
}
