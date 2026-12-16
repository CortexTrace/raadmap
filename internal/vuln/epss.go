package vuln

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// Limits on the scores file.
const (
	// maxEPSSRows bounds how many rows are read (about 320,000 in 2026).
	maxEPSSRows = 5_000_000
	// maxEPSSLine bounds one line of the file.
	maxEPSSLine = 4096
)

// epssColumns are the columns the scores file must start with, as its
// publishers document them: the identifier, the probability and the
// percentile.
const epssColumns = "cve,epss"

// likelihoods is what an update keeps of the scores file: the published
// probability for each vulnerability the index holds. It is also the
// layout of the staged scores file.
type likelihoods struct {
	// Detail is the file's own statement of its model version and date.
	Detail string `json:"detail"`
	// Fetched is when the download finished.
	Fetched time.Time `json:"fetched"`
	// Rows is how many scores the file held in all.
	Rows int `json:"rows"`
	// Scores holds the probability, 0 to 1, by identifier.
	Scores map[string]float64 `json:"scores"`
}

// fetchLikelihoods downloads the daily scores file and keeps the scores of
// the vulnerabilities in wanted. The file is a gzip-compressed table whose
// first line may be a comment naming the model version and score date.
func (u *updater) fetchLikelihoods(ctx context.Context, wanted map[string]bool) (likelihoods, error) {
	var out likelihoods
	err := u.fetch.get(ctx, request{url: u.opts.Endpoints.EPSS, limit: maxEPSSCompressedBytes}, func(body io.Reader) error {
		unpacked, err := gzip.NewReader(body)
		if err != nil {
			return fmt.Errorf("the scores file is not gzip-compressed: %w", err)
		}
		defer unpacked.Close()
		out, err = parseLikelihoods(&boundedReader{reader: unpacked, remaining: maxEPSSBytes}, wanted)
		return err
	})
	if err != nil {
		return likelihoods{}, err
	}
	return out, nil
}

// parseLikelihoods reads the unpacked scores table.
func parseLikelihoods(r io.Reader, wanted map[string]bool) (likelihoods, error) {
	out := likelihoods{Scores: map[string]float64{}}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, maxEPSSLine), maxEPSSLine)
	headerSeen := false
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		switch {
		case line == "":
		case strings.HasPrefix(line, "#"):
			if out.Detail == "" {
				out.Detail = cleanText(strings.TrimPrefix(line, "#"), maxDetailLen)
			}
		case !headerSeen:
			if !strings.HasPrefix(strings.ToLower(line), epssColumns) {
				return likelihoods{}, fmt.Errorf("the scores file starts with %q, not the columns %q", cleanText(line, maxDetailLen), epssColumns)
			}
			headerSeen = true
		default:
			if out.Rows++; out.Rows > maxEPSSRows {
				return likelihoods{}, fmt.Errorf("the scores file has more than %d rows", maxEPSSRows)
			}
			if id, score, ok := parseScoreRow(line); ok && wanted[id] {
				out.Scores[id] = score
			}
		}
	}
	if err := scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return likelihoods{}, fmt.Errorf("the scores file has a line longer than %d bytes", maxEPSSLine)
		}
		return likelihoods{}, err
	}
	if !headerSeen || out.Rows == 0 {
		return likelihoods{}, errors.New("the scores file holds no scores")
	}
	return out, nil
}

// parseScoreRow reads one "identifier,probability,percentile" row. It
// reports false for a row that is malformed or whose probability is not
// between 0 and 1.
func parseScoreRow(line string) (string, float64, bool) {
	fields := strings.Split(line, ",")
	if len(fields) < 2 || !vulnerabilityID.MatchString(fields[0]) {
		return "", 0, false
	}
	score, err := strconv.ParseFloat(strings.TrimSpace(fields[1]), 64)
	if err != nil || score < 0 || score > 1 || score != score {
		return "", 0, false
	}
	return fields[0], score, true
}
