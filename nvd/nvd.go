// Package nvd fetches CVE change history from the NVD API
package nvd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	defaultURL = "https://services.nvd.nist.gov/rest/json/cvehistory/2.0"
	// maxWindow stays just under the API's limit of 120 days per request
	maxWindow = 119 * 24 * time.Hour
	// defaultDelay between requests keeps within the unauthenticated limit of
	// 5 per 30 seconds
	defaultDelay  = 6 * time.Second
	clientTimeout = 2 * time.Minute

	requestTimeFormat  = "2006-01-02T15:04:05.000Z"
	responseTimeFormat = "2006-01-02T15:04:05"
)

// Time is a timestamp as returned by NVD, which is in UTC but has no zone
// suffix
type Time struct {
	time.Time
}

// UnmarshalJSON parses an NVD timestamp
func (t *Time) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	parsed, err := time.Parse(responseTimeFormat, strings.TrimSuffix(s, "Z"))
	t.Time = parsed
	return err
}

// Value is the content of a Detail. NVD sends most as strings, but some types
// (such as SSVC) as objects, which are kept as raw JSON
type Value string

// UnmarshalJSON accepts any JSON value
func (v *Value) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		s = string(data)
	}
	*v = Value(s)
	return nil
}

// Detail describes a single modification within a Change
type Detail struct {
	Action   string `json:"action"`
	Type     string `json:"type"`
	OldValue Value  `json:"oldValue"`
	NewValue Value  `json:"newValue"`
}

// Change is a single CVE change event
type Change struct {
	ID        string   `json:"cveChangeId"`
	CVE       string   `json:"cveId"`
	EventName string   `json:"eventName"`
	Source    string   `json:"sourceIdentifier"`
	Created   Time     `json:"created"`
	Details   []Detail `json:"details"`
}

type item struct {
	Change Change `json:"change"`
}

type response struct {
	ResultsPerPage int    `json:"resultsPerPage"`
	TotalResults   int    `json:"totalResults"`
	CVEChanges     []item `json:"cveChanges"`
}

func (r *response) changes() []Change {
	changes := make([]Change, 0, len(r.CVEChanges))
	for _, i := range r.CVEChanges {
		changes = append(changes, i.Change)
	}
	return changes
}

// Client queries the NVD API. It is not safe for concurrent use
type Client struct {
	// APIKey is optional
	APIKey string

	url   string
	delay time.Duration
	http  *http.Client
	// last is when the previous request finished
	last time.Time
}

// NewClient creates a Client. The API key may be empty
func NewClient(apiKey string) *Client {
	return &Client{
		APIKey: apiKey,
		url:    defaultURL,
		delay:  defaultDelay,
		http:   &http.Client{Timeout: clientTimeout},
	}
}

// Changes returns all events between start and end, inclusive, oldest first.
// Events which NVD repeats in its results are only returned once
func (c *Client) Changes(
	ctx context.Context, start, end time.Time,
) ([]Change, error) {
	var changes []Change
	for from := start; from.Before(end); from = from.Add(maxWindow) {
		to := from.Add(maxWindow)
		if to.After(end) {
			to = end
		}
		window, err := c.window(ctx, from, to)
		if err != nil {
			return nil, err
		}
		changes = append(changes, window...)
	}
	return sortUnique(changes), nil
}

// sortUnique drops repeated events and sorts the rest oldest first
func sortUnique(changes []Change) []Change {
	var unique []Change
	seen := map[string]bool{}
	for _, change := range changes {
		if !seen[change.ID] {
			seen[change.ID] = true
			unique = append(unique, change)
		}
	}
	slices.SortStableFunc(unique, func(a, b Change) int {
		return a.Created.Compare(b.Created.Time)
	})
	return unique
}

func (c *Client) window(
	ctx context.Context, start, end time.Time,
) ([]Change, error) {
	params := url.Values{}
	params.Set("changeStartDate", start.UTC().Format(requestTimeFormat))
	params.Set("changeEndDate", end.UTC().Format(requestTimeFormat))

	var changes []Change
	for {
		params.Set("startIndex", strconv.Itoa(len(changes)))
		page, err := c.get(ctx, params)
		if err != nil {
			return nil, err
		}
		changes = append(changes, page.changes()...)
		if len(changes) >= page.TotalResults {
			return changes, nil
		}
		if len(page.CVEChanges) == 0 {
			return nil, fmt.Errorf("nvd returned %d of %d results",
				len(changes), page.TotalResults)
		}
	}
}

func (c *Client) get(
	ctx context.Context, params url.Values,
) (*response, error) {
	if err := c.wait(ctx); err != nil {
		return nil, err
	}
	defer func() { c.last = time.Now() }()

	req, err := http.NewRequestWithContext(
		ctx, http.MethodGet, c.url+"?"+params.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if c.APIKey != "" {
		req.Header.Set("apiKey", c.APIKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		// NVD puts the error text in a "message" header and leaves the body
		// empty
		return nil, fmt.Errorf("nvd request failed: %s: %s",
			resp.Status, resp.Header.Get("message"))
	}
	var page response
	if err := json.NewDecoder(resp.Body).Decode(&page); err != nil {
		return nil, fmt.Errorf("parsing nvd response: %w", err)
	}
	return &page, nil
}

// wait blocks until delay has passed since the previous request finished
func (c *Client) wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(time.Until(c.last.Add(c.delay))):
		return nil
	}
}
