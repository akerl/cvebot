// Package nvd fetches CVE change history from the NVD API
package nvd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	defaultURL = "https://services.nvd.nist.gov/rest/json/cvehistory/2.0"
	// maxWindow stays just under the API's limit of 120 days per request
	maxWindow = 119 * 24 * time.Hour
	// defaultDelay between requests keeps within the unauthenticated limit of 5 per 30 seconds
	defaultDelay  = 6 * time.Second
	clientTimeout = 2 * time.Minute

	requestTimeFormat  = "2006-01-02T15:04:05.000Z"
	responseTimeFormat = "2006-01-02T15:04:05"
)

// Time is a timestamp as returned by NVD, which is in UTC but has no zone suffix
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

type response struct {
	ResultsPerPage int `json:"resultsPerPage"`
	TotalResults   int `json:"totalResults"`
	CVEChanges     []struct {
		Change Change `json:"change"`
	} `json:"cveChanges"`
}

// Client queries the NVD API
type Client struct {
	// APIKey is optional
	APIKey string

	url   string
	delay time.Duration
	http  *http.Client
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
func (c *Client) Changes(ctx context.Context, start, end time.Time) ([]Change, error) {
	var changes []Change
	seen := map[string]bool{}
	for first := true; start.Before(end); first = false {
		if !first {
			if err := c.wait(ctx); err != nil {
				return nil, err
			}
		}
		windowEnd := start.Add(maxWindow)
		if windowEnd.After(end) {
			windowEnd = end
		}
		window, err := c.window(ctx, start, windowEnd)
		if err != nil {
			return nil, err
		}
		for _, change := range window {
			if !seen[change.ID] {
				seen[change.ID] = true
				changes = append(changes, change)
			}
		}
		start = windowEnd //revive:disable-line modifies-parameter
	}
	sort.SliceStable(changes, func(i, j int) bool {
		return changes[i].Created.Before(changes[j].Created.Time)
	})
	return changes, nil
}

func (c *Client) window(ctx context.Context, start, end time.Time) ([]Change, error) {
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
		for _, item := range page.CVEChanges {
			changes = append(changes, item.Change)
		}
		if len(changes) >= page.TotalResults {
			return changes, nil
		}
		if len(page.CVEChanges) == 0 {
			return nil, fmt.Errorf(
				"nvd returned %d of %d results", len(changes), page.TotalResults)
		}
		if err := c.wait(ctx); err != nil {
			return nil, err
		}
	}
}

func (c *Client) get(ctx context.Context, params url.Values) (*response, error) {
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
		// NVD puts the error text in a "message" header and leaves the body empty
		return nil, fmt.Errorf("nvd request failed: %s: %s",
			resp.Status, resp.Header.Get("message"))
	}
	var page response
	if err := json.NewDecoder(resp.Body).Decode(&page); err != nil {
		return nil, fmt.Errorf("parsing nvd response: %w", err)
	}
	return &page, nil
}

func (c *Client) wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(c.delay):
		return nil
	}
}
