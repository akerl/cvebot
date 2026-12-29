package nvd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	// apiMaxRange is the longest range NVD accepts in one request
	apiMaxRange = 120 * 24 * time.Hour
	longRange   = 300 * 24 * time.Hour
	// longRangeRequests is how many windows longRange needs
	longRangeRequests = 3
)

func mustParse(t *testing.T, value string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func testClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	c := NewClient("key")
	c.url = server.URL
	c.delay = 0
	return c
}

func event(id, created string) string {
	return fmt.Sprintf(
		`{"change":{"cveChangeId":%q,"created":%q}}`, id, created)
}

func TestChangesPagesSortsAndDedupes(t *testing.T) {
	pages := map[string]string{
		"0": event("b", "2026-12-18T00:00:02.000") + "," +
			event("a", "2026-12-18T00:00:01.500"),
		"2": event("b", "2026-12-18T00:00:02.000") + "," +
			event("c", "2026-12-18T00:00:03.000"),
	}
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if got := q.Get("changeStartDate"); got != "2026-12-18T00:00:00.123Z" {
			t.Errorf("unexpected start date: %s", got)
		}
		if r.Header.Get("apiKey") != "key" {
			t.Error("api key not sent")
		}
		fmt.Fprintf(w, `{"totalResults":4,"cveChanges":[%s]}`,
			pages[q.Get("startIndex")])
	})

	start := mustParse(t, "2026-12-18T00:00:00.123Z")
	changes, err := c.Changes(context.Background(), start, start.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var ids string
	for _, change := range changes {
		ids += change.ID
	}
	if ids != "abc" {
		t.Errorf("got order %q, want abc", ids)
	}
}

func TestChangesSplitsLongRanges(t *testing.T) {
	requests := 0
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		requests++
		q := r.URL.Query()
		start, _ := time.Parse(time.RFC3339, q.Get("changeStartDate"))
		end, _ := time.Parse(time.RFC3339, q.Get("changeEndDate"))
		if end.Sub(start) > apiMaxRange {
			t.Errorf("range too long: %s", end.Sub(start))
		}
		fmt.Fprint(w, `{"totalResults":0,"cveChanges":[]}`)
	})
	start := mustParse(t, "2026-01-01T00:00:00Z")
	_, err := c.Changes(context.Background(), start, start.Add(longRange))
	if err != nil {
		t.Fatal(err)
	}
	if requests != longRangeRequests {
		t.Errorf("got %d requests, want %d", requests, longRangeRequests)
	}
}

func TestChangesReportsErrorMessage(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("message", "Invalid apiKey.")
		w.WriteHeader(http.StatusNotFound)
	})
	now := time.Now()
	_, err := c.Changes(context.Background(), now.Add(-time.Hour), now)
	if err == nil || !strings.Contains(err.Error(), "Invalid apiKey.") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestDetailAcceptsStructuredValues(t *testing.T) {
	var d Detail
	data := `{"action":"Changed","type":"SSVC",` +
		`"oldValue":"text","newValue":{"id":"CVE-1"}}`
	if err := json.Unmarshal([]byte(data), &d); err != nil {
		t.Fatal(err)
	}
	if d.OldValue != "text" || d.NewValue != `{"id":"CVE-1"}` {
		t.Errorf("unexpected values: %q %q", d.OldValue, d.NewValue)
	}
}
