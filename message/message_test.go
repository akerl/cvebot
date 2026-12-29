package message

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/slack-go/slack"

	"github.com/akerl/cvebot/nvd"
)

func testClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return NewClient("token", "C1", slack.OptionAPIURL(server.URL+"/"))
}

func TestPostRetriesWhenRateLimited(t *testing.T) {
	requests := 0
	c := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		requests++
		if requests == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		fmt.Fprint(w, `{"ok":true,"channel":"C1","ts":"1.1"}`)
	})
	if err := c.Post(context.Background(), "hello"); err != nil {
		t.Fatal(err)
	}
	if requests != 2 {
		t.Errorf("got %d requests, want 2", requests)
	}
}

func TestPostReturnsErrors(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"ok":false,"error":"channel_not_found"}`)
	})
	if err := c.Post(context.Background(), "hello"); err == nil {
		t.Error("expected an error")
	}
}

func TestFormat(t *testing.T) {
	got := Format(nvd.Change{
		CVE:       "CVE-2026-1",
		EventName: "New CVE Received",
		Details: []nvd.Detail{
			{
				Action:   "Added",
				Type:     "Description",
				NewValue: "bad\n\n<!channel> & co",
			},
			{Action: "Added", Type: "Reference"},
			{Action: "Added", Type: "Reference"},
		},
	})
	want := "<https://nvd.nist.gov/vuln/detail/CVE-2026-1|CVE-2026-1> " +
		"New CVE Received: Added Description, Added Reference (x2)\n" +
		">bad &lt;!channel&gt; &amp; co"
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}
