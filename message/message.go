// Package message formats CVE events and posts them to Slack
package message

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/slack-go/slack"
	"github.com/slack-go/slack/slackutilsx"

	"github.com/akerl/cvebot/nvd"
)

const (
	cveURL               = "https://nvd.nist.gov/vuln/detail/"
	maxDescriptionLength = 300
)

// Format renders an event as Slack mrkdwn
func Format(change nvd.Change) string {
	text := fmt.Sprintf("<%s%s|%s> %s",
		cveURL, change.CVE, change.CVE,
		slackutilsx.EscapeMessage(change.EventName))
	if summary := summarize(change.Details); summary != "" {
		text += ": " + slackutilsx.EscapeMessage(summary)
	}
	for _, d := range change.Details {
		if d.Type == "Description" && d.NewValue != "" {
			description := shorten(string(d.NewValue))
			text += "\n>" + slackutilsx.EscapeMessage(description)
			break
		}
	}
	return text
}

// summarize lists the kinds of modification made, such as
// "Added Reference (x2), Removed CWE"
func summarize(details []nvd.Detail) string {
	var kinds []string
	counts := map[string]int{}
	for _, d := range details {
		kind := d.Action + " " + d.Type
		if counts[kind] == 0 {
			kinds = append(kinds, kind)
		}
		counts[kind]++
	}
	for i, kind := range kinds {
		if counts[kind] > 1 {
			kinds[i] = fmt.Sprintf("%s (x%d)", kind, counts[kind])
		}
	}
	return strings.Join(kinds, ", ")
}

// shorten collapses whitespace, so that the text fits a one-line quote, and
// limits length
func shorten(s string) string {
	runes := []rune(strings.Join(strings.Fields(s), " "))
	if len(runes) <= maxDescriptionLength {
		return string(runes)
	}
	return string(runes[:maxDescriptionLength]) + "…"
}

// Client posts messages to a Slack channel
type Client struct {
	// Logf, if set, is called when Slack rate limits a post
	Logf func(format string, args ...any)

	slack   *slack.Client
	channel string
}

// NewClient creates a Client for the given channel
func NewClient(token, channel string, options ...slack.Option) *Client {
	return &Client{slack: slack.New(token, options...), channel: channel}
}

// Post sends a message, waiting as long as Slack asks when rate limited
func (c *Client) Post(ctx context.Context, text string) error {
	for {
		_, _, err := c.slack.PostMessageContext(
			ctx,
			c.channel,
			slack.MsgOptionText(text, false),
			slack.MsgOptionDisableLinkUnfurl(),
		)
		var limited *slack.RateLimitedError
		if !errors.As(err, &limited) {
			return err
		}
		if c.Logf != nil {
			c.Logf("rate limited by Slack, waiting %s", limited.RetryAfter)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(limited.RetryAfter):
		}
	}
}
