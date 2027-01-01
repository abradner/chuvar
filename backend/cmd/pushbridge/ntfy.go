package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/abradner/chuvar/backend/internal/noredirect"
)

// ntfyNotifier posts to an ntfy (https://ntfy.sh, or a self-hosted instance —
// NTFY_URL) topic. ntfy's publish API is deliberately simple: an HTTP request
// whose body is the message text, with metadata (title, click-through link,
// priority) as headers — no client library needed for something this small.
type ntfyNotifier struct {
	baseURL string
	topic   string
	http    *http.Client
}

// notify posts one message. title and link are optional (empty means omit that
// header); ntfy handles a missing Title by falling back to the topic name and a
// missing Click by just not making the notification tappable.
func (n *ntfyNotifier) notify(ctx context.Context, title, message, link string) error {
	// Without a doubled slash, which a server may answer with a redirect.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(n.baseURL, "/")+"/"+n.topic, strings.NewReader(message))
	if err != nil {
		return errors.New("pushbridge: NTFY_URL and NTFY_TOPIC do not make a valid address (not shown: whoever knows the topic can read it)")
	}
	if title != "" {
		// Go's net/http already refuses to send a header value containing a raw
		// CR/LF (no injection risk), but it does so by failing the whole
		// request — which here means silently dropping the notification via
		// the logged error path in main.go. Staged-diff content and grant
		// justifications are agent-supplied free text (mcptools bounds their
		// length, not their character set) and end up in this Title header, so
		// stripping newlines here is what keeps a routine multi-line fact from
		// quietly failing to notify at all.
		req.Header.Set("Title", sanitizeHeader(title))
	}
	if link != "" {
		req.Header.Set("Click", sanitizeHeader(link))
	}

	// The text and the topic are for the server in NTFY_URL, and not for another
	// one that it names.
	resp, err := noredirect.Client(n.http).Do(req)
	if err != nil {
		// Without the address, which ends in the topic.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		if strings.Contains(err.Error(), n.topic) { // from an answer that isn't HTTP
			return errors.New("pushbridge: posting to the server in NTFY_URL failed (not shown why: that names the topic)")
		}
		return fmt.Errorf("pushbridge: posting to the server in NTFY_URL: %w", err)
	}
	defer resp.Body.Close()
	if noredirect.Refused(resp) {
		return fmt.Errorf("pushbridge: ntfy responded with status %d: this is a redirect, which is not followed. "+
			"Set NTFY_URL to the address that ntfy itself answers on", resp.StatusCode)
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("pushbridge: ntfy responded with status %d", resp.StatusCode)
	}
	return nil
}

func sanitizeHeader(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' {
			return ' '
		}
		return r
	}, s)
}
