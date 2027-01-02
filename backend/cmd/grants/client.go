package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// answerTimeout is longer than apiserver's own limit for a request (REQUEST_TIMEOUT, 10s unless it is set), so that an
// action that got no answer is not still going on there when its result is looked up. Tests shorten it.
var answerTimeout = 15 * time.Second

const (
	// maxAnswer is far above what a page of grants can take.
	maxAnswer = 8 << 20
	// maxLooks is how often the list may have changed before this gives up on it, and maxPages how long one look may take. There are
	// 50 grants on a page.
	maxLooks = 10
	maxPages = 2000
	// justOver is how far apiserver's clock may be from the one of Postgres. apiserver says which grants are active, but Postgres
	// decides which ones work.
	justOver = 5 * time.Minute
)

// grant is internal/api's grantView, which that package does not export.
// TestShapes_MatchTheAPI compares the two.
type grant struct {
	ID        string     `json:"id"`
	Subject   string     `json:"subject"`
	Scopes    []string   `json:"scopes"`
	Depth     string     `json:"depth"`
	Active    *bool      `json:"active"` // nil if the answer doesn't say
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`

	// The rest is judge's.
	state string
	// mayWork is also true if that is only possible. Such a grant is never reported as gone, and revoke -all takes it too.
	mayWork bool
}

const (
	active  = "active"
	expired = "expired"
	revoked = "revoked"
	unclear = "unclear" // the answer doesn't say, or contradicts itself
)

// judge sets the state of a grant that apiserver described at now, by its own clock.
func (g *grant) judge(now time.Time) {
	// A minute, since answers take time and their dates have no fractions.
	endsLater := g.ExpiresAt == nil || g.ExpiresAt.After(now.Add(time.Minute))
	endedBefore := g.ExpiresAt != nil && g.ExpiresAt.Before(now.Add(-time.Minute))
	switch {
	case g.Active == nil, *g.Active && (g.RevokedAt != nil || endedBefore), !*g.Active && g.RevokedAt == nil && endsLater:
		g.state = unclear
	case *g.Active:
		g.state = active
	case g.RevokedAt != nil:
		g.state = revoked
	default:
		g.state = expired
	}
	g.mayWork = g.state == active || g.state == unclear || g.state == expired && g.ExpiresAt.After(now.Add(-justOver))
}

type grantPage struct {
	Items      []grant `json:"items"`
	NextCursor *string `json:"next_cursor,omitempty"`
}

type renewal struct {
	TTLSeconds int `json:"ttl_seconds"`
}

// refusal is an answer from apiserver other than the one that means success.
type refusal struct {
	status int
	reason string
}

func (r *refusal) Error() string {
	if r.reason == "" {
		return fmt.Sprintf("apiserver answered with status %d", r.status)
	}
	return fmt.Sprintf("apiserver says: %s (status %d)", r.reason, r.status)
}

var errStopped = errors.New("stopped")

// credentialRefused reports whether the token or the code was turned down.
func credentialRefused(err error) bool {
	var r *refusal
	return errors.As(err, &r) && (r.status == http.StatusUnauthorized || r.status == http.StatusForbidden || r.status == http.StatusTooManyRequests)
}

// mayBeDone reports whether an action that ended in err may have been carried out all the same.
func mayBeDone(err error) bool {
	var r *refusal
	return !errors.As(err, &r) || r.status < 400 || r.status >= 500
}

// client has its own few lines of HTTP instead of using sseclient.Client: that one drops the reason that apiserver gives, and
// here the person has to know whether the code was wrong, already used, or never looked at.
type client struct {
	base  string
	token string
	http  *http.Client
}

func newClient(address, token string) (*client, error) {
	u, err := url.Parse(address)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("CHUVAR_API_BASE_URL has to look like http://127.0.0.1:8080 (the value is not shown, in case it is a secret)")
	}
	if u.Scheme == "http" && !thisMachine(u.Hostname()) {
		return nil, errors.New("CHUVAR_API_BASE_URL has to start with https:// unless apiserver runs on this machine, because plain http would show " +
			"the token and the code to everyone on the way. Use https, or an ssh tunnel and http://localhost (the value is not shown, in case it is a secret)")
	}
	// The token and the code go to this address only: not to one that it redirects to, and not to a proxy from the environment.
	direct := http.DefaultTransport.(*http.Transport).Clone()
	direct.Proxy = nil
	return &client{
		base:  u.Scheme + "://" + u.Host + strings.TrimRight(u.EscapedPath(), "/"),
		token: token,
		http: &http.Client{
			Transport:     direct,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func thisMachine(host string) bool {
	return strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback()
}

// do sends one request and reads the answer into answer, unless that is nil. Any status but want is a refusal.
func (c *client) do(ctx context.Context, method, path, code string, body, answer any, want int) (http.Header, error) {
	var sent io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		sent = bytes.NewReader(b)
	}
	limited, cancel := context.WithTimeout(ctx, answerTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(limited, method, c.base+path, sent)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if code != "" {
		req.Header.Set("X-Chuvar-TOTP-Code", code)
	}

	noAnswer := func(err error) error {
		var u *url.Error
		if errors.As(err, &u) {
			err = u.Err
		}
		switch {
		case ctx.Err() != nil:
			return errStopped
		case errors.Is(err, context.DeadlineExceeded):
			return fmt.Errorf("no answer from %s within %s", c.base, answerTimeout)
		default:
			return fmt.Errorf("no usable answer from %s: %w", c.base, err)
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, noAnswer(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return nil, noAnswer(err)
	}
	if resp.StatusCode != want {
		var problem struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &problem) // if something else answered, the status has to do
		return nil, &refusal{status: resp.StatusCode, reason: truncate(safe(problem.Error), 300)}
	}
	if answer != nil {
		if err := json.Unmarshal(raw, answer); err != nil {
			return nil, noAnswer(fmt.Errorf("that is not what apiserver sends: %w", err))
		}
	}
	return resp.Header, nil
}

// times are the two that belong to a list of grants, both by apiserver's clock. A long read puts them far apart.
type times struct {
	// covered is right before the last look at the list began. Every grant made until then is in it. One made later may not be.
	covered time.Time
	// now is from the last answer. The date of an answer has no fractions, so this can be up to a second behind, besides the time
	// that the answer took to arrive. Whoever compares it with the end of a grant has to allow for that.
	now time.Time
}

// grants returns every grant that subject has or had, newest first. With an error it returns what it could read.
//
// Pages come newest first, so a grant made in the meantime is on none of the pages that are still to come. It need not be on the
// first page either: they are ordered by when the transaction that made a grant began, and one that took long puts it further down.
// So this reads all pages again until nothing on them is new.
func (c *client) grants(ctx context.Context, subject string) ([]grant, times, error) {
	var found []grant
	at := map[string]int{} // where in found each id is
	when := times{covered: time.Now(), now: time.Now()}
	for look := range maxLooks {
		query := url.Values{"subject": {subject}}
		seen := map[string]bool{}
		isNew := false
		for {
			if len(seen) == maxPages {
				return found, when, fail(exitUnclear, "it has more than %d pages", maxPages)
			}
			var page grantPage
			asked := time.Now()
			header, err := c.do(ctx, http.MethodGet, "/api/grants?"+query.Encode(), "", nil, &page, http.StatusOK)
			if err != nil {
				return found, when, err
			}
			if when.now, err = http.ParseTime(header.Get("Date")); err != nil {
				when.now = time.Now()
			}
			if len(seen) == 0 {
				// The date is from the end of the answer. With a second less for the fraction that is cut off here, this is never later
				// than the real beginning, and less than two seconds earlier. Later would promise too much.
				when.covered = when.now.Add(-time.Since(asked).Truncate(time.Second) - time.Second)
			}
			if page.Items == nil {
				return found, when, fmt.Errorf("no usable answer from %s: it has no list of grants in it", c.base)
			}
			if len(page.Items) == 0 && page.NextCursor != nil {
				return found, when, fmt.Errorf("no usable answer from %s: it has an empty page that is not the last one", c.base)
			}
			for _, g := range page.Items {
				// Everything here may be revoked next.
				if g.ID == "" || g.Subject != subject {
					return found, when, fmt.Errorf("no usable answer from %s: it has a grant without an id or of another subject in it", c.base)
				}
				g.judge(when.now)
				if i, known := at[g.ID]; known {
					found[i] = g
					continue
				}
				isNew = true
				at[g.ID] = len(found)
				found = append(found, g)
			}
			if page.NextCursor == nil {
				break
			}
			if seen[*page.NextCursor] {
				return found, when, fmt.Errorf("no usable answer from %s: its pages go round in a circle", c.base)
			}
			seen[*page.NextCursor] = true
			query.Set("cursor", *page.NextCursor)
		}
		// A single page is one answer, and nothing can have come in between.
		if len(seen) == 0 || look > 0 && !isNew {
			slices.SortStableFunc(found, func(x, y grant) int { return y.CreatedAt.Compare(x.CreatedAt) })
			return found, when, nil
		}
	}
	return found, when, fail(exitUnclear, "new grants kept appearing while it was read")
}

func (c *client) revoke(ctx context.Context, id string) error {
	_, err := c.do(ctx, http.MethodPost, "/api/grants/"+url.PathEscape(id)+"/revoke", "", nil, nil, http.StatusNoContent)
	return err
}

func (c *client) renew(ctx context.Context, id string, ttl time.Duration, code string) (grant, error) {
	var renewed grant
	_, err := c.do(ctx, http.MethodPost, "/api/grants/"+url.PathEscape(id)+"/renew", code, renewal{TTLSeconds: int(ttl / time.Second)}, &renewed, http.StatusOK)
	if err == nil && (renewed.ID != id || renewed.ExpiresAt == nil || renewed.Active == nil || !*renewed.Active) {
		err = fmt.Errorf("no usable answer from %s: it does not describe the renewed grant", c.base)
	}
	return renewed, err
}
