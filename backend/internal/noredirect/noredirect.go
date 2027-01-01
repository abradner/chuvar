// Package noredirect lets an HTTP client refuse redirects. What chuvar's clients
// send, such as a reviewer's token, is for the server that the operator
// configured, and not for another one that this server names.
//
// It says nothing about proxies: a client uses the one that is set in its
// environment, if any.
package noredirect

import "net/http"

// Client returns a copy of c that hands a redirect back as the answer, for the
// caller to refuse. c itself doesn't change.
//
// The Location header is removed. http.Client follows no answer without one. It
// would also quote one that it can't read in its error, and a server can put
// there whatever it was sent.
func Client(c *http.Client) *http.Client {
	refusing := *c
	refusing.Transport = transport{c.Transport}
	return &refusing
}

// Refused says whether resp is a redirect.
func Refused(resp *http.Response) bool {
	return resp.StatusCode >= 300 && resp.StatusCode < 400
}

type transport struct{ next http.RoundTripper }

func (t transport) RoundTrip(req *http.Request) (*http.Response, error) {
	next := t.next
	if next == nil {
		next = http.DefaultTransport
	}
	resp, err := next.RoundTrip(req)
	if resp != nil {
		resp.Header.Del("Location")
	}
	return resp, err
}
