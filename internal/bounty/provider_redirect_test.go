package bounty

import (
	"net/http"
	"net/url"
	"time"
)

// redirectTransport sends every provider request to a local httptest server
// while leaving the production endpoint variables untouched. Tests that used
// to assign hackerOneGraphQLURL could race with other package tests; installing
// a per-service HTTP client keeps the stub private to one Service instance.
type redirectTransport struct {
	base *url.URL
}

func (t redirectTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	clone.URL.Scheme = t.base.Scheme
	clone.URL.Host = t.base.Host
	clone.Host = t.base.Host
	return http.DefaultTransport.RoundTrip(clone)
}

func useProviderServer(svc *Service, serverURL string) error {
	base, err := url.Parse(serverURL)
	if err != nil {
		return err
	}
	svc.SetHTTPClient(&http.Client{Timeout: 30 * time.Second, Transport: redirectTransport{base: base}})
	return nil
}
