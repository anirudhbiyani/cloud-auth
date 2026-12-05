// Package httpx builds the HTTP clients cloud-auth uses to talk to identity endpoints: instance metadata services, local token services, and cloud STS.
package httpx

import (
	"errors"
	"io"
	"net/http"
	"time"
)

// ErrRedirect is returned when an identity endpoint attempts a redirect.
var ErrRedirect = errors.New("cloud-auth: identity endpoint attempted a redirect; " +
	"refusing to forward credentials to another host")

// refuseRedirects is the CheckRedirect for every client here.
func refuseRedirects(_ *http.Request, _ []*http.Request) error { return ErrRedirect }

// NewMetadataClient returns a client for a link-local or loopback identity endpoint: no proxy, no redirects, short timeout.
func NewMetadataClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: refuseRedirects,
		Transport: &http.Transport{
			// Proxy is deliberately nil, not ProxyFromEnvironment.
			Proxy:                 nil,
			MaxIdleConns:          4,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   5 * time.Second,
			ExpectContinueTimeout: time.Second,
			ForceAttemptHTTP2:     true,
		},
	}
}

// limitResponseBody wraps rt so no response body yields more than max bytes: a client library that reads a body to EOF cannot be made to buffer an unbounded one. A longer body is cut short, which its decoder reports.
func limitResponseBody(rt http.RoundTripper, max int64) http.RoundTripper {
	return limitedBody{rt, max}
}

type limitedBody struct {
	rt  http.RoundTripper
	max int64
}

func (l limitedBody) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := l.rt.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.LimitReader(resp.Body, l.max), resp.Body}
	return resp, nil
}

// NewSTSClient returns a client for a cloud STS or token endpoint.
func NewSTSClient(timeout time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSHandshakeTimeout = 10 * time.Second
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: refuseRedirects,
		Transport:     transport,
	}
}

// LimitResponses returns a copy of c that cuts every response body off after n bytes, so a library that reads a whole body cannot be made to buffer without bound.
func LimitResponses(c *http.Client, n int64) *http.Client {
	limited := *c
	base := c.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	limited.Transport = limitResponseBody(base, n)
	return &limited
}
