package vanmoof

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/Knight1/vanmoof-certificates/vanmoof/revocation"
)

func (e *httpError) Error() string {
	return fmt.Sprintf("HTTP %d: %s", e.statusCode, redactJSON(e.body))
}

// isUnauthorized reports whether err is an HTTP 401 response, i.e. the server rejected the token
func isUnauthorized(err error) bool {
	var httpErr *httpError
	return errors.As(err, &httpErr) && httpErr.statusCode == http.StatusUnauthorized
}

// pathSegment returns id, such as a frame number, escaped as one segment of a URL path. An
// empty ID, "." or ".." isn't one: the request would go to another endpoint.
func pathSegment(id string) (string, error) {
	if id == "" || id == "." || id == ".." {
		return "", fmt.Errorf("invalid ID %q for a request", id)
	}
	return url.PathEscape(id), nil
}

// parseResetTime parses the x-ratelimit-reset header value (Unix timestamp) into a time.Time
func parseResetTime(reset string) (time.Time, error) {
	timestamp, err := strconv.ParseInt(reset, 10, 64)
	if err != nil {
		return time.Time{}, err
	}
	return time.Unix(timestamp, 0), nil
}

func doHTTPRequest(method, url string, body io.Reader, headers map[string]string, debug bool) ([]byte, error) {
	if debug {
		fmt.Printf("[DEBUG] %s %s\n", method, ScrubText(url))
		if body != nil {
			if buf, ok := body.(*bytes.Buffer); ok {
				fmt.Printf("[DEBUG] Request body: %s\n", redactJSON(buf.String()))
			}
		}
	}

	// The transport checks the servers' TLS certificates for revocation (see revocation)
	transport, checker := revocation.Transport(http.DefaultTransport)
	client := &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
		// Do not follow redirects to prevent leaking auth headers to redirect targets
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		return nil, err
	}

	// Set headers
	for key, value := range headers {
		req.Header.Set(key, value)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if debug {
		if checker != nil && resp.TLS != nil {
			for _, line := range checker.Report(resp.TLS) {
				fmt.Printf("[DEBUG] %s\n", printable(line))
			}
		}
		fmt.Printf("[DEBUG] Response status: %d\n", resp.StatusCode)

		// Display rate limit headers in human-readable format
		if limit := resp.Header.Get("x-ratelimit-limit"); limit != "" {
			fmt.Printf("[DEBUG] Rate Limit: %s requests\n", printable(limit))
		}
		if remaining := resp.Header.Get("x-ratelimit-remaining"); remaining != "" {
			fmt.Printf("[DEBUG] Rate Limit Remaining: %s requests\n", printable(remaining))
		}
		if reset := resp.Header.Get("x-ratelimit-reset"); reset != "" {
			if resetTime, err := parseResetTime(reset); err == nil {
				fmt.Printf("[DEBUG] Rate Limit Reset: %s (in %s)\n",
					resetTime.Format("2006-01-02 15:04:05 MST"),
					time.Until(resetTime).Round(time.Second))
			} else {
				fmt.Printf("[DEBUG] Rate Limit Reset: %s\n", printable(reset))
			}
		}
	}

	// Limit response body to 10 MB to prevent OOM from malicious/broken servers
	const maxResponseSize = 10 * 1024 * 1024
	limitedReader := io.LimitReader(resp.Body, maxResponseSize+1)
	respBody, err := io.ReadAll(limitedReader)
	if err != nil {
		return nil, err
	}
	if len(respBody) > maxResponseSize {
		return nil, fmt.Errorf("response body too large (>%d bytes)", maxResponseSize)
	}

	if debug {
		fmt.Printf("[DEBUG] Response body length: %d bytes\n", len(respBody))
		fmt.Printf("[DEBUG] Response body: %s\n", redactJSON(string(respBody)))
	}

	// Anything but a success is an error, a redirect too: it isn't followed (see above),
	// so its body isn't the response asked for
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		body := string(respBody)
		if len(body) > 500 {
			body = body[:500] + "... (truncated)"
		}
		return nil, &httpError{statusCode: resp.StatusCode, body: body}
	}

	return respBody, nil
}
