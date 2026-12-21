package vanmoof

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

// tlsServer makes http.DefaultTransport reach only a TLS server, whatever the host, for the
// rest of the test: OneCRL can't be fetched. Its certificate, for host, with a name that
// tries to clear the terminal, is from a test CA, and it staples an OCSP response with
// status. It returns the number of requests the server got.
func tlsServer(t *testing.T, host string, status int) (requests func() int) {
	t.Helper()
	now := time.Now()
	caKey, key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)), must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	ca := must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caKey.Public(), caKey))))
	leaf := must(x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "server\x1b[2J"},
		DNSNames: []string{host}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}, ca, key.Public(), caKey))
	staple := must(ocsp.CreateResponse(ca, ca, ocsp.Response{Status: status, SerialNumber: big.NewInt(2), RevokedAt: now.Add(-time.Hour),
		ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}, caKey))

	got := make(chan struct{}, 10)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- struct{}{}
		io.WriteString(w, `{}`)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0) // the handshakes the checks refuse
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf}, PrivateKey: key, OCSPStaple: staple}}}
	server.StartTLS()
	t.Cleanup(server.Close)

	roots := x509.NewCertPool()
	roots.AddCert(ca)
	old := http.DefaultTransport
	http.DefaultTransport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != host+":443" {
			return nil, fmt.Errorf("the test tried to reach %s", addr)
		}
		return new(net.Dialer).DialContext(ctx, network, server.Listener.Addr().String())
	}}
	t.Cleanup(func() { http.DefaultTransport = old })
	return func() int { return len(got) }
}

// Requests go out only to a server whose TLS certificate is confirmed not to be revoked, or
// with SetAllowUnknownRevocation, one not reported revoked (revocation has the
// tests of the checks). Debug output tells what they found, escaped.
func TestRequestsCheckRevocation(t *testing.T) {
	const host = "api.example"
	for _, tt := range []struct {
		name   string
		status int
		allow  bool
		err    error
	}{
		{"unknown", ocsp.Good, false, ErrRevocationUnknown}, // for lack of OneCRL
		{"unknown, but allowed", ocsp.Good, true, nil},
		{"revoked", ocsp.Revoked, false, ErrRevoked},
		{"revoked, allowing unknown ones", ocsp.Revoked, true, ErrRevoked},
	} {
		t.Run(tt.name, func(t *testing.T) {
			requests := tlsServer(t, host, tt.status)
			SetAllowUnknownRevocation(tt.allow)
			t.Cleanup(func() { SetAllowUnknownRevocation(false) })
			var err error
			out := captureStdout(t, func() { _, err = doHTTPRequest("GET", "https://"+host+"/", nil, nil, true) })
			if !errors.Is(err, tt.err) || (err == nil) != (requests() == 1) {
				t.Fatalf("err = %v, %d requests\n%s", err, requests(), out)
			}
			if err != nil {
				return
			}
			if !strings.Contains(out, `[DEBUG] TLS certificate server\x1b[2J (OCSP: good, stapled; CRL: no CRL; OneCRL: not fetched: `) ||
				!strings.Contains(out, "): not confirmed, connected anyway (-allow-unknown-revocation)\n") || strings.Contains(out, "\x1b") {
				t.Errorf("output:\n%s", out)
			}
		})
	}
}
