package revocation

import (
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

// TestMain makes sure the tests never reach the network: a request fails unless the test
// answers it (newRevocationServers, roundTripFunc)
func TestMain(m *testing.M) {
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("the test tried to reach %s", r.URL.Host)
	})
	contentSignatureRoots = testContentSigner.pool() // OneCRL is signed by the tests' own content signer
	os.Exit(m.Run())
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func httpResponse(r *http.Request, status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}
}

// broken fails to read
type broken struct{}

func (broken) Read([]byte) (int, error) { return 0, errors.New("broken") }

// hosts are the servers the requests go to, as VanMoof's three
var hosts = []string{"api.example", "bikeapi.example", "vehicleregistry.example"}

// pkiCert is a certificate of a test PKI, with its key
type pkiCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

var pkiSerial atomic.Int64

// issue issues a certificate from template, signed by issuer, or else self-signed. Without
// NotAfter, it's valid for the hour before and after now.
func issue(t testing.TB, issuer *pkiCert, template *x509.Certificate) pkiCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template.SerialNumber = big.NewInt(pkiSerial.Add(1))
	if template.NotAfter.IsZero() {
		template.NotBefore, template.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	}
	parent, signer := template, key
	if issuer != nil {
		parent, signer = issuer.cert, issuer.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return pkiCert{cert, key}
}

// newCA issues a CA certificate, whose own revocation OCSP and the CRL at the URLs tell
func newCA(t testing.TB, issuer *pkiCert, name string, ocspURLs, crlURLs []string) pkiCert {
	return issue(t, issuer, &x509.Certificate{Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, OCSPServer: ocspURLs, CRLDistributionPoints: crlURLs})
}

// newLeaf issues a server certificate for host
func newLeaf(t testing.TB, issuer *pkiCert, host string, ocspURLs, crlURLs []string) pkiCert {
	return issue(t, issuer, &x509.Certificate{Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, OCSPServer: ocspURLs, CRLDistributionPoints: crlURLs})
}

// ocspAnswer is issuer's OCSP response from template, signed by issuer, or by responder
// along with its certificate. Without ThisUpdate, it's valid from a minute ago for an hour.
func ocspAnswer(issuer pkiCert, responder *pkiCert, template ocsp.Response) []byte {
	signer := issuer
	if responder != nil {
		signer, template.Certificate = *responder, responder.cert
	}
	if template.ThisUpdate.IsZero() {
		template.ThisUpdate, template.NextUpdate = time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
	}
	return must(ocsp.CreateResponse(issuer.cert, signer.cert, template, signer.key))
}

// crlOf is a CRL from template, signed by issuer. Without ThisUpdate, it's valid from a
// minute ago for an hour.
func crlOf(issuer pkiCert, template x509.RevocationList) []byte {
	template.Number = big.NewInt(1)
	if template.ThisUpdate.IsZero() {
		template.ThisUpdate, template.NextUpdate = time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
	}
	return must(x509.CreateRevocationList(rand.Reader, &template, issuer.cert, issuer.key))
}

// revocationServers is a test PKI, a root CA and an intermediate one, with the
// servers the requests go to: one TLS server for all the hosts, with a certificate from the intermediate CA
// for each, and the CAs' OCSP responders and CRLs on another server. Until the test says
// otherwise, nothing is revoked. http.DefaultTransport reaches both servers, and only them.
type revocationServers struct {
	root, intermediate pkiCert
	leaves             map[string]pkiCert // by host
	api, ca            *httptest.Server

	mu                      sync.Mutex     // for the test to change what the servers do
	ocspRevoked, crlRevoked []*big.Int     // the serial numbers OCSP and the CRLs report revoked
	ocspDown, crlDown       bool           // they answer HTTP 500
	oneCRLDown              bool           // OneCRL answers HTTP 500
	oneCRLForged            bool           // OneCRL is signed by a key that isn't Mozilla's
	oneCRLRecords           []oneCRLRecord // what OneCRL serves (none, so nothing distrusted, by default)
	staple                  func() []byte  // what the TLS server staples, if anything
	fetches                 map[string]int // requests to the CA, by path

	connections, requests atomic.Int32 // to hosts
}

func newRevocationServers(t *testing.T) *revocationServers {
	t.Helper()
	s := &revocationServers{leaves: make(map[string]pkiCert), fetches: make(map[string]int)}
	s.ca = httptest.NewServer(http.HandlerFunc(s.serveCA))
	t.Cleanup(s.ca.Close)
	oldOneCRL := oneCRLURL
	oneCRLURL = s.ca.URL + "/onecrl" // the CA server also stands in for Mozilla's OneCRL
	t.Cleanup(func() { oneCRLURL = oldOneCRL })
	s.root = newCA(t, nil, "Test Root CA", nil, nil)
	s.intermediate = newCA(t, &s.root, "Test Intermediate CA", []string{s.ca.URL + "/ocsp/root"}, []string{s.ca.URL + "/crl/root.crl"})
	for _, host := range hosts {
		s.leaves[host] = newLeaf(t, &s.intermediate, host, []string{s.ca.URL + "/ocsp/intermediate"}, []string{s.ca.URL + "/crl/intermediate.crl"})
	}

	s.api = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.requests.Add(1)
		io.WriteString(w, `{}`)
	}))
	s.api.Config.ErrorLog = log.New(io.Discard, "", 0) // the handshakes the checks refuse
	s.api.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			s.connections.Add(1)
		}
	}
	s.api.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		leaf := s.leaves[hello.ServerName]
		cert := &tls.Certificate{Certificate: [][]byte{leaf.cert.Raw, s.intermediate.cert.Raw}, PrivateKey: leaf.key}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.staple != nil {
			cert.OCSPStaple = s.staple()
		}
		return cert, nil
	}}
	s.api.StartTLS()
	t.Cleanup(s.api.Close)

	roots := x509.NewCertPool()
	roots.AddCert(s.root.cert)
	reachOnly(t, &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, DialContext: s.dial})
	return s
}

// dial connects to the servers: hosts to the TLS server, the CA to its own
func (s *revocationServers) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(addr)
	switch {
	case slices.Contains(hosts, host):
		addr = s.api.Listener.Addr().String()
	case host == must(url.Parse(contentChainURL)).Hostname(): // the CA server also serves the chain OneCRL is signed with
		addr = s.ca.Listener.Addr().String()
	case addr != s.ca.Listener.Addr().String():
		return nil, fmt.Errorf("the test tried to reach %s", addr)
	}
	return new(net.Dialer).DialContext(ctx, network, addr)
}

// reachOnly makes transport http.DefaultTransport for the rest of the test
func reachOnly(t *testing.T, transport *http.Transport) {
	old := http.DefaultTransport
	http.DefaultTransport = transport
	t.Cleanup(func() { http.DefaultTransport = old })
}

// serveCA answers the OCSP requests to /ocsp/<CA>, and serves the CA's CRL at
// /crl/<CA>.crl, for the root CA or the intermediate one; and OneCRL at /onecrl, with the
// chain it's signed with at /onecrl.chain
func (s *revocationServers) serveCA(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fetches[r.URL.Path]++
	issuer := s.intermediate
	if strings.HasSuffix(r.URL.Path, "/root") || strings.HasSuffix(r.URL.Path, "/root.crl") {
		issuer = s.root
	}
	switch {
	case strings.HasPrefix(r.URL.Path, "/ocsp/") && !s.ocspDown:
		body, _ := io.ReadAll(r.Body)
		req, err := ocsp.ParseRequest(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		answer := ocsp.Response{Status: ocsp.Good, SerialNumber: req.SerialNumber}
		if containsSerial(s.ocspRevoked, req.SerialNumber) {
			answer.Status, answer.RevokedAt = ocsp.Revoked, time.Now().Add(-time.Hour)
		}
		w.Write(ocspAnswer(issuer, nil, answer))
	case strings.HasPrefix(r.URL.Path, "/crl/") && !s.crlDown:
		var revoked []x509.RevocationListEntry
		for _, serial := range s.crlRevoked {
			revoked = append(revoked, x509.RevocationListEntry{SerialNumber: serial, RevocationTime: time.Now().Add(-time.Hour)})
		}
		w.Write(crlOf(issuer, x509.RevocationList{RevokedCertificateEntries: revoked}))
	case r.URL.Path == "/onecrl.chain":
		w.Write(testContentSigner.chain)
	case r.URL.Path == "/onecrl" && s.oneCRLForged:
		w.Write(forgedContentSigner.changeset(s.oneCRLRecords...))
	case r.URL.Path == "/onecrl" && !s.oneCRLDown:
		w.Write(oneCRLJSON(s.oneCRLRecords...))
	default:
		http.Error(w, "down", http.StatusInternalServerError)
	}
}

// oneCRLBySerial is a OneCRL record distrusting cert by its issuer and serial
func oneCRLBySerial(cert *x509.Certificate) oneCRLRecord {
	return oneCRLRecord{
		IssuerName:   base64.StdEncoding.EncodeToString(cert.RawIssuer),
		SerialNumber: base64.StdEncoding.EncodeToString(serialBytes(cert.SerialNumber)),
	}
}

// oneCRLByKey is a OneCRL record distrusting cert's key by its subject and public key hash
func oneCRLByKey(cert *x509.Certificate) oneCRLRecord {
	hash := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return oneCRLRecord{
		Subject:    base64.StdEncoding.EncodeToString(cert.RawSubject),
		PubKeyHash: base64.StdEncoding.EncodeToString(hash[:]),
	}
}

// oneCRLRecord is one of OneCRL's entries: a certificate by its issuer and serial, or a key
// by its subject and the hash of its public key info
type oneCRLRecord struct {
	IssuerName, SerialNumber, Subject, PubKeyHash string
}

// contentChainURL is where the test's OneCRL says its signer's certificate chain is
const contentChainURL = "http://content-signature.example/onecrl.chain"

// contentSigner signs as Mozilla's content signing does, with a PKI of its own: a root, an
// intermediate CA, and a certificate for oneCRLSigner, for code signing, with key. chain is
// the PEM of the signer's and the intermediate's certificates.
type contentSigner struct {
	root  *x509.Certificate
	key   crypto.Signer
	chain []byte
}

var (
	// testContentSigner is the one the tests trust (TestMain makes its root
	// contentSignatureRoots), whose chain is at contentChainURL
	testContentSigner = newContentSigner(p384Key(), nil)
	// forgedContentSigner signs with another key, as someone who isn't Mozilla would
	forgedContentSigner = newContentSigner(p384Key(), nil)
)

func p384Key() *ecdsa.PrivateKey {
	return must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
}

// newContentSigner issues a content signing PKI, the signer's certificate for key, as change
// changes it. All of it is valid for the hour before and after now.
func newContentSigner(key crypto.Signer, change func(*x509.Certificate)) *contentSigner {
	now := time.Now()
	ca := func(name string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(pkiSerial.Add(1)), Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	}
	sign := func(template, parent *x509.Certificate, key, parentKey crypto.Signer) *x509.Certificate {
		return must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, template, parent, key.Public(), parentKey))))
	}
	rootKey, intermediateKey := p384Key(), p384Key()
	rootTemplate := ca("Test Content Signing Root")
	root := sign(rootTemplate, rootTemplate, rootKey, rootKey)
	intermediate := sign(ca("Test Content Signing Intermediate"), root, intermediateKey, rootKey)
	template := &x509.Certificate{SerialNumber: big.NewInt(pkiSerial.Add(1)), Subject: pkix.Name{CommonName: oneCRLSigner}, DNSNames: []string{oneCRLSigner},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	if change != nil {
		change(template)
	}
	signer := sign(template, intermediate, key, intermediateKey)
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: signer.Raw}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: intermediate.Raw})...)
	return &contentSigner{root, key, chain}
}

// sign is the content signature of content, with s's ECDSA key: base64url of r || s, each
// as wide as the key
func (s *contentSigner) sign(content []byte) string {
	key := s.key.(*ecdsa.PrivateKey)
	hash := sha512.Sum384(append([]byte("Content-Signature:\x00"), content...))
	r, sig := must2(ecdsa.Sign(rand.Reader, key, hash[:]))
	size := (key.Curve.Params().BitSize + 7) / 8
	return base64.RawURLEncoding.EncodeToString(append(r.FillBytes(make([]byte, size)), sig.FillBytes(make([]byte, size))...))
}

// must2 is must for two results
func must2[T, U any](t T, u U, err error) (T, U) {
	if err != nil {
		panic(err)
	}
	return t, u
}

// changeset is the changeset Firefox Remote Settings serves for the records, which s signs,
// its chain at contentChainURL. The records go out in the reverse order of their ids, the
// signature signs them in order.
func (s *contentSigner) changeset(records ...oneCRLRecord) []byte {
	const timestamp = "1700000000000"
	data, changes := make([]any, len(records)), make([]any, len(records))
	for i, rec := range records {
		data[i] = map[string]any{"id": fmt.Sprintf("%03d", i), "last_modified": json.Number(timestamp),
			"issuerName": rec.IssuerName, "serialNumber": rec.SerialNumber, "subject": rec.Subject, "pubKeyHash": rec.PubKeyHash}
		changes[len(records)-1-i] = data[i]
	}
	signature := s.sign(canonicalJSON(map[string]any{"data": data, "last_modified": timestamp}))
	return must(json.Marshal(map[string]any{
		"metadata":  map[string]any{"signature": contentSignature{X5U: contentChainURL, Mode: "p384ecdsa", Signature: signature}},
		"timestamp": json.Number(timestamp),
		"changes":   changes,
	}))
}

// oneCRLJSON is the changeset Firefox Remote Settings serves for the records, signed by
// testContentSigner
func oneCRLJSON(records ...oneCRLRecord) []byte {
	return testContentSigner.changeset(records...)
}

// oneCRLResponse answers r, with body, if it's for OneCRL, or with testContentSigner's chain
// if it's for that; for anything else it's nil
func oneCRLResponse(r *http.Request, body []byte) *http.Response {
	switch r.URL.String() {
	case oneCRLURL:
		return httpResponse(r, http.StatusOK, string(body))
	case contentChainURL:
		return httpResponse(r, http.StatusOK, string(testContentSigner.chain))
	}
	return nil
}

func containsSerial(serials []*big.Int, serial *big.Int) bool {
	return slices.ContainsFunc(serials, func(s *big.Int) bool { return s.Cmp(serial) == 0 })
}

// change changes what the servers do
func (s *revocationServers) change(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

// fetched returns the requests to the CA so far, by path
func (s *revocationServers) fetched() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.fetches)
}

// get requests host's root over Transport, and returns the lines of the Checker's Report
func get(t *testing.T, host string) (string, error) {
	t.Helper()
	transport, checker := Transport(http.DefaultTransport)
	resp, err := (&http.Client{Transport: transport}).Get("https://" + host + "/")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body) // so the connection is kept alive
	return report(checker, resp.TLS), nil
}

// report returns the lines of checker's Report on cs, each with a line break
func report(checker *Checker, cs *tls.ConnectionState) string {
	var out strings.Builder
	for _, line := range checker.Report(cs) {
		out.WriteString(line + "\n")
	}
	return out.String()
}

// allowUnknown calls SetAllowUnknown for the rest of the test
func allowUnknown(t *testing.T, allow bool) {
	SetAllowUnknown(allow)
	t.Cleanup(func() { SetAllowUnknown(false) })
}

// Each certificate of the servers' chains is checked once, with OCSP and its CRL, and each
// CRL fetched once: the intermediate CA's for all three servers. Each server's connection
// is kept alive. The report tells what the checks found, once for each certificate.
func TestRevocationChecked(t *testing.T) {
	s := newRevocationServers(t)
	var out strings.Builder
	for _, host := range []string{hosts[0], hosts[1], hosts[0], hosts[2], hosts[1]} {
		o, err := get(t, host)
		if err != nil {
			t.Fatalf("%s: %v\n%s", host, err, o)
		}
		out.WriteString(o)
	}
	want := map[string]int{"/ocsp/intermediate": 3, "/crl/intermediate.crl": 1, "/ocsp/root": 1, "/crl/root.crl": 1, "/onecrl": 1, "/onecrl.chain": 1}
	if got := s.fetched(); !maps.Equal(got, want) {
		t.Errorf("fetched %v, want %v", got, want)
	}
	if n := s.connections.Load(); n != 3 {
		t.Errorf("%d connections, want one for each server", n)
	}
	for _, name := range append(slices.Clone(hosts), "Test Intermediate CA") {
		line := "TLS certificate " + name + " (OCSP: good; CRL: good; OneCRL: not distrusted): not revoked\n"
		if n := strings.Count(out.String(), line); n != 1 {
			t.Errorf("%q %d times in the output:\n%s", line, n, out.String())
		}
	}
}

// A certificate that OCSP or its CRL reports revoked is refused, whatever the other says,
// and even with SetAllowUnknown: the request isn't sent
func TestRevokedCertificates(t *testing.T) {
	tests := []struct {
		name   string
		revoke func(s *revocationServers)
	}{
		{"the server's, by OCSP", func(s *revocationServers) { s.ocspRevoked = []*big.Int{s.leaves[hosts[0]].cert.SerialNumber} }},
		{"the server's, by its CRL", func(s *revocationServers) { s.crlRevoked = []*big.Int{s.leaves[hosts[0]].cert.SerialNumber} }},
		{"the server's, by the OCSP response it staples", func(s *revocationServers) {
			s.staple = func() []byte {
				return ocspAnswer(s.intermediate, nil, ocsp.Response{Status: ocsp.Revoked, SerialNumber: s.leaves[hosts[0]].cert.SerialNumber, RevokedAt: time.Now()})
			}
		}},
		{"the CA's, by OCSP", func(s *revocationServers) { s.ocspRevoked = []*big.Int{s.intermediate.cert.SerialNumber} }},
		{"the CA's, by its CRL", func(s *revocationServers) { s.crlRevoked = []*big.Int{s.intermediate.cert.SerialNumber} }},
	}
	for _, tt := range tests {
		for _, allow := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, allowing unknown ones %v", tt.name, allow), func(t *testing.T) {
				s := newRevocationServers(t)
				s.change(func() { tt.revoke(s) })
				allowUnknown(t, allow)
				_, err := get(t, hosts[0])
				if !errors.Is(err, ErrRevoked) || s.requests.Load() != 0 {
					t.Errorf("err = %v, %d requests", err, s.requests.Load())
				}
			})
		}
	}
}

// A certificate that neither OCSP nor its CRL confirms is refused, unless that's allowed.
// Either confirming it is enough.
func TestRevocationUnknown(t *testing.T) {
	tests := []struct {
		ocspDown, crlDown, allow bool
		err                      error
	}{
		{true, true, false, ErrUnknown},
		{true, true, true, nil},
		{true, false, false, nil},
		{false, true, false, nil},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("OCSP down %v, CRL down %v, allowed %v", tt.ocspDown, tt.crlDown, tt.allow), func(t *testing.T) {
			s := newRevocationServers(t)
			s.change(func() { s.ocspDown, s.crlDown = tt.ocspDown, tt.crlDown })
			allowUnknown(t, tt.allow)
			out, err := get(t, hosts[0])
			if !errors.Is(err, tt.err) || (err == nil) != (s.requests.Load() == 1) {
				t.Fatalf("err = %v, %d requests\n%s", err, s.requests.Load(), out)
			}
			if err != nil && !strings.HasSuffix(err.Error(), "; -allow-unknown-revocation connects anyway") {
				t.Errorf("err = %v", err)
			}
			if tt.allow && !strings.Contains(out, "HTTP 500; OneCRL: not distrusted): not confirmed, connected anyway (-allow-unknown-revocation)") {
				t.Errorf("output:\n%s", out)
			}
		})
	}
}

// The OCSP response a server staples spares asking the responder, unless it's unusable:
// here signed with a certificate the CA issued, but not for OCSP
func TestStapledResponses(t *testing.T) {
	for name, usage := range map[string]x509.ExtKeyUsage{"from an OCSP responder": x509.ExtKeyUsageOCSPSigning, "from a server": x509.ExtKeyUsageServerAuth} {
		t.Run(name, func(t *testing.T) {
			s := newRevocationServers(t)
			responder := issue(t, &s.intermediate, &x509.Certificate{Subject: pkix.Name{CommonName: "Responder"}, ExtKeyUsage: []x509.ExtKeyUsage{usage}})
			s.change(func() {
				s.staple = func() []byte {
					return ocspAnswer(s.intermediate, &responder, ocsp.Response{Status: ocsp.Good, SerialNumber: s.leaves[hosts[0]].cert.SerialNumber})
				}
			})
			out, err := get(t, hosts[0])
			stapled := usage == x509.ExtKeyUsageOCSPSigning
			if asked := s.fetched()["/ocsp/intermediate"]; err != nil || (asked == 0) != stapled || strings.Contains(out, "OCSP: good, stapled;") != stapled {
				t.Errorf("err = %v, asked the responder %d times\n%s", err, asked, out)
			}
		})
	}
}

// Without certificate verification (InsecureSkipVerify), there's nothing to check the
// certificates with: the server is refused, unless that's allowed
func TestUnverifiedChain(t *testing.T) {
	s := newRevocationServers(t)
	reachOnly(t, &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: s.dial})
	if _, err := get(t, hosts[0]); !errors.Is(err, ErrUnknown) || !strings.Contains(err.Error(), "wasn't verified") {
		t.Errorf("err = %v", err)
	}
	allowUnknown(t, true)
	if out, err := get(t, hosts[0]); err != nil || strings.Contains(out, "TLS certificate") || s.requests.Load() != 1 {
		t.Errorf("err = %v, %d requests\n%s", err, s.requests.Load(), out)
	}
}

// A certificate valid for 7 days at most that names neither an OCSP responder nor a CRL, as
// a CA may issue it, has nothing to check, so it's no reason to refuse the server. One
// that's valid for longer, or names a CRL, is checked as any other.
func TestShortLivedCertificates(t *testing.T) {
	ca := newCA(t, nil, "Test CA", nil, nil)
	anHourAgo := time.Now().Add(-time.Hour)
	leaf := func(validity time.Duration, ocspURLs, crlURLs []string) *x509.Certificate {
		return issue(t, &ca, &x509.Certificate{Subject: pkix.Name{CommonName: "server"}, NotBefore: anHourAgo, NotAfter: anHourAgo.Add(validity),
			OCSPServer: ocspURLs, CRLDistributionPoints: crlURLs}).cert
	}
	checker := newChecker(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if resp := oneCRLResponse(r, oneCRLJSON()); resp != nil { // OneCRL reachable and empty; the certificate's own CA offline
			return resp, nil
		}
		return nil, errors.New("offline")
	}))
	tests := []struct {
		name    string
		cert    *x509.Certificate
		err     error
		verdict string
	}{
		{"for 6 days", leaf(6*24*time.Hour, nil, nil), nil, "server (OCSP: no responder; CRL: no CRL; OneCRL: not distrusted): short-lived, so there's no revocation to check"},
		{"for 7 days", leaf(7*24*time.Hour, nil, nil), ErrUnknown, ""},
		{"for 6 days, with an OCSP responder", leaf(6*24*time.Hour, []string{"http://ca.example/ocsp"}, nil), ErrUnknown, ""},
		{"for 6 days, with a CRL", leaf(6*24*time.Hour, nil, []string{"http://ca.example/1.crl"}), ErrUnknown, ""},
	}
	for _, tt := range tests {
		cs := tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{tt.cert, ca.cert}}}
		err := checker.verifyConnection(cs)
		if out := report(checker, &cs); !errors.Is(err, tt.err) || !strings.Contains(out, tt.verdict) {
			t.Errorf("%s: err = %v\n%s", tt.name, err, out)
		}
	}
}

// The checks are added to a copy of an *http.Transport, the same one for the same
// transport, so its connections are kept alive. Any other one, such as a test's
// fake one, is used as it is.
func TestTransport(t *testing.T) {
	if got, checker := Transport(roundTripFunc(nil)); checker != nil || got == nil {
		t.Errorf("a fake transport: %v, %v", got, checker)
	}
	base := &http.Transport{TLSHandshakeTimeout: time.Second}
	first, checker := Transport(base)
	second, _ := Transport(base)
	copied := first.(*http.Transport)
	if first != second || checker == nil || copied == base || copied.TLSClientConfig.VerifyConnection == nil ||
		base.TLSClientConfig != nil && base.TLSClientConfig.VerifyConnection != nil || copied.TLSHandshakeTimeout != time.Second+2*fetchTimeout {
		t.Errorf("Transport = %+v, %v; second time %v", first, checker, second)
	}
}

// An OCSP response counts if the CA signed it, or a responder the CA authorized for OCSP,
// it's about the certificate, and it's current
func TestOCSPResult(t *testing.T) {
	ca := newCA(t, nil, "Test CA", nil, nil)
	cert, other := newLeaf(t, &ca, "server", nil, nil), newLeaf(t, &ca, "other", nil, nil)
	responder := func(usage x509.ExtKeyUsage, notAfter time.Time) *pkiCert {
		r := issue(t, &ca, &x509.Certificate{Subject: pkix.Name{CommonName: "Responder"}, ExtKeyUsage: []x509.ExtKeyUsage{usage},
			NotBefore: notAfter.Add(-2 * time.Hour), NotAfter: notAfter})
		return &r
	}
	inAnHour, anHourAgo := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	good := ocsp.Response{Status: ocsp.Good, SerialNumber: cert.cert.SerialNumber}
	with := func(edit func(r *ocsp.Response)) ocsp.Response {
		r := good
		edit(&r)
		return r
	}

	tests := []struct {
		name   string
		der    []byte
		status certStatus
		detail string // the start of it
	}{
		{"good", ocspAnswer(ca, nil, good), statusGood, "good"},
		{"revoked", ocspAnswer(ca, nil, with(func(r *ocsp.Response) {
			r.Status, r.RevokedAt = ocsp.Revoked, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
		})), statusRevoked, "revoked on 2026-01-02"},
		{"unknown to the responder", ocspAnswer(ca, nil, with(func(r *ocsp.Response) { r.Status = ocsp.Unknown })), statusUnknown, "the responder doesn't know it"},
		{"from an OCSP responder", ocspAnswer(ca, responder(x509.ExtKeyUsageOCSPSigning, inAnHour), good), statusGood, "good"},
		{"from another certificate of the CA's", ocspAnswer(ca, responder(x509.ExtKeyUsageServerAuth, inAnHour), good), statusUnknown, "the responder's certificate isn't one for OCSP"},
		{"from an expired OCSP responder", ocspAnswer(ca, responder(x509.ExtKeyUsageOCSPSigning, anHourAgo), good), statusUnknown, "the responder's certificate isn't one for OCSP"},
		{"from another CA", ocspAnswer(newCA(t, nil, "Another CA", nil, nil), nil, good), statusUnknown, "invalid response: bad OCSP signature"},
		{"for another certificate", ocspAnswer(ca, nil, with(func(r *ocsp.Response) { r.SerialNumber = other.cert.SerialNumber })), statusUnknown, "invalid response: no response matching"},
		{"expired", ocspAnswer(ca, nil, with(func(r *ocsp.Response) { r.ThisUpdate, r.NextUpdate = anHourAgo.Add(-time.Hour), anHourAgo })), statusUnknown, "response not current"},
		{"from the future", ocspAnswer(ca, nil, with(func(r *ocsp.Response) { r.ThisUpdate, r.NextUpdate = inAnHour, inAnHour.Add(time.Hour) })), statusUnknown, "response not current"},
		{"valid forever", ocspAnswer(ca, nil, with(func(r *ocsp.Response) { r.ThisUpdate = anHourAgo })), statusUnknown, "response not current"},
		{"not a response", []byte("garbage"), statusUnknown, "invalid response"},
	}
	for _, tt := range tests {
		if r := ocspResult(tt.der, cert.cert, ca.cert); r.status != tt.status || !strings.HasPrefix(r.detail, tt.detail) {
			t.Errorf("%s: %+v, want %v %q", tt.name, r, tt.status, tt.detail)
		}
	}
}

// OCSP is asked with the stapled response, if it's usable, and else each responder in turn
// until one answers
func TestCheckOCSP(t *testing.T) {
	ca := newCA(t, nil, "Test CA", nil, nil)
	checker := newChecker(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "good.example":
			req := must(ocsp.ParseRequest(must(io.ReadAll(r.Body))))
			return httpResponse(r, http.StatusOK, string(ocspAnswer(ca, nil, ocsp.Response{Status: ocsp.Good, SerialNumber: req.SerialNumber}))), nil
		case "garbage.example":
			return httpResponse(r, http.StatusOK, "garbage"), nil
		}
		return httpResponse(r, http.StatusInternalServerError, ""), nil
	}))
	tests := []struct {
		name       string
		responders []string
		staple     []byte
		status     certStatus
		detail     string // the start of it
	}{
		{"no responder", nil, nil, statusUnknown, "no responder"},
		{"an unusable stapled response, no responder", nil, []byte("garbage"), statusUnknown, "stapled response: invalid response"},
		{"an unusable stapled response, a responder", []string{"http://good.example/"}, []byte("garbage"), statusGood, "good"},
		{"a responder down, then another", []string{"http://down.example/", "http://good.example/"}, nil, statusGood, "good"},
		{"a responder down", []string{"http://down.example/"}, nil, statusUnknown, "http://down.example/: HTTP 500"},
		{"a responder answering nonsense", []string{"http://garbage.example/"}, nil, statusUnknown, "invalid response"},
	}
	for _, tt := range tests {
		cert := newLeaf(t, &ca, "server", tt.responders, nil)
		if r := checker.checkOCSP(cert.cert, ca.cert, tt.staple); r.status != tt.status || !strings.HasPrefix(r.detail, tt.detail) {
			t.Errorf("%s: %+v, want %v %q", tt.name, r, tt.status, tt.detail)
		}
	}
}

// idpExtension is an issuingDistributionPoint CRL extension with distributionPoint (if not
// nil) and the fields after it, each DER
func idpExtension(distributionPoint []byte, fields ...[]byte) pkix.Extension {
	if distributionPoint != nil {
		fields = append([][]byte{must(asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: distributionPoint}))}, fields...)
	}
	value := must(asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: slices.Concat(fields...)}))
	return pkix.Extension{Id: oidIssuingDistributionPoint, Critical: true, Value: value}
}

// fullName is the DistributionPointName with the names, each DER
func fullName(names ...[]byte) []byte {
	return must(asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: slices.Concat(names...)}))
}

// uri is a GeneralName that's a URL
func uri(u string) []byte {
	return must(asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(u)}))
}

// The fields of an issuingDistributionPoint after its distributionPoint
var (
	onlyContainsUserCerts      = []byte{0x81, 0x01, 0xff}
	onlyContainsCACerts        = []byte{0x82, 0x01, 0xff}
	onlySomeReasons            = []byte{0x83, 0x02, 0x06, 0x40} // keyCompromise
	indirectCRL                = []byte{0x84, 0x01, 0xff}
	onlyContainsAttributeCerts = []byte{0x85, 0x01, 0xff}
)

// A CRL counts if the CA signed it, it's current, and it covers the certificate: it has no
// critical extension this package doesn't know, and if it's for some of the CA's
// certificates only, the certificate is one of them
func TestCRLResult(t *testing.T) {
	const crlURL = "http://ca.example/1.crl"
	root := newCA(t, nil, "Test Root CA", nil, nil)
	ca := newCA(t, &root, "Test CA", nil, nil)
	cert := newLeaf(t, &ca, "server", nil, nil)
	anHourAgo := time.Now().Add(-time.Hour)
	unknownOID := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}
	extensions := func(extensions ...pkix.Extension) x509.RevocationList {
		return x509.RevocationList{ExtraExtensions: extensions}
	}

	tests := []struct {
		name   string
		issuer pkiCert // signs the CRL: ca, unless set
		crl    x509.RevocationList
		of     *pkiCert // the certificate looked up: cert, unless set
		status certStatus
		detail string // the start of it
	}{
		{"good", pkiCert{}, x509.RevocationList{}, nil, statusGood, "good"},
		{"revoked", pkiCert{}, x509.RevocationList{RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(1), RevocationTime: anHourAgo}, {SerialNumber: cert.cert.SerialNumber, RevocationTime: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)},
		}}, nil, statusRevoked, "revoked on 2026-01-02"},
		{"from another CA", root, x509.RevocationList{}, nil, statusUnknown, crlURL + " isn't signed by the issuer"},
		{"expired", pkiCert{}, x509.RevocationList{ThisUpdate: anHourAgo.Add(-time.Hour), NextUpdate: anHourAgo}, nil, statusUnknown, crlURL + " isn't current"},
		{"for this URL", pkiCert{}, extensions(idpExtension(fullName(uri(crlURL)))), nil, statusGood, "good"},
		{"for this URL among others", pkiCert{}, extensions(idpExtension(fullName(uri("http://ca.example/0.crl"),
			must(asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("ca.example")})), uri(crlURL)))), nil, statusGood, "good"},
		{"for another URL, as part of the CA's CRL", pkiCert{}, extensions(idpExtension(fullName(uri("http://ca.example/2.crl")))), nil, statusUnknown, crlURL + " doesn't cover"},
		{"for a name relative to the CA", pkiCert{}, extensions(idpExtension(must(asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true})))), nil, statusUnknown, crlURL + " doesn't cover"},
		{"for a URL that isn't one", pkiCert{}, extensions(idpExtension(fullName([]byte{0x86, 0x05, 'x'}))), nil, statusUnknown, crlURL + " doesn't cover"},
		{"for a malformed distribution point", pkiCert{}, extensions(idpExtension([]byte{0xa0})), nil, statusUnknown, crlURL + " doesn't cover"},
		{"with a malformed issuingDistributionPoint", pkiCert{}, extensions(pkix.Extension{Id: oidIssuingDistributionPoint, Critical: true, Value: []byte{0x30}}), nil, statusUnknown, crlURL + " doesn't cover"},
		{"for servers' certificates", pkiCert{}, extensions(idpExtension(nil, onlyContainsUserCerts)), nil, statusGood, "good"},
		{"for servers' certificates, of a CA", pkiCert{}, extensions(idpExtension(nil, onlyContainsUserCerts)), &ca, statusUnknown, crlURL + " doesn't cover"},
		{"for CAs' certificates", pkiCert{}, extensions(idpExtension(nil, onlyContainsCACerts)), nil, statusUnknown, crlURL + " doesn't cover"},
		{"for CAs' certificates, of a CA", pkiCert{}, extensions(idpExtension(nil, onlyContainsCACerts)), &ca, statusGood, "good"},
		{"for some reasons", pkiCert{}, extensions(idpExtension(nil, onlySomeReasons)), nil, statusUnknown, crlURL + " doesn't cover"},
		{"for other CAs' certificates too", pkiCert{}, extensions(idpExtension(nil, indirectCRL)), nil, statusUnknown, crlURL + " doesn't cover"},
		{"for attribute certificates", pkiCert{}, extensions(idpExtension(nil, onlyContainsAttributeCerts)), nil, statusUnknown, crlURL + " doesn't cover"},
		{"with an unknown critical extension", pkiCert{}, extensions(pkix.Extension{Id: unknownOID, Critical: true, Value: []byte{0x05, 0x00}}), nil, statusUnknown, crlURL + " doesn't cover"},
		{"with an unknown extension", pkiCert{}, extensions(pkix.Extension{Id: unknownOID, Value: []byte{0x05, 0x00}}), nil, statusGood, "good"},
		{"with an entry's unknown critical extension", pkiCert{}, x509.RevocationList{RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(1), RevocationTime: anHourAgo, ExtraExtensions: []pkix.Extension{{Id: unknownOID, Critical: true, Value: []byte{0x05, 0x00}}}},
		}}, nil, statusUnknown, crlURL + " doesn't cover"},
	}
	for _, tt := range tests {
		issuer, of := cmp.Or(tt.issuer, ca), cmp.Or(tt.of, &cert)
		crl, err := x509.ParseRevocationList(crlOf(issuer, tt.crl))
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if r := crlResult(crl, crlURL, of.cert, ca.cert); r.status != tt.status || !strings.HasPrefix(r.detail, tt.detail) {
			t.Errorf("%s: %+v, want %v %q", tt.name, r, tt.status, tt.detail)
		}
	}
}

// The CRLs are looked up in turn until one counts, each fetched once
func TestCheckCRL(t *testing.T) {
	ca := newCA(t, nil, "Test CA", nil, nil)
	var mu sync.Mutex
	fetched := make(map[string]int)
	checker := newChecker(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		fetched[r.URL.String()]++
		mu.Unlock()
		switch r.URL.Host {
		case "good.example":
			return httpResponse(r, http.StatusOK, string(crlOf(ca, x509.RevocationList{}))), nil
		case "expired.example":
			return httpResponse(r, http.StatusOK, string(crlOf(ca, x509.RevocationList{ThisUpdate: time.Now().Add(-2 * time.Hour), NextUpdate: time.Now().Add(-time.Hour)}))), nil
		case "garbage.example":
			return httpResponse(r, http.StatusOK, "garbage"), nil
		}
		return httpResponse(r, http.StatusNotFound, ""), nil
	}))
	tests := []struct {
		name   string
		crls   []string
		status certStatus
		detail string // the start of it
	}{
		{"no CRL", nil, statusUnknown, "no CRL"},
		{"in LDAP only", []string{"ldap://ldap.example/cn=Test%20CA?certificateRevocationList"}, statusUnknown, "no CRL"},
		{"missing", []string{"http://missing.example/ca.crl"}, statusUnknown, "http://missing.example/ca.crl: HTTP 404"},
		{"not a CRL", []string{"http://garbage.example/ca.crl"}, statusUnknown, "invalid CRL from http://garbage.example/ca.crl"},
		{"expired, then one", []string{"http://expired.example/ca.crl", "https://good.example/ca.crl"}, statusGood, "good"},
		{"missing, then one", []string{"http://missing.example/ca.crl", "https://good.example/ca.crl"}, statusGood, "good"},
	}
	for _, tt := range tests {
		cert := newLeaf(t, &ca, "server", nil, tt.crls)
		if r := checker.checkCRL(cert.cert, ca.cert); r.status != tt.status || !strings.HasPrefix(r.detail, tt.detail) {
			t.Errorf("%s: %+v, want %v %q", tt.name, r, tt.status, tt.detail)
		}
	}
	if n := fetched["https://good.example/ca.crl"]; n != 1 {
		t.Errorf("a CRL fetched %d times, want once", n)
	}
}

// zeros reads as many zero bytes as asked for
type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// A response too big, unreadable or not there is an error
func TestRevocationFetch(t *testing.T) {
	checker := newChecker(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "big.example":
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(zeros{}), Request: r}, nil
		case "broken.example":
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(broken{}), Request: r}, nil
		}
		return nil, errors.New("offline")
	}))
	for url, want := range map[string]string{
		"http://big.example/ca.crl":     fmt.Sprintf("http://big.example/ca.crl: more than %d bytes", maxFetchSize),
		"http://broken.example/ca.crl":  "http://broken.example/ca.crl: broken",
		"http://offline.example/ca.crl": "offline",
	} {
		if _, err := checker.fetch(url, nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", url, err, want)
		}
	}
}

// serialBytes is the serial's DER content: its value, with a leading zero when the top bit
// would otherwise make it negative, as OneCRL and the certificate encode it
func TestSerialBytes(t *testing.T) {
	for _, tt := range []struct {
		serial *big.Int
		want   []byte
	}{
		{big.NewInt(0), []byte{0x00}},
		{big.NewInt(0x7f), []byte{0x7f}},
		{big.NewInt(0x80), []byte{0x00, 0x80}}, // a leading zero keeps it positive
		{big.NewInt(0xff), []byte{0x00, 0xff}},
		{big.NewInt(0x1234), []byte{0x12, 0x34}},
	} {
		if got := serialBytes(tt.serial); !slices.Equal(got, tt.want) {
			t.Errorf("serialBytes(%#x) = %#x, want %#x", tt.serial, got, tt.want)
		}
	}
}

// parseOneCRL reads the records that name both the fields a lookup needs, by serial or by
// key, and skips the rest and the deleted ones; what the signature has to sign is the
// canonical JSON of the records, by id, and the timestamp. Invalid JSON is an error.
func TestParseOneCRL(t *testing.T) {
	list, err := parseOneCRL([]byte(`{"metadata": {"signature": {"x5u": "https://cdn.example/chain", "mode": "p384ecdsa", "signature": "c2ln"}},
		"timestamp": 1700000000000,
		"changes": [
			{"id": "b", "subject": "c3Vi", "pubKeyHash": "aGFzaA==", "last_modified": 1700000000000},
			{"id": "a", "issuerName": "aXNz", "serialNumber": "AQ==", "enabled": true, "details": {"why": "caf\u00e9\n"}},
			{"id": "d", "issuerName": "only-an-issuer", "subject": 1, "pubKeyHash": "aGFzaA=="},
			{"id": "c", "deleted": true, "subject": "ZGVs", "pubKeyHash": "aGFzaA=="}
		]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := list.bySerial["aXNz\x00AQ=="]; !ok || len(list.bySerial) != 1 {
		t.Errorf("bySerial = %v", list.bySerial)
	}
	if _, ok := list.byKey["c3Vi\x00aGFzaA=="]; !ok || len(list.byKey) != 1 {
		t.Errorf("byKey = %v", list.byKey)
	}
	want := `{"data":[{"details":{"why":"caf\u00e9\n"},"enabled":true,"id":"a","issuerName":"aXNz","serialNumber":"AQ=="},` +
		`{"id":"b","last_modified":1700000000000,"pubKeyHash":"aGFzaA==","subject":"c3Vi"},` +
		`{"id":"d","issuerName":"only-an-issuer","pubKeyHash":"aGFzaA==","subject":1}],"last_modified":"1700000000000"}`
	if string(list.signed) != want {
		t.Errorf("signed %s\nwant   %s", list.signed, want)
	}
	if sig := (contentSignature{X5U: "https://cdn.example/chain", Mode: "p384ecdsa", Signature: "c2ln"}); list.signature != sig {
		t.Errorf("signature = %+v", list.signature)
	}
	for _, body := range []string{"not json", `{"changes": [1]}`, `{"changes": []} {}`} {
		if _, err := parseOneCRL([]byte(body)); err == nil || !strings.HasPrefix(err.Error(), "invalid OneCRL JSON") {
			t.Errorf("%s: err = %v", body, err)
		}
	}
}

// OneCRL distrusts a certificate it names by issuer and serial, or by subject and public key
// hash, and no other
func TestOneCRLRevokes(t *testing.T) {
	ca := newCA(t, nil, "Test CA", nil, nil)
	cert, other := newLeaf(t, &ca, "server", nil, nil), newLeaf(t, &ca, "other", nil, nil)
	bySerial := must(parseOneCRL(oneCRLJSON(oneCRLBySerial(cert.cert))))
	byKey := must(parseOneCRL(oneCRLJSON(oneCRLByKey(cert.cert))))
	empty := must(parseOneCRL(oneCRLJSON()))
	if !bySerial.revokes(cert.cert) || bySerial.revokes(other.cert) {
		t.Error("by serial")
	}
	if !byKey.revokes(cert.cert) || byKey.revokes(other.cert) {
		t.Error("by key")
	}
	if empty.revokes(cert.cert) {
		t.Error("an empty list distrusts a certificate")
	}
}

// checkOneCRL fetches the list once and reports a certificate it names as revoked, one it
// doesn't as good (checked, not vouched for), and a list it can't fetch or parse as unknown
func TestCheckOneCRL(t *testing.T) {
	ca := newCA(t, nil, "Test CA", nil, nil)
	cert := newLeaf(t, &ca, "server", nil, nil)
	listed := oneCRLBySerial(cert.cert)
	tests := []struct {
		name      string
		body      string
		status    int
		offline   bool
		chainDown bool // the signer's certificate chain answers HTTP 404
		want      certStatus
		detail    string // the start of it
	}{
		{"not distrusted", string(oneCRLJSON()), http.StatusOK, false, false, statusGood, "not distrusted"},
		{"distrusted", string(oneCRLJSON(listed)), http.StatusOK, false, false, statusRevoked, "distrusted"},
		{"invalid JSON", "garbage", http.StatusOK, false, false, statusUnknown, "not fetched: invalid OneCRL JSON"},
		{"server down", "", http.StatusInternalServerError, false, false, statusUnknown, "not fetched:"},
		{"offline", "", 0, true, false, statusUnknown, "not fetched:"},
		{"signed with another key", string(forgedContentSigner.changeset(listed)), http.StatusOK, false, false, statusUnknown,
			"signature not verified: the signature doesn't match"},
		{"with a record added", strings.Replace(string(oneCRLJSON()), `"changes":[]`,
			`"changes":[{"id":"x","issuerName":"`+listed.IssuerName+`","serialNumber":"`+listed.SerialNumber+`"}]`, 1), http.StatusOK, false, false, statusUnknown,
			"signature not verified: the signature doesn't match"},
		{"with a record removed", strings.Replace(string(oneCRLJSON(listed)), `"changes":[{`, `"changes":[],"removed":[{`, 1), http.StatusOK, false, false, statusUnknown,
			"signature not verified: the signature doesn't match"},
		{"without the signer's certificate chain", string(oneCRLJSON()), http.StatusOK, false, true, statusUnknown,
			"signature not verified: " + contentChainURL + ": HTTP 404"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checker := newChecker(roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch {
				case tt.offline:
					return nil, errors.New("offline")
				case r.URL.String() == contentChainURL && tt.chainDown:
					return httpResponse(r, http.StatusNotFound, ""), nil
				case r.URL.String() == contentChainURL:
					return oneCRLResponse(r, nil), nil
				}
				return httpResponse(r, tt.status, tt.body), nil
			}))
			if r := checker.checkOneCRL(cert.cert); r.status != tt.want || !strings.HasPrefix(r.detail, tt.detail) {
				t.Errorf("%+v, want %v %q", r, tt.want, tt.detail)
			}
		})
	}
}

// A certificate of a server's chain that Mozilla's OneCRL distrusts is refused, even with
// SetAllowUnknown; and when OneCRL can't be fetched, the certificate is left
// unconfirmed and refused unless that's allowed, even though OCSP and its CRL vouch for it
func TestOneCRLRevocation(t *testing.T) {
	t.Run("distrusted", func(t *testing.T) {
		tests := []struct {
			name   string
			record func(s *revocationServers) oneCRLRecord
		}{
			{"the server's, by serial", func(s *revocationServers) oneCRLRecord { return oneCRLBySerial(s.leaves[hosts[0]].cert) }},
			{"the server's, by key", func(s *revocationServers) oneCRLRecord { return oneCRLByKey(s.leaves[hosts[0]].cert) }},
			{"the CA's, by key", func(s *revocationServers) oneCRLRecord { return oneCRLByKey(s.intermediate.cert) }},
		}
		for _, tt := range tests {
			for _, allow := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s, allowing unknown %v", tt.name, allow), func(t *testing.T) {
					s := newRevocationServers(t)
					s.change(func() { s.oneCRLRecords = []oneCRLRecord{tt.record(s)} })
					allowUnknown(t, allow)
					_, err := get(t, hosts[0])
					if !errors.Is(err, ErrRevoked) || s.requests.Load() != 0 {
						t.Errorf("err = %v, %d requests", err, s.requests.Load())
					}
				})
			}
		}
	})
	// A OneCRL that isn't Mozilla's counts as none, even one that distrusts nothing
	for name, tt := range map[string]struct {
		change func(s *revocationServers)
		detail string
	}{
		"unreachable": {func(s *revocationServers) { s.oneCRLDown = true }, "OneCRL: not fetched"},
		"forged":      {func(s *revocationServers) { s.oneCRLForged = true }, "OneCRL: signature not verified: the signature doesn't match"},
	} {
		t.Run(name, func(t *testing.T) {
			for _, allow := range []bool{false, true} {
				t.Run(fmt.Sprintf("allowing unknown %v", allow), func(t *testing.T) {
					s := newRevocationServers(t)
					s.change(func() { tt.change(s) })
					allowUnknown(t, allow)
					out, err := get(t, hosts[0])
					if allow {
						if err != nil || s.requests.Load() != 1 || !strings.Contains(out, tt.detail) {
							t.Errorf("err = %v, %d requests\n%s", err, s.requests.Load(), out)
						}
					} else if !errors.Is(err, ErrUnknown) || !strings.Contains(err.Error(), tt.detail) || s.requests.Load() != 0 {
						t.Errorf("err = %v, %d requests", err, s.requests.Load())
					}
				})
			}
		})
	}
}

// must panics with an error, rather than going on without the value
func TestMust(t *testing.T) {
	want := errors.New("failed")
	defer func() {
		if got := recover(); got != want {
			t.Errorf("recovered %v, want %v", got, want)
		}
	}()
	must(0, want)
}
