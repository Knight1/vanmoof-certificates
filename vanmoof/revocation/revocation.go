// Package revocation checks the TLS certificates of the servers that requests go to for
// revocation, with OCSP, CRLs and Mozilla's OneCRL
package revocation

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ocsp"
)

// Before a request goes out, the TLS certificate of the server it goes to, and each CA
// certificate it chains to (but the root), is checked for revocation: with OCSP (the
// response the server staples, or else the CA's responder), with its CRL, and against
// Mozilla's OneCRL, the certificates and keys Firefox distrusts (fetched once a run, and
// only counted if Mozilla signed it). A certificate OCSP, a CRL or OneCRL reports as
// revoked is refused. So is one left unconfirmed: neither OCSP nor a CRL vouches for it and
// it isn't short-lived, or OneCRL couldn't be fetched or verified, so a distrusted key
// might slip through. SetAllowUnknown connects anyway. OneCRL matters because a compromised
// CA can forge its own OCSP and CRL but can't take itself off Firefox's list. Each certificate is checked once, and the
// connections are kept alive.

// ErrRevoked is wrapped by the error of a request to a server whose TLS certificate, or a CA
// certificate it chains to, OCSP, a CRL or Mozilla's OneCRL reports as revoked. The request
// isn't sent.
var ErrRevoked = errors.New("vanmoof: TLS certificate revoked")

// ErrUnknown is wrapped by the error of a request to a server for whose TLS
// certificate, or a CA certificate it chains to, neither OCSP nor a CRL confirms that it
// isn't revoked, or whose OneCRL couldn't be fetched or isn't signed by Mozilla, e.g. as
// the CA's or Mozilla's servers can't be reached. The request isn't sent, unless
// SetAllowUnknown allows it.
var ErrUnknown = errors.New("vanmoof: TLS certificate revocation unknown")

var allowUnknownRevocation atomic.Bool

// SetAllowUnknown sets whether a request goes out to a server for whose TLS
// certificate neither OCSP nor a CRL confirms that it isn't revoked, or whose OneCRL
// couldn't be fetched or verified (see ErrUnknown). One reported as revoked is
// refused either way.
func SetAllowUnknown(allow bool) {
	allowUnknownRevocation.Store(allow)
}

const (
	// fetchTimeout limits each fetch of an OCSP response, CRL or OneCRL
	fetchTimeout = 10 * time.Second
	// maxFetchSize limits the size of an OCSP response, CRL or OneCRL
	maxFetchSize = 32 << 20
	// clockSkew is how far the clocks of a CA and this computer may disagree
	clockSkew = 5 * time.Minute
)

// oneCRLURL is Mozilla's OneCRL, the certificates and keys Firefox distrusts, which Firefox
// Remote Settings serves as JSON, with its content signature: the records, the timestamp
// and the signature in one response, so they can't be from different versions of the list.
// (_expected is the timestamp the client expects; any one will do, as a CDN cache key.)
// A var so a test can point it at a local server.
var oneCRLURL = "https://firefox.settings.services.mozilla.com/v1/buckets/security-state/collections/onecrl/changeset?_expected=0"

var (
	checkedMu   sync.Mutex
	checkedBase http.RoundTripper // the transport checked is a copy of
	checked     *http.Transport
	checker     *Checker
)

// Transport returns the transport for requests over base, which is
// http.DefaultTransport: if it's an *http.Transport, a copy of it whose TLS connections
// check the server's certificates for revocation, the same one as long as base is, so its
// connections are kept alive and each certificate is checked once. Any other base, such as
// a test's, is used as it is, without a checker.
func Transport(base http.RoundTripper) (http.RoundTripper, *Checker) {
	t, ok := base.(*http.Transport)
	if !ok {
		return base, nil
	}
	checkedMu.Lock()
	defer checkedMu.Unlock()
	if base != checkedBase {
		checkedBase, checker, checked = base, newChecker(base), t.Clone()
		checked.TLSClientConfig = cmp.Or(checked.TLSClientConfig, new(tls.Config))
		checked.TLSClientConfig.VerifyConnection = checker.verifyConnection
		checked.TLSHandshakeTimeout += 2 * fetchTimeout // the check is part of the handshake
	}
	return checked, checker
}

// certStatus is what a check found out about a certificate
type certStatus int

const (
	statusUnknown certStatus = iota // nothing confirmed
	statusGood                      // not revoked
	statusRevoked
)

// checkResult is what OCSP or a CRL says about a certificate, with the details for messages
type checkResult struct {
	status certStatus
	detail string
}

// revocation is what the checks found out about a certificate
type revocation struct {
	once       sync.Once
	name       string
	ocsp, crl  checkResult
	onecrl     checkResult // Mozilla's OneCRL; never vouches for a certificate, only distrusts
	shortLived bool        // see shortLived
	printed    atomic.Bool // whether debug output showed it
}

// status is revoked if any check reports it; else unknown if OneCRL couldn't be fetched or
// verified, as a distrusted key might have slipped through; else good if OCSP or a CRL confirms it, or
// the certificate is short-lived. OneCRL alone never makes a certificate good: it lists what
// Firefox distrusts, so a certificate it doesn't name may still be revoked by its own CA.
func (r *revocation) status() certStatus {
	switch {
	case r.ocsp.status == statusRevoked || r.crl.status == statusRevoked || r.onecrl.status == statusRevoked:
		return statusRevoked
	case r.onecrl.status == statusUnknown:
		return statusUnknown
	case r.ocsp.status == statusGood || r.crl.status == statusGood || r.shortLived:
		return statusGood
	}
	return statusUnknown
}

// shortLived reports whether cert is valid for 7 days at most, and names neither an OCSP
// responder nor a CRL: a CA may issue such a certificate without either, as it expires
// before a revocation would make a difference (CA/Browser Forum Baseline Requirements,
// 4.9.1.1). Whichever CA VanMoof's servers use next, that's no reason to refuse them.
func shortLived(cert *x509.Certificate) bool {
	return len(cert.OCSPServer) == 0 && len(cert.CRLDistributionPoints) == 0 && cert.NotAfter.Sub(cert.NotBefore) < 7*24*time.Hour
}

func (r *revocation) String() string {
	return fmt.Sprintf("%s (OCSP: %s; CRL: %s; OneCRL: %s)", r.name, r.ocsp.detail, r.crl.detail, r.onecrl.detail)
}

// Checker checks TLS certificates for revocation, each once, and fetches the OCSP
// responses and CRLs it needs with client, each CRL once
type Checker struct {
	client *http.Client
	mu     sync.Mutex
	certs  map[[sha256.Size]byte]*revocation // by the certificate's SHA-256
	crls   map[string]*crlFetch              // by URL

	onecrlOnce sync.Once // Mozilla's OneCRL, fetched once for the whole run
	onecrl     *oneCRL
	onecrlErr  error
}

// crlFetch is the CRL at a URL, fetched once
type crlFetch struct {
	once sync.Once
	crl  *x509.RevocationList
	err  error
}

func newChecker(transport http.RoundTripper) *Checker {
	return &Checker{
		client: &http.Client{Transport: transport, Timeout: fetchTimeout},
		certs:  make(map[[sha256.Size]byte]*revocation),
		crls:   make(map[string]*crlFetch),
	}
}

// verifyConnection is the TLS connections' VerifyConnection: it refuses a server whose
// certificate, or a CA certificate it chains to, is revoked, or not confirmed not to be,
// unless that's allowed
func (c *Checker) verifyConnection(cs tls.ConnectionState) error {
	if len(cs.VerifiedChains) == 0 {
		// Only without certificate verification (InsecureSkipVerify): there's no issuer to
		// check the certificates with
		if allowUnknownRevocation.Load() {
			return nil
		}
		return fmt.Errorf("%w: %s (the certificate chain wasn't verified)", ErrUnknown, cs.ServerName)
	}
	for _, r := range c.check(cs.VerifiedChains[0], cs.OCSPResponse) {
		switch r.status() {
		case statusRevoked:
			return fmt.Errorf("%w: %s", ErrRevoked, r)
		case statusUnknown:
			if !allowUnknownRevocation.Load() {
				return fmt.Errorf("%w: %s; -allow-unknown-revocation connects anyway", ErrUnknown, r)
			}
		}
	}
	return nil
}

// check returns what the checks found out about each certificate of chain but its root,
// checking each the first time only; staple is the server's OCSP response for the first
func (c *Checker) check(chain []*x509.Certificate, staple []byte) []*revocation {
	results := make([]*revocation, len(chain)-1)
	var wg sync.WaitGroup
	for i := range results {
		r := c.entry(chain[i])
		results[i] = r
		wg.Go(func() {
			r.once.Do(func() {
				var stapled []byte
				if i == 0 {
					stapled = staple // it's the server's own certificate's
				}
				var checks sync.WaitGroup
				checks.Go(func() { r.ocsp = c.checkOCSP(chain[i], chain[i+1], stapled) })
				checks.Go(func() { r.crl = c.checkCRL(chain[i], chain[i+1]) })
				checks.Go(func() { r.onecrl = c.checkOneCRL(chain[i]) })
				checks.Wait()
				r.shortLived = shortLived(chain[i])
			})
		})
	}
	wg.Wait()
	return results
}

// entry returns what the checks found out, or will, about cert
func (c *Checker) entry(cert *x509.Certificate) *revocation {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := sha256.Sum256(cert.Raw)
	r, ok := c.certs[key]
	if !ok {
		r = &revocation{name: cmp.Or(cert.Subject.CommonName, strings.Join(cert.DNSNames, ", "))}
		c.certs[key] = r
	}
	return r
}

// Report returns a line for each of the connection's certificates, on what the checks found
// out about it, the first time only (for debug output). The certificates' names in it are
// theirs, so it has to be escaped for a terminal.
func (c *Checker) Report(cs *tls.ConnectionState) []string {
	if len(cs.VerifiedChains) == 0 {
		return nil // not checked, as allowed
	}
	var lines []string
	chain := cs.VerifiedChains[0]
	for _, cert := range chain[:len(chain)-1] {
		if r := c.entry(cert); !r.printed.Swap(true) {
			verdict := "not revoked"
			switch {
			case r.status() != statusGood:
				verdict = "not confirmed, connected anyway (-allow-unknown-revocation)"
			case r.shortLived:
				verdict = "short-lived, so there's no revocation to check"
			}
			lines = append(lines, fmt.Sprintf("TLS certificate %s: %s", r, verdict))
		}
	}
	return lines
}

// checkOCSP asks OCSP about cert, which issuer issued: the response the server stapled, if
// it's usable, and else the CA's responders
func (c *Checker) checkOCSP(cert, issuer *x509.Certificate, staple []byte) checkResult {
	result := checkResult{detail: "no responder"}
	if len(staple) > 0 {
		if result = ocspResult(staple, cert, issuer); result.status != statusUnknown {
			result.detail += ", stapled"
			return result
		}
		result.detail = "stapled response: " + result.detail
	}
	request := must(ocsp.CreateRequest(cert, issuer, nil))
	for _, url := range cert.OCSPServer {
		response, err := c.fetch(url, request)
		if err != nil {
			result.detail = err.Error()
			continue
		}
		if result = ocspResult(response, cert, issuer); result.status != statusUnknown {
			return result
		}
	}
	return result
}

// ocspResult is what the OCSP response der says about cert: if issuer signed it, or a
// responder issuer authorized for OCSP, and it's current
func ocspResult(der []byte, cert, issuer *x509.Certificate) checkResult {
	resp, err := ocsp.ParseResponseForCert(der, cert, issuer)
	if err != nil {
		return checkResult{detail: "invalid response: " + err.Error()}
	}
	now := time.Now()
	// The parser checks that issuer signed the responder's certificate, but not that it's
	// for OCSP: any certificate of the CA's, such as another site's, could vouch for cert
	if resp.Certificate != nil && (!slices.Contains(resp.Certificate.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning) ||
		!current(resp.Certificate.NotBefore, resp.Certificate.NotAfter, now)) {
		return checkResult{detail: "the responder's certificate isn't one for OCSP"}
	}
	if !current(resp.ThisUpdate, resp.NextUpdate, now) {
		return checkResult{detail: "response not current"}
	}
	switch resp.Status {
	case ocsp.Good:
		return checkResult{statusGood, "good"}
	case ocsp.Revoked:
		return checkResult{statusRevoked, "revoked on " + resp.RevokedAt.Format(time.DateOnly)}
	}
	return checkResult{detail: "the responder doesn't know it"}
}

// current reports whether a response or CRL valid from thisUpdate to nextUpdate is valid
// now. One without nextUpdate never is: as the zero time, that's long past.
func current(thisUpdate, nextUpdate, now time.Time) bool {
	return !thisUpdate.After(now.Add(clockSkew)) && !now.After(nextUpdate.Add(clockSkew))
}

// checkCRL looks cert up in the CRLs it names (LDAP ones aside), which issuer signs
func (c *Checker) checkCRL(cert, issuer *x509.Certificate) checkResult {
	result := checkResult{detail: "no CRL"}
	for _, url := range cert.CRLDistributionPoints {
		if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
			continue
		}
		crl, err := c.crl(url)
		if err != nil {
			result.detail = err.Error()
			continue
		}
		if result = crlResult(crl, url, cert, issuer); result.status != statusUnknown {
			return result
		}
	}
	return result
}

// crl returns the CRL at url, fetching it the first time only
func (c *Checker) crl(url string) (*x509.RevocationList, error) {
	c.mu.Lock()
	f, ok := c.crls[url]
	if !ok {
		f = new(crlFetch)
		c.crls[url] = f
	}
	c.mu.Unlock()
	f.once.Do(func() {
		var der []byte
		if der, f.err = c.fetch(url, nil); f.err == nil {
			if f.crl, f.err = x509.ParseRevocationList(der); f.err != nil {
				f.err = fmt.Errorf("invalid CRL from %s: %w", url, f.err)
			}
		}
	})
	return f.crl, f.err
}

// fetch returns the body of url's response: to a GET, or with an OCSP request, a POST
func (c *Checker) fetch(url string, ocspRequest []byte) ([]byte, error) {
	var resp *http.Response
	var err error
	if ocspRequest == nil {
		resp, err = c.client.Get(url)
	} else {
		resp, err = c.client.Post(url, "application/ocsp-request", bytes.NewReader(ocspRequest))
	}
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFetchSize+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", url, err)
	}
	if len(body) > maxFetchSize {
		return nil, fmt.Errorf("%s: more than %d bytes", url, maxFetchSize)
	}
	return body, nil
}

// crlResult is what crl, fetched from url, says about cert: if issuer signed it, it's
// current, and it covers cert
func crlResult(crl *x509.RevocationList, url string, cert, issuer *x509.Certificate) checkResult {
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return checkResult{detail: fmt.Sprintf("%s isn't signed by the issuer: %v", url, err)}
	}
	if !current(crl.ThisUpdate, crl.NextUpdate, time.Now()) {
		return checkResult{detail: url + " isn't current"}
	}
	if !crlCovers(crl, url, cert) {
		return checkResult{detail: url + " doesn't cover the certificate"}
	}
	for _, e := range crl.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(cert.SerialNumber) == 0 {
			return checkResult{statusRevoked, "revoked on " + e.RevocationTime.Format(time.DateOnly)}
		}
	}
	return checkResult{statusGood, "good"}
}

// oidIssuingDistributionPoint is the CRL extension that says which certificates the CRL
// covers: when the CA splits its revoked certificates over several CRLs, for example
var oidIssuingDistributionPoint = asn1.ObjectIdentifier{2, 5, 29, 28}

// issuingDistributionPoint is that extension (RFC 5280, 5.2.5)
type issuingDistributionPoint struct {
	DistributionPoint          asn1.RawValue  `asn1:"optional,tag:0"` // a DistributionPointName
	OnlyContainsUserCerts      bool           `asn1:"optional,tag:1"`
	OnlyContainsCACerts        bool           `asn1:"optional,tag:2"`
	OnlySomeReasons            asn1.BitString `asn1:"optional,tag:3"`
	IndirectCRL                bool           `asn1:"optional,tag:4"`
	OnlyContainsAttributeCerts bool           `asn1:"optional,tag:5"`
}

// crlCovers reports whether crl, fetched from url, covers cert: it has no critical extension
// this package doesn't know, and if it's for some of the issuer's certificates only, cert
// is one of them. Without that, the CRL of other certificates could vouch for cert.
func crlCovers(crl *x509.RevocationList, url string, cert *x509.Certificate) bool {
	for _, e := range crl.RevokedCertificateEntries {
		if slices.ContainsFunc(e.Extensions, func(ext pkix.Extension) bool { return ext.Critical }) {
			return false
		}
	}
	for _, ext := range crl.Extensions {
		switch {
		case ext.Id.Equal(oidIssuingDistributionPoint):
			if !idpCovers(ext.Value, url, cert) {
				return false
			}
		case ext.Critical:
			return false
		}
	}
	return true
}

// idpCovers reports whether a CRL with the issuingDistributionPoint der, fetched from url,
// covers cert: the extension names url (if it names any), and doesn't limit the CRL to
// certificates of another kind, some revocation reasons, or other issuers
func idpCovers(der []byte, url string, cert *x509.Certificate) bool {
	var idp issuingDistributionPoint
	if rest, err := asn1.Unmarshal(der, &idp); err != nil || len(rest) > 0 {
		return false
	}
	if idp.OnlySomeReasons.BitLength > 0 || idp.IndirectCRL || idp.OnlyContainsAttributeCerts ||
		idp.OnlyContainsUserCerts && cert.IsCA || idp.OnlyContainsCACerts && !cert.IsCA {
		return false
	}
	return len(idp.DistributionPoint.FullBytes) == 0 || slices.Contains(distributionPointURLs(idp.DistributionPoint.Bytes), url)
}

// distributionPointURLs returns the URLs of a DistributionPointName: those of its fullName
func distributionPointURLs(der []byte) []string {
	var fullName asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &fullName); err != nil || len(rest) > 0 || fullName.Class != asn1.ClassContextSpecific || fullName.Tag != 0 {
		return nil
	}
	var urls []string
	for names := fullName.Bytes; len(names) > 0; {
		var name asn1.RawValue
		var err error
		if names, err = asn1.Unmarshal(names, &name); err != nil {
			return nil
		}
		if name.Class == asn1.ClassContextSpecific && name.Tag == 6 { // uniformResourceIdentifier
			urls = append(urls, string(name.Bytes))
		}
	}
	return urls
}

// oneCRL is Mozilla's OneCRL: the certificates and keys Firefox distrusts, as two sets to
// look a certificate up in. It never vouches for a certificate, only distrusts one.
type oneCRL struct {
	bySerial  map[string]struct{} // base64(issuer DN) + NUL + base64(serial): a specific certificate
	byKey     map[string]struct{} // base64(subject DN) + NUL + base64(SHA-256 of the SPKI): a key
	signed    []byte              // what signature has to sign for the list to be Mozilla's
	signature contentSignature
}

// parseOneCRL parses the changeset Firefox Remote Settings serves: {"metadata": {"signature":
// {...}}, "timestamp": N, "changes": [record, ...]}. A record names a certificate by its
// "issuerName" and "serialNumber", or a key by its "subject" and "pubKeyHash" (the hash of
// its public key info). The records are read from what the signature signs, the canonical
// JSON of {"data": the records but deleted ones, by "id", "last_modified": "N"}, so nothing
// the signature doesn't cover can distrust a certificate, or keep one from being distrusted.
func parseOneCRL(body []byte) (*oneCRL, error) {
	var doc struct {
		Metadata struct {
			Signature contentSignature `json:"signature"`
		} `json:"metadata"`
		Timestamp json.Number      `json:"timestamp"`
		Changes   []map[string]any `json:"changes"`
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(&doc); err != nil {
		return nil, fmt.Errorf("invalid OneCRL JSON: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("invalid OneCRL JSON: more after the changeset")
	}
	records := slices.DeleteFunc(doc.Changes, func(rec map[string]any) bool { return rec["deleted"] == true })
	slices.SortStableFunc(records, func(a, b map[string]any) int { return strings.Compare(text(a["id"]), text(b["id"])) })
	data := make([]any, len(records))
	list := &oneCRL{bySerial: make(map[string]struct{}), byKey: make(map[string]struct{}), signature: doc.Metadata.Signature}
	for i, rec := range records {
		data[i] = rec
		if issuer, serial := text(rec["issuerName"]), text(rec["serialNumber"]); issuer != "" && serial != "" {
			list.bySerial[issuer+"\x00"+serial] = struct{}{}
		}
		if subject, hash := text(rec["subject"]), text(rec["pubKeyHash"]); subject != "" && hash != "" {
			list.byKey[subject+"\x00"+hash] = struct{}{}
		}
	}
	list.signed = canonicalJSON(map[string]any{"data": data, "last_modified": doc.Timestamp.String()})
	return list, nil
}

// text is v if it's a string, or else ""
func text(v any) string {
	s, _ := v.(string)
	return s
}

// revokes reports whether OneCRL distrusts cert: by its issuer and serial, or by its subject
// and the hash of its public key info, which distrusts the key whatever certificate holds it
func (l *oneCRL) revokes(cert *x509.Certificate) bool {
	issuer := base64.StdEncoding.EncodeToString(cert.RawIssuer)
	if _, ok := l.bySerial[issuer+"\x00"+base64.StdEncoding.EncodeToString(serialBytes(cert.SerialNumber))]; ok {
		return true
	}
	subject := base64.StdEncoding.EncodeToString(cert.RawSubject)
	hash := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	_, ok := l.byKey[subject+"\x00"+base64.StdEncoding.EncodeToString(hash[:])]
	return ok
}

// serialBytes is the DER content octets of serial, the way OneCRL (and the certificate it
// came from) encodes a serial number: the INTEGER's value, with a leading zero byte when its
// top bit would otherwise make it negative. Marshaling a big.Int as ASN.1 can't fail here.
func serialBytes(serial *big.Int) []byte {
	var raw asn1.RawValue
	must(asn1.Unmarshal(must(asn1.Marshal(serial)), &raw))
	return raw.Bytes
}

// distrust returns Mozilla's OneCRL, fetched, parsed and its signature checked once for the
// whole run. One whose signature doesn't check out is an error, as it may not be Mozilla's.
func (c *Checker) distrust() (*oneCRL, error) {
	c.onecrlOnce.Do(func() {
		body, err := c.fetch(oneCRLURL, nil)
		var list *oneCRL
		if err == nil {
			list, err = parseOneCRL(body)
		}
		if err != nil {
			c.onecrlErr = fmt.Errorf("not fetched: %w", err)
		} else if err = c.verifyContentSignature(list.signed, list.signature); err != nil {
			c.onecrlErr = fmt.Errorf("signature not verified: %w", err)
		} else {
			c.onecrl = list
		}
	})
	return c.onecrl, c.onecrlErr
}

// checkOneCRL looks cert up in Mozilla's OneCRL. "Not distrusted" is good only in that the
// list was checked; status doesn't treat it as confirming the certificate isn't revoked, as
// OneCRL lists only what Firefox distrusts.
func (c *Checker) checkOneCRL(cert *x509.Certificate) checkResult {
	list, err := c.distrust()
	if err != nil {
		return checkResult{detail: err.Error()}
	}
	if list.revokes(cert) {
		return checkResult{statusRevoked, "distrusted"}
	}
	return checkResult{statusGood, "not distrusted"}
}

// must returns v, and panics if err isn't nil: for calls that can't fail with the arguments
// this package gives them, such as encoding an OCSP request
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
