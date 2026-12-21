package revocation

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"maps"
	"reflect"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

// Whatever OCSP answers about a revoked certificate, it's never good: not a response for
// another certificate, from another CA, from a certificate of the CA's that isn't for OCSP,
// or that isn't current, nor anything made of them. Only the CA's signature, or that of a
// responder it authorized, makes a response count, and that can't be forged.
func FuzzOCSPResponse(f *testing.F) {
	ca := newCA(f, nil, "Test CA", nil, nil)
	cert, other := newLeaf(f, &ca, "server", nil, nil), newLeaf(f, &ca, "other", nil, nil)
	responder := issue(f, &ca, &x509.Certificate{Subject: pkix.Name{CommonName: "Responder"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}})
	site := issue(f, &ca, &x509.Certificate{Subject: pkix.Name{CommonName: "Another site"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	revoked := ocsp.Response{Status: ocsp.Revoked, SerialNumber: cert.cert.SerialNumber, RevokedAt: time.Now().Add(-time.Hour)}
	good := ocsp.Response{Status: ocsp.Good, SerialNumber: cert.cert.SerialNumber}
	anHourAgo := time.Now().Add(-time.Hour)
	for _, seed := range [][]byte{
		ocspAnswer(ca, nil, revoked),
		ocspAnswer(ca, &responder, revoked),
		ocspAnswer(ca, nil, ocsp.Response{Status: ocsp.Good, SerialNumber: other.cert.SerialNumber}),
		ocspAnswer(ca, &site, good),
		ocspAnswer(newCA(f, nil, "Another CA", nil, nil), nil, good),
		ocspAnswer(ca, nil, ocsp.Response{Status: ocsp.Good, SerialNumber: cert.cert.SerialNumber, ThisUpdate: anHourAgo.Add(-time.Hour), NextUpdate: anHourAgo}),
		ocspAnswer(ca, nil, ocsp.Response{Status: ocsp.Good, SerialNumber: cert.cert.SerialNumber, ThisUpdate: anHourAgo}),
		ocspAnswer(ca, nil, ocsp.Response{Status: ocsp.Unknown, SerialNumber: cert.cert.SerialNumber}),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, response []byte) {
		if r := ocspResult(response, cert.cert, ca.cert); r.status == statusGood {
			t.Errorf("a revoked certificate is good: %+v", r)
		}
	})
}

// Whatever CRL a revoked certificate's URL serves, it's never good: not one from another
// CA, one from before it was revoked, one for other certificates of the CA's (another part
// of its CRL, CA certificates, some revocation reasons, other CAs' too), or one with a
// critical extension this package doesn't know (a delta CRL's), nor anything made of them
func FuzzCRL(f *testing.F) {
	const crlURL = "http://ca.example/1.crl"
	ca := newCA(f, nil, "Test CA", nil, nil)
	cert := newLeaf(f, &ca, "server", nil, []string{crlURL})
	anHourAgo := time.Now().Add(-time.Hour)
	revoked := []x509.RevocationListEntry{{SerialNumber: cert.cert.SerialNumber, RevocationTime: anHourAgo}}
	with := func(extensions ...pkix.Extension) []byte {
		return crlOf(ca, x509.RevocationList{ExtraExtensions: extensions})
	}
	for _, seed := range [][]byte{
		crlOf(ca, x509.RevocationList{RevokedCertificateEntries: revoked}),
		crlOf(ca, x509.RevocationList{RevokedCertificateEntries: revoked, ExtraExtensions: []pkix.Extension{idpExtension(fullName(uri(crlURL)), onlyContainsUserCerts)}}),
		crlOf(newCA(f, nil, "Another CA", nil, nil), x509.RevocationList{}),
		crlOf(ca, x509.RevocationList{ThisUpdate: anHourAgo.Add(-time.Hour), NextUpdate: anHourAgo}),
		with(idpExtension(fullName(uri("http://ca.example/2.crl")))),
		with(idpExtension(nil, onlyContainsCACerts)),
		with(idpExtension(nil, onlySomeReasons)),
		with(idpExtension(nil, indirectCRL)),
		with(pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: must(asn1.Marshal(1))}), // deltaCRLIndicator
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, der []byte) {
		crl, err := x509.ParseRevocationList(der)
		if err != nil {
			return
		}
		if r := crlResult(crl, crlURL, cert.cert, ca.cert); r.status == statusGood {
			t.Errorf("a revoked certificate is good: %+v", r)
		}
	})
}

// Whatever bytes Firefox Remote Settings serves as OneCRL, parsing them never panics; no
// input can distrust a certificate whose random key and serial it can't name; the list
// distrusts exactly what the content its signature has to sign names, so nothing the
// signature doesn't cover counts; and that content checks out only if it's what the test's
// content signer signed
func FuzzOneCRL(f *testing.F) {
	ca := newCA(f, nil, "Test CA", nil, nil)
	listed := newLeaf(f, &ca, "server", nil, nil)
	unlisted := newLeaf(f, &ca, "unlisted", nil, nil) // not named by any seed, so never distrusted
	signed := make(map[string]bool)                   // the content the seeds signed
	for _, seed := range [][]byte{
		oneCRLJSON(),
		oneCRLJSON(oneCRLBySerial(listed.cert)),
		oneCRLJSON(oneCRLByKey(listed.cert), oneCRLBySerial(listed.cert)),
		forgedContentSigner.changeset(oneCRLByKey(listed.cert)),
		[]byte(`{"changes":[{"id":"a","issuerName":"!!","serialNumber":"!!"},{"id":"b","deleted":true,"subject":"c3Vi","pubKeyHash":"aGFzaA=="}]}`),
		[]byte(`{"changes":[{"subject":"","pubKeyHash":""},null,{"id":1,"deleted":"true","subject":"c3Vi","Subject":"x","pubKeyHash":"aGFzaA==","subject":"dup"}]}`),
		[]byte(`{"metadata":{"signature":{"mode":"p384ecdsa","signature":"=="}},"timestamp":"1","changes":[]}`),
		[]byte("garbage"),
	} {
		f.Add(seed)
		if list, err := parseOneCRL(seed); err == nil && checkOneCRLSignature(list) == nil {
			signed[string(list.signed)] = true
		}
	}
	if len(signed) != 3 {
		f.Fatalf("%d of the seeds check out, want the 3 the test's signer signed", len(signed))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		list, err := parseOneCRL(body)
		if err != nil {
			return
		}
		if list.revokes(unlisted.cert) {
			t.Errorf("a certificate no input can name is distrusted")
		}
		var content struct {
			Data []map[string]any `json:"data"`
		}
		decoder := json.NewDecoder(bytes.NewReader(list.signed))
		decoder.UseNumber()
		if err := decoder.Decode(&content); err != nil {
			t.Fatalf("the signed content %s: %v", list.signed, err)
		}
		bySerial, byKey := make(map[string]struct{}), make(map[string]struct{})
		for _, rec := range content.Data {
			if rec["deleted"] == true {
				t.Errorf("a deleted record is signed: %v", rec)
			}
			if issuer, serial := text(rec["issuerName"]), text(rec["serialNumber"]); issuer != "" && serial != "" {
				bySerial[issuer+"\x00"+serial] = struct{}{}
			}
			if subject, hash := text(rec["subject"]), text(rec["pubKeyHash"]); subject != "" && hash != "" {
				byKey[subject+"\x00"+hash] = struct{}{}
			}
		}
		if !maps.Equal(bySerial, list.bySerial) || !maps.Equal(byKey, list.byKey) {
			t.Errorf("the list distrusts %v and %v, the signed content names %v and %v", list.bySerial, list.byKey, bySerial, byKey)
		}
		if checkOneCRLSignature(list) == nil && !signed[string(list.signed)] {
			t.Errorf("content the test's signer never signed checks out: %s", list.signed)
		}
	})
}

// checkOneCRLSignature checks the list's signature, with testContentSigner's chain and root
func checkOneCRLSignature(list *oneCRL) error {
	return checkContentSignature(list.signed, list.signature, testContentSigner.chain, testContentSigner.pool(), time.Now())
}

// Whatever JSON the canonical form is made of, it's printable ASCII, valid JSON of the same
// value, and its own canonical form
func FuzzCanonicalJSON(f *testing.F) {
	for _, seed := range []string{
		`{ "b": [1, 2.50, -0, 1e3], "a": {"z": null, "é": true, "B": false} }`,
		`"quote \" backslash \\ /\b\f\n\r\t \u0000 \u001f \u007f \ud83d\ude00 \ud800 \u2028"`,
		"\"\xff caf\xc3\xa9\"",
		`[[], {}, "", 0, {"": {"": []}}]`,
		string(oneCRLJSON(oneCRLRecord{IssuerName: "aXNz", SerialNumber: "AQ=="})),
		"garbage",
	} {
		f.Add([]byte(seed))
	}
	decode := func(b []byte) (any, error) {
		var v any
		decoder := json.NewDecoder(bytes.NewReader(b))
		decoder.UseNumber()
		return v, decoder.Decode(&v)
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		v, err := decode(in)
		if err != nil {
			return
		}
		out := canonicalJSON(v)
		if i := bytes.IndexFunc(out, func(r rune) bool { return r < 0x20 || r >= 0x7f }); i >= 0 {
			t.Errorf("%q isn't printable ASCII at %d", out, i)
		}
		again, err := decode(out)
		if err != nil || !reflect.DeepEqual(again, v) {
			t.Fatalf("%s decodes to %#v (%v), not %#v", out, again, err, v)
		}
		if twice := canonicalJSON(again); !bytes.Equal(twice, out) {
			t.Errorf("canonical %s, then %s", out, twice)
		}
	})
}
