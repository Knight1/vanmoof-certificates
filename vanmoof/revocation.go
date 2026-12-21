package vanmoof

import "github.com/Knight1/vanmoof-certificates/vanmoof/revocation"

// ErrRevoked is wrapped by the error of a request to a server whose TLS certificate, or a CA
// certificate it chains to, OCSP, a CRL or Mozilla's OneCRL reports as revoked. The request
// isn't sent.
var ErrRevoked = revocation.ErrRevoked

// ErrRevocationUnknown is wrapped by the error of a request to a server for whose TLS
// certificate, or a CA certificate it chains to, neither OCSP nor a CRL confirms that it
// isn't revoked, or whose OneCRL couldn't be fetched or isn't signed by Mozilla, e.g. as
// the CA's or Mozilla's servers can't be reached. The request isn't sent, unless
// SetAllowUnknownRevocation allows it.
var ErrRevocationUnknown = revocation.ErrUnknown

// SetAllowUnknownRevocation sets whether a request goes out to a server for whose TLS
// certificate neither OCSP nor a CRL confirms that it isn't revoked, or whose OneCRL
// couldn't be fetched or verified (see ErrRevocationUnknown). One reported as revoked is
// refused either way.
func SetAllowUnknownRevocation(allow bool) {
	revocation.SetAllowUnknown(allow)
}
