package vanmoof

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/mail"
	"strconv"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// IsValidEmail reports whether email is a bare email address, such as user@example.com:
// it's used as is to log in, so a display name, comment or spaces around it don't count.
func IsValidEmail(email string) bool {
	addr, err := mail.ParseAddress(email)
	// net/mail takes a Unicode space, such as a no-break space, for part of the address
	return err == nil && addr.Address == email && strings.TrimSpace(email) == email
}

// IsValidBase64 validates a base64 string
func IsValidBase64(s string) bool {
	if s == "" {
		return false
	}
	_, err := base64.StdEncoding.DecodeString(s)
	return err == nil
}

// IsValidEd25519PublicKey validates an Ed25519 public key
func IsValidEd25519PublicKey(pubkey string) bool {
	if pubkey == "" {
		return false
	}

	// Decode base64
	decoded, err := base64.StdEncoding.DecodeString(pubkey)
	if err != nil {
		return false
	}

	// Ed25519 public keys are 32 bytes
	// Some implementations prefix with a 0x00 byte, making it 33 bytes
	if len(decoded) != ed25519.PublicKeySize && len(decoded) != ed25519.PublicKeySize+1 {
		return false
	}

	// If 33 bytes, check the first byte is 0x00
	if len(decoded) == ed25519.PublicKeySize+1 {
		if decoded[0] != 0x00 {
			return false
		}
	}

	return true
}

// ValidateFrameNumber validates a frame number against a pattern
func ValidateFrameNumber(frameNumber string) bool {
	return frameNumberRegexp.MatchString(frameNumber)
}

// ParseBikeID parses s as a bike's numeric API ID. Only digits count: fmt.Sscanf would
// also read "123abc" as bike 123.
func ParseBikeID(s string) (int, bool) {
	id, err := strconv.ParseUint(s, 10, 31) // 31 bits fit an int everywhere
	return int(id), err == nil
}

// LooksLikeFrameNumber reports whether s could be a frame number of any generation, for
// picking bikes with -bikes. Unlike ValidateFrameNumber it accepts more than the SA5/S6
// formats, since an unknown one does no harm there: it just matches none of the bikes.
func LooksLikeFrameNumber(s string) bool {
	return anyFrameNumberRegexp.MatchString(s)
}

func validateAndShowJWT(tokenString string) {
	fmt.Println("\n[DEBUG] JWT Token Analysis:")

	// Parse without validation first to inspect the token
	parser := jwt.NewParser(jwt.WithoutClaimsValidation())
	token, _, err := parser.ParseUnverified(tokenString, jwt.MapClaims{})

	if err != nil {
		fmt.Printf("[DEBUG] Failed to parse JWT: %v\n", ScrubText(err.Error()))
		return
	}

	// Show header and claims/payload, which -redact hides apart from harmless fields
	header, _ := redactValue(token.Header, "", scopeDefault)
	if headerJSON, err := json.MarshalIndent(header, "[DEBUG]   ", "  "); err == nil {
		fmt.Printf("[DEBUG] JWT Header:\n%s\n", printableLines(string(headerJSON)))
	}
	if claims, ok := token.Claims.(jwt.MapClaims); ok {
		payload, _ := redactValue(map[string]any(claims), "", scopeDefault)
		if claimsJSON, err := json.MarshalIndent(payload, "[DEBUG]   ", "  "); err == nil {
			fmt.Printf("[DEBUG] JWT Payload:\n%s\n", printableLines(string(claimsJSON)))
		}
	}

	// Show signature info: the signature is what makes the token usable, so it's a secret
	parts := strings.Split(tokenString, ".")
	if len(parts) == 3 {
		fmt.Printf("[DEBUG] JWT Signature (base64): %s\n", debugSecret(parts[2][:min(40, len(parts[2]))]+"..."))
	}

	fmt.Println()
}

// caKey is one of VanMoof's certificate signing (CA) public keys
type caKey struct {
	model string // the bikes that trust it, whose certificates it signs: modelSA5 or modelS6
	key   string // hex-encoded 32-byte Ed25519 public key
}

// The models a CA key signs certificates for (caKey.model, CertificateResult.Model)
const (
	modelSA5 = "SA5"
	modelS6  = "S6"
)

// knownCAKeys are VanMoof's certificate signing (CA) public keys. Each signs for one model
// only, so the key that verifies a certificate tells which bike it's for.
var knownCAKeys = []caKey{
	// BLE certificate signing key recovered from the bike; verifies the
	// Ed25519 signature embedded in every certificate.
	{modelSA5, "29b1f31c07d1c63b124057ebe75a0bc0796259722e5dd9a9a9302ae2061184a0"},
	// The S6's: the key its module checks a certificate with before it lets the app log
	// in and unlock.
	{modelS6, "94eddb03d8898edc0be2a588a45dc5983a7b400ddd3e8140adf09dd1860c7007"},
}

// verifyCertificateSignature returns the model of the known CA key the signature verifies
// against, or "" if none. hasKeys is false when no CA keys are configured.
func verifyCertificateSignature(signature, payload []byte) (model string, hasKeys bool) {
	if len(knownCAKeys) == 0 {
		return "", false
	}
	for _, ca := range knownCAKeys {
		pubKeyBytes, err := hex.DecodeString(ca.key)
		if err != nil || len(pubKeyBytes) != ed25519.PublicKeySize {
			continue
		}
		if ed25519.Verify(ed25519.PublicKey(pubKeyBytes), payload, signature) {
			return ca.model, true
		}
	}
	return "", true
}

// validateCertificateSignature prints detailed signature validation (debug mode)
func validateCertificateSignature(signature, payload []byte) {
	fmt.Println("\n[DEBUG] Signature Validation:")

	if len(knownCAKeys) == 0 {
		fmt.Println("  ⚠ No VanMoof CA public keys available for validation")
		fmt.Println("  The signature appears to be a valid Ed25519 signature (64 bytes)")
		fmt.Println("  To validate, we would need VanMoof's Certificate Authority public key")
		return
	}

	// Try each known CA public key
	validated := false
	for i, ca := range knownCAKeys {
		pubKeyBytes, err := hex.DecodeString(ca.key)
		if err != nil || len(pubKeyBytes) != ed25519.PublicKeySize {
			fmt.Printf("  ✗ CA key %d: Invalid format\n", i+1)
			continue
		}

		pubKey := ed25519.PublicKey(pubKeyBytes)
		if ed25519.Verify(pubKey, payload, signature) {
			fmt.Printf("  ✓ Signature VALID with CA key %d, the %s's\n", i+1, ca.model)
			fmt.Printf("    CA Public Key: %x\n", pubKeyBytes)
			validated = true
			break
		}
	}

	if !validated {
		fmt.Println("  ✗ Signature validation failed with all known CA keys")
	}
}

// validateUUID validates that the byte array is a valid UUID
func validateUUID(uuid []byte) bool {
	if len(uuid) != 16 {
		return false
	}

	// Check version field (byte 6, high nibble should be 1-8, the versions of RFC 9562)
	version := uuid[6] >> 4
	if version < 1 || version > 8 {
		return false
	}

	// Check variant field (byte 8, high 2 bits should be 10)
	variant := uuid[8] >> 6
	return variant == 0b10
}
