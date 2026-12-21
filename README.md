# vanmoof-certificates

A Go tool to fetch and parse VanMoof SA5 and Series 6 bike certificates.  
This tool authenticates with VanMoof's API, retrieves your bikes, generates Ed25519 key pairs, and creates certificates for your SA5 or later bikes.  
Currently this is the SA5 and SA6 bikes. So to list it S5, A5, Series 6, Series 6 Open.    

If the RegEx does not match your Bikes Framenumber, open a PR, Issue or contact me.  
When you share output, run with `-debug -redact`: it hides your tokens, keys and personal data.  
If you have a Series 6 (Open) and you want to invite me as a guest, just contact me :)  
Pull Requests are welcome! ❤️

## Features

- Authenticate with VanMoof API with token cache (auth token, app token, refresh token) or username/password, logging in again automatically if the server rejects cached tokens
- Saves your key pair, the certificates, BLE keys, bike messages and `getCustomerData` response in its cache, a folder in your config directory such as `~/.config/vanmoof-certificates` rather than in your home directory (encrypted with `VANMOOF_CACHE_KEY`, or unencrypted only if you accept that with `-cleartext-keys`), and requests every certificate for the saved key pair, so a BLE app needs the private key only once (`-new-key` makes a new one, `-show-saved` shows what's saved)
- Retrieve and filter SA5 and S6 bikes from your account
- List, accept and decline bike sharing invitations (`-invitations`)
- Lists S6 bikes, your own included, and shared/guest bikes via VanMoof's Vehicle Registry API, the only API that has S6s (`getCustomerData` leaves them out); debug mode shows how long each is shared
- Generate Ed25519 key pairs
- Create and parse bike certificates
- Generate a self-signed certificate with a key of your own from a JSON config (`-generate`): advanced, for a bike whose module firmware you've changed to trust your key, since a stock bike trusts only VanMoof's
- Show the BLE encryption key of S2/S3/S4 and older bikes (`-show-keys`), with its `userKeyId` if it has one (a BLE client for the S3/X3 needs both), including a check for a pending key delivery over BLE (`getBikeMessages`) when no key is available yet, and each bike's model by its frame shape (S3 or X3, S5 or A5) with whether it works with Apple's Find My (the SA5 and later always do)
- Interactive or command-line bike selection (by ID or frame number, of any generation)
- Exit status for scripts: `1` if logging in or a certificate failed (including an invalid one), `2` for invalid flags
- Checks the TLS certificates of VanMoof's servers for revocation before sending them anything: with OCSP, the CRL, and Mozilla's OneCRL (the keys and certificates Firefox distrusts, fetched once a run, its content signature checked against Mozilla's root as Firefox checks it), keeping the connections alive. A revoked certificate is refused, and so is one left unconfirmed — including when OneCRL can't be fetched or its signature doesn't check out — unless `-allow-unknown-revocation`. OneCRL catches a compromised CA, which can forge its own OCSP and CRL but can't take itself off Firefox's list
- Keeps secrets (keys, tokens, the password) off disk on Linux, best-effort: locks the process's memory into RAM (`mlockall`, so nothing is swapped) and disables core dumps; it warns and carries on if the `memlock` limit is too low (`ulimit -l`)
- Debug mode for troubleshooting, with `-redact` to share its output without secrets or personal data (it keeps what helps to debug, such as a bike's controller, model name, firmware versions and permissions, and hides everything about a stolen bike)
- Go package for your own programs: log in, list the bikes, and request and check certificates, with the results as values

## Usage & Installation
See [USAGE.md](USAGE.md), which also covers [using it from scripts and other programs](USAGE.md#using-it-from-scripts-and-other-programs) and [in Go](USAGE.md#using-it-in-go)

## Using it in Go

```console
go get github.com/Knight1/vanmoof-certificates/vanmoof
```

```go
s, err := vanmoof.Login(email, password)
bikes, err := s.Bikes()
cert, err := s.RequestCertificate(bikes[0], publicKey)

res := vanmoof.CheckCertificate(cert, vanmoof.Expect{PublicKey: publicKey, Bike: &bikes[0]})
if !res.Valid {
	log.Println(res.Errors)
}
```

USAGE.md has [a complete example](USAGE.md#using-it-in-go), and [pkg.go.dev](https://pkg.go.dev/github.com/Knight1/vanmoof-certificates/vanmoof) (or `go doc -all github.com/Knight1/vanmoof-certificates/vanmoof`) the whole package.

## Certificate Structure

VanMoof bike certificates use a binary format consisting of an Ed25519 signature followed by a CBOR-encoded payload.

**Key Format (as used in crypto.go):**
- **Private key**: 64 bytes in base64 encoding (Ed25519 seed concatenated with public key)
- **Public key**: 32 bytes in base64 encoding (raw Ed25519 public key)
- **Encoding**: Standard base64 (`base64.StdEncoding` in Go)
- **No additional prefixes**: Unlike some implementations, this uses raw keys without metadata

**Important Notes:**
- Some implementations may prefix the public key with 0x00 (33 bytes total) - this is also accepted
- The private key from `ed25519.GenerateKey()` is 64 bytes: 32-byte seed + 32-byte public key

### Overall Format

```
[64 bytes: Ed25519 Signature] + [Variable length: CBOR Payload]
```

### Signature (64 bytes)

The first 64 bytes contain an Ed25519 signature that cryptographically signs the CBOR payload:

- **Bytes 0-31**: R component of the Ed25519 signature
- **Bytes 32-63**: S component of the Ed25519 signature

This signature is created by VanMoof's Certificate Authority (CA) and can be verified using the CA's public key to ensure the certificate is authentic and hasn't been tampered with.

The CA signing public keys are:

| Bikes | Key (hex) | Key (base64) |
|-------|-----------|--------------|
| S5/A5 (SA5) and earlier, recovered from the bike's BLE certificate, the same across all certificates | `29b1f31c07d1c63b124057ebe75a0bc0796259722e5dd9a9a9302ae2061184a0` | `KbHzHAfRxjsSQFfr51oLwHliWXIuXdmpqTAq4gYRhKA=` |
| S6, the key its module checks a certificate with before it lets the app log in and unlock | `94eddb03d8898edc0be2a588a45dc5983a7b400ddd3e8140adf09dd1860c7007` | `lO3bA9iJjtwL4qWIpF3FmDp7QA3dPoFArfCd0YYMcAc=` |

Every parsed certificate's signature is verified against these keys; a signature that neither
verifies is flagged as an error (silent on success), on an S6 as on any other bike. Run
with `-debug` for full verification detail.

### CBOR Payload Structure

Starting at byte 64, the certificate contains a CBOR-encoded map with the following fields:

| Key | Type | Description | Example |
|-----|------|-------------|---------|
| `i` | uint32 | Certificate ID | `1337` |
| `f` | string | Frame Module serial number (AFM - Authorized Frame Module) | `"SVTBKLdddddOA"` |
| `b` | string | Bike Module serial number (ABM - Authorized Bike Module) | `"SVTBKLdddddOA"` |
| `e` | uint32 | Certificate expiry (Unix timestamp) | `1767668550` |
| `r` | uint8 | Role/Access level (see [Access Levels](#access-levels-role-field)) | `7` |
| `u` | bytes[16] | User UUID (without hyphens) | `uuid3` |
| `p` | bytes[32] | User's Ed25519 public key | 32-byte public key |

The tool reports a certificate as invalid if a field is missing, appears twice, has the wrong type, or holds a number too big for its type (such as an expiry after 2106). It doesn't guess at such a certificate: the bike might read it differently than the tool would show it.

### Access Levels (Role Field)

The `r` (role) field determines what permissions the certificate grants. The SA5 and the S6
read it differently, so the tool shows a certificate's role the way the bike whose VanMoof
key signed it does (`Model` in the library's `CheckCertificate` result).

#### SA5

The SA5 gives the process accessing the MQTT broker on the bike the username
`ble-role-<r>`, whose access its
[acl.txt](https://github.com/Knight1/vanmoof-s5-decomp/blob/main/main/docs/acl.txt) sets:

| Value | Access Level | Description |
|-------|--------------|-------------|
| `0x07` | Owner | Standard access |
| `0x0B` | Guest | Restricted access, for a bike shared with you |
| `0x11` | Bike Doctor | Full access |
| `0x16` | Bike Hunter | Full access |
| `0x37` | QA Engineer | Full access |
| `0x42` | R&D Engineer | Full access |

#### S6

The S6 splits the role in two: its class, `r & 0xFC`, picks the topics the certificate
gets from the module's role table, and `r & 3` is the BLE link security it requires before
it allows any (`0`: none, `1`: an encrypted link, `2` and `3`: an encrypted link, most
likely a bonded one). So an S6 reads Owner `0x07` as class `0x04` with an encrypted,
bonded link. The S6's firmware names no role; the names are the SA5's for the same values,
and `0x20`, `0x30` and `0x50` are new:

| Values | Class | Access Level | Description |
|--------|-------|--------------|-------------|
| `0x04`-`0x07` | `0x04` | Owner | Standard access |
| `0x08`-`0x0B` | `0x08` | Guest | Restricted access, for a bike shared with you |
| `0x10`-`0x13` | `0x10` | Bike Doctor | Its own list of topics: no longer full access as on the SA5 |
| `0x20`-`0x23` | `0x20` | Engineering 0x20 | Full access, like R&D Engineer, the remote shell included |
| `0x30`-`0x33` | `0x30` | Engineering 0x30 | Full access, like R&D Engineer, the remote shell included |
| `0x40`-`0x43` | `0x40` | R&D Engineer | Full access, the remote shell included |
| `0x50`-`0x53` | `0x50` | Provisioning | The factory's: its own list of topics, with factory reset |

Bike Hunter (`0x16`, class `0x14`) and QA Engineer (`0x37`, class `0x34`) aren't in the
S6's role table: it refuses such a certificate every topic, which the tool warns about.
`-debug` shows an S6 certificate's class and the link security it requires.

A role the bike doesn't know is shown as unknown, with a warning. A certificate no known
key signed, such as one from `-generate`, gets the SA5's name for its role, or else the
S6's, marked `(S6)`.

### Certificate Binding

The certificate cryptographically binds together:

1. **Specific Bike**: frame/bike module serials (`f`, `b`)
2. **Certificate ID**: The `i` field varies per certificate
3. **Specific User**: API user UUID (`u`)
4. **Specific Public Key**: user's Ed25519 public key (`p`)
5. **Access Level**: role field (`r`)
6. **Validity Period**: expiry timestamp (`e`)

When a bike validates a certificate, it verifies:
- The Ed25519 signature is valid (signed by VanMoof CA)
- The frame/bike module serials match this bike
- The certificate hasn't expired
- The user's public key matches the one in the certificate

### Example Certificate Breakdown

Decoded structure:
- **Signature**: `...` (64 bytes)
- **Certificate ID**: `1337`
- **Frame Module Serial (AFM)**: `SVTBKLdddddOA`
- **Bike Module Serial (ABM)**: `SVTBKLdddddOA`
- **Expiry**: `1767668550` (January 6, 2026 04:02:30 CET)
- **Role**: `7` (Owner)
- **User UUID**: `11111111-1111-3111-8111-111111111111` (UUIDv3)
- **Public Key**: `KIQtqMxZ9Vdj3YLfNgNHjUB4WN4gLtDX/FwpiyFiUMs=`

### CBOR Encoding Details

The payload uses CBOR (Concise Binary Object Representation, RFC 8949) encoding:

```
0xa7                    # Map with 7 entries
  0x61 0x69             # Text string "i"
  0x19 0x05 0x39        # uint16: 1337 (Certificate ID; a bigger one takes 0x1a + 4 bytes)
  
  0x61 0x66             # Text string "f" 
  0x6d                  # Text string, 13 bytes
  "SVTBKLdddddOA"       # Frame Module serial (AFM)
  
  0x61 0x62             # Text string "b"
  0x6d                  # Text string, 13 bytes  
  "SVTBKLdddddOA"       # Bike Module serial (ABM)
  
  0x61 0x65             # Text string "e"
  0x1a 0x69 0x5c 0x7b 0x46  # uint32: 1767668550
  
  0x61 0x72             # Text string "r"
  0x07                  # uint: 7
  
  0x61 0x75             # Text string "u"
  0x50                  # Byte string, 16 bytes
  [16 bytes: user UUIDv3]
  
  0x61 0x70             # Text string "p"
  0x58 0x20             # Byte string, 32 bytes
  [32 bytes: public key]
```

### Security Notes

- It seems that there is no revocation nor public logging. If someone has access to the VanMoof account with your bike, they can generate certificates without you noticing. Furthermore, these certificates are irrevocable. So the only way to secure the bike would be to lock it in the garage or basement until 7 days have passed.
- It is currently not known how the bike knows the time after a power loss. This would be either via GSM, GPS, or the phone. What happens if a jammer is in place or if the GPS time was spoofed is currently unknown. In the case where you can spoof an older time, you could in theory unlock the bike with an older certificate if the bike accepts the new time as the "correct time".
- What happens after 7 days? Since VanMoof reverted the 10-year certificate lifetime, it is currently not possible to control the bike (besides the backup code) without talking to the VanMoof API to issue a new certificate. Alternatively, logic could be implemented where 2FA is required to issue a certificate valid for more than 7 days.
- Also VanMoof can lock you out at any time. 
