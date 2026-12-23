# pqc-ratchet

> **v0 — no API or wire stability guarantees.** Interfaces, wire formats, and key
> derivation constants may change without notice and without a migration path.

A post-quantum variant of the [Double Ratchet][dr] and [X3DH][x3dh] key agreement
protocols, implemented in Go.

This is a clean-break redesign of [2key-ratchet][2kr] that replaces the classical
asymmetric primitives with NIST PQC standards, keeping X25519 only as the second half of a
hybrid KEM. Message protection uses AES-256-GCM, HMAC-SHA-256 and HKDF-SHA-256.

> **Not wire-compatible with 2key-ratchet or Signal.** Both endpoints must use this
> library.

## Algorithm choices

| Role | Algorithm | Standard |
|------|-----------|----------|
| Signing (identity keys, pre-key sigs) | ML-DSA-65 | FIPS 204 |
| Key exchange (X3DH + KEM ratchet) | ML-KEM-768 + X25519 (hybrid) | FIPS 203 + RFC 7748 |
| Message encryption | AES-256-GCM | FIPS 197 |
| Message authentication | HMAC-SHA-256 | FIPS 198 |
| KDF | HKDF-SHA-256 | RFC 5869 |

The last column names the specification of each algorithm. It is not a claim that this
code is certified.

## Audit and validation status

- This implementation has not been independently audited.
- It is not FIPS-validated. ML-KEM-768 and ML-DSA-65 come from `cloudflare/circl`, not from
  the Go Cryptographic Module, so building with a validated version of that module does not
  make this library validated.
- It does not run in Go's strict FIPS mode: with `GODEBUG=fips140=only`, key generation
  fails because X25519 is not allowed.

## NIST guidance on hybrid key establishment

[NIST SP 800-227][sp800227] (September 2025), section 4.6, describes hybrid KEMs that combine
a post-quantum scheme with a traditional one, and gives ML-KEM with X25519 as an example.
It also lists approved ways to combine the two secrets. This library uses the same general
approach, but we know of no assessment of its combiner against those requirements.

X25519 is there so that an attacker has to break both algorithms. It cannot be turned off:
removing it would change the key and ciphertext sizes, and with them the wire format.

## Why not Signal's PQXDH?

Signal deployed [PQXDH][pqxdh] in 2023 as their production PQ handshake. pqcratchet
intentionally does not follow PQXDH, because PQXDH's authentication is classical: it uses
XEdDSA, Signal's own signature construction over Curve25519 keys, which is not in any FIPS
standard and which a quantum adversary could forge. pqcratchet signs with ML-DSA-65
(FIPS 204) instead.

| Property | pqcratchet | PQXDH |
|----------|-----------|-------|
| Signature scheme specified in a FIPS standard | ✓ (ML-DSA-65) | ✗ (XEdDSA) |
| PQ forward secrecy | ✓ | ✓ |
| PQ mutual authentication | ✓ | ✗ (classical only) |
| Deniability | ✗ | ✓ |
| Signal client interop | ✗ | ✓ |

The tradeoff: pqcratchet uses post-quantum algorithms for authentication as well as key
exchange, at the cost of deniability. PQXDH preserves deniability and Signal compatibility,
but authentication remains vulnerable to a quantum adversary. Using standardised algorithms
does not make either one FIPS-validated.

Both use X25519. In pqcratchet it appears only inside the hybrid KEM combiner, as
defence-in-depth against ML-KEM failure, and not for authentication.

See [DESIGN.md](DESIGN.md) for the full comparison, security analysis, and design rationale.

## Key and message sizes

```
Hybrid KEM public key:   1,216 bytes  (ML-KEM-768 1184 + X25519 32)
Hybrid KEM ciphertext:   1,120 bytes  (ML-KEM-768 1088 + X25519 ephemeral 32)
ML-DSA-65 public key:    1,952 bytes
ML-DSA-65 signature:     3,309 bytes

PreKeyBundle:            ~10 KB       (vs ~500 bytes classically)
Per-message overhead:    ~2.3 KB      (ratchet pub + epoch ciphertext)
```

## Why not MLS?

MLS (RFC 9420) solves a different problem. MLS is a *group* key agreement protocol — its
central abstraction is a membership roster with cryptographically enforced add/remove
semantics and a shared group epoch. You want MLS when the questions are "who is in this
group?" and "does removing Alice revoke her access to future messages?"

pqcratchet is a **point-to-point, store-and-forward encrypted transport**. There is no
group, no membership roster, no shared epoch. Two parties. One or both can be offline at
session setup. Each session is independent.

If your use case is two parties communicating asynchronously, pqcratchet is the right
shape and MLS is overengineering. If your use case is a set of parties sharing a channel
with cryptographically enforced membership — device sets, org keys, multi-party
conversations — MLS is the right tool and pqcratchet is the wrong shape.

See [DESIGN.md](DESIGN.md) for the full analysis.



Install: `go get github.com/usegoodkey/pqc-ratchet/go@latest`

```go
import pqc "github.com/usegoodkey/pqc-ratchet/go/pqcratchet"

// ── Setup (one-time per user, persist identities to storage) ─────────────────

aliceID, _ := pqc.GenerateIdentity(1, 2, 10)  // (id, signedPreKeys, oneTimePreKeys)
bobID, _   := pqc.GenerateIdentity(2, 2, 10)

// Bob publishes his bundle to a key server; Alice fetches it
bundleWire, _ := pqc.MakeBundleWire(bobID, 0, 0)  // signedPreKeyIndex=0, opkIndex=0
bundle, _      := pqc.ParseBundleWire(bundleWire)

// ── Session establishment (X3DH) ─────────────────────────────────────────────

// Alice initiates — derives shared root key via X3DH
aliceSess, result, _ := pqc.CreateSessionInitiator(aliceID, bundle)

// Build the PreKeyMessage wire frame to send to Bob
pkmBytes := pqc.MarshalPreKeyMessageWire(result.ToPreKeyMessageWire(aliceID, bundle))
// ... transmit pkmBytes to Bob over any channel ...

// Bob receives and establishes his matching session
raw, _     := pqc.UnmarshalPreKeyMessageWire(bytes.NewReader(pkmBytes))
pkm, _     := pqc.ParsePreKeyMessageWire(raw)
bobSess, _ := pqc.CreateSessionResponder(bobID, pkm)

// ── Messaging ────────────────────────────────────────────────────────────────

// Seal() encrypts, marshals, and signs in one call. Returns an opaque wire frame.
wire, _ := aliceSess.Seal([]byte("hello"))

// Open() unmarshals, verifies, and decrypts in one call.
plaintext, _ := bobSess.Open(wire)
fmt.Println(string(plaintext)) // "hello"

// Both sides can now exchange messages freely in either direction.
// Each direction-change triggers a new KEM ratchet step automatically.
```

> **Note:** `result.ToPreKeyMessageWire()` is a convenience method added in the same
> release as `Seal`/`Open`. See `session.go` and the test helper `buildPKMWire` in
> `ratchet_test.go` for the full low-level construction if needed.

### Binding a session to its context

When a relay or other intermediary carries the handshake, bind the application's session
to it. The context is signed by the initiator, delivered in the PreKeyMessage, and mixed
into every key. The responder must check it before acting.

```go
ctx := []byte(`{"sid":"s_123","origin":"https://payroll.example","ops":["x509/sign"]}`)
aliceSess, result, _ := pqc.CreateSessionInitiatorWithContext(aliceID, bundle, ctx)
// ... deliver result.ToPreKeyMessageWire(aliceID, bundle) ...
bobSess, _ := pqc.CreateSessionResponder(bobID, pkm)
if !bytes.Equal(bobSess.SessionContext, expectedCtx) {
	// reject: the initiator signed a different session
}

// Keying material both peers share, for example a channel binding value
// that an approver signs together with the operation it approves.
cb, _ := bobSess.ExportKeyingMaterial("goodkey approval", opDigest, 32)
```

A PreKeyMessage is also bound to the responder and pre-keys it was built for, so presenting
it to a different identity, or rewriting its pre-key indexes, fails signature verification
without consuming a one-time pre-key. See DESIGN.md, "Session context and
channel binding".

For advanced use — custom transports, server-side batching, audit tooling — the
lower-level `EncryptMessage()` / `DecryptSignedMessage()` + `Marshal*` functions
are also exported.

## Running tests

```bash
go test ./pqcratchet/...
```

## Dependencies

| Package | Purpose |
|---------|---------|
| `github.com/cloudflare/circl/kem/mlkem/mlkem768` | ML-KEM-768 (FIPS 203) |
| `github.com/cloudflare/circl/sign/mldsa/mldsa65` | ML-DSA-65 (FIPS 204) |
| `golang.org/x/crypto/curve25519` | X25519 (hybrid KEM classical component) |
| `golang.org/x/crypto/hkdf` | HKDF-SHA-256 |

No CGo. No code generation.

## Security notes

See [Audit and validation status](#audit-and-validation-status): no independent audit, no FIPS
validation.

The X3DH construction follows Hashimoto et al. (PKC 2022), the first proven PQ-secure
X3DH replacement under standard assumptions. The Double Ratchet follows Alwen, Coretti,
Dodis (EUROCRYPT 2019) using a KEM-based CKA, with tight multi-session security bounds
per Collins, Riepel, Tran (ACM CCS 2024).

## Acknowledgements

- Original Double Ratchet and X3DH: Trevor Perrin and Moxie Marlinspike
- [2key-ratchet][2kr]: the classical implementation this derives from
- [cloudflare/circl][circl]: ML-KEM-768 and ML-DSA-65

[dr]: https://signal.org/docs/specifications/doubleratchet/
[x3dh]: https://signal.org/docs/specifications/x3dh/
[pqxdh]: https://signal.org/docs/specifications/pqxdh/
[sp800227]: https://doi.org/10.6028/NIST.SP.800-227
[2kr]: https://github.com/PeculiarVentures/2key-ratchet
[circl]: https://github.com/cloudflare/circl
