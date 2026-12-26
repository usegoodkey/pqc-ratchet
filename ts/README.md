<h1 align="center">
  @usegoodkey/pqc-ratchet
</h1>

<div align="center">

![GitHub License](https://img.shields.io/github/license/usegoodkey/pqc-ratchet)
![GitHub Actions Workflow Status](https://img.shields.io/github/actions/workflow/status/usegoodkey/pqc-ratchet/publish.yml?branch=main&label=publish)

</div>

> **v0 — no API or wire stability guarantees.**

Post-quantum Double Ratchet + X3DH in TypeScript.  
Wire-compatible with the Go module [github.com/usegoodkey/pqc-ratchet/go](https://github.com/usegoodkey/pqc-ratchet/tree/main/go).

Works in **browsers, Node.js `^20.19.0 || >=22.12.0`, Deno, and Bun** — uses only WebCrypto, `@noble/post-quantum` and `@noble/curves`.

## Algorithms

| Role                   | Algorithm                    | Standard            |
| ---------------------- | ---------------------------- | ------------------- |
| Signing                | ML-DSA-65                    | FIPS 204            |
| Key exchange           | ML-KEM-768 + X25519 (hybrid) | FIPS 203 + RFC 7748 |
| Message encryption     | AES-256-GCM                  | FIPS 197            |
| Message authentication | HMAC-SHA-256                 | FIPS 198            |
| KDF                    | HKDF-SHA-256                 | RFC 5869            |

The last column names the specification of each algorithm. It is not a claim that this code is certified.

## Audit and validation status

- This package has not been independently audited. [SECURITY_REVIEW.md](https://github.com/usegoodkey/pqc-ratchet/blob/main/ts/SECURITY_REVIEW.md) is an internal review.
- `@noble/post-quantum`, which provides ML-KEM-768 and ML-DSA-65, has not been independently audited either. [Its README](https://github.com/paulmillr/noble-post-quantum#security) says so and lists a self-audit by its author.
- `@noble/curves`, which provides X25519, has had independent audits of earlier versions. [Its README](https://github.com/paulmillr/noble-curves#security) lists them and their scope.
- This package is not FIPS-validated, and neither are the `@noble` libraries. The Go implementation is not FIPS-validated either, so switching to it does not meet a FIPS validation requirement.

Key exchange combines ML-KEM-768 with X25519, so that an attacker has to break both. X25519 cannot be turned off: removing it would change the key and ciphertext sizes, and with them the wire format. The Go README covers [what NIST says about hybrids](https://github.com/usegoodkey/pqc-ratchet/blob/main/go/README.md#nist-guidance-on-hybrid-key-establishment).

## Install

The package is not on npm yet. Build a tarball from a clone:

```bash
git clone https://github.com/usegoodkey/pqc-ratchet.git
cd pqc-ratchet/ts && npm ci && npm pack
```

Then install it in your project, using the path to the tarball:

```bash
npm install /path/to/pqc-ratchet/ts/usegoodkey-pqc-ratchet-0.1.0.tgz
```

## Quick start

```typescript
import { generateIdentity, createSessionInitiator, createSessionResponder } from "@usegoodkey/pqc-ratchet";

// Generate identities
const alice = await generateIdentity(1, 1, 10);
const bob = await generateIdentity(2, 1, 10);

// Bob publishes a prekey bundle
const bundle = {
  registrationId: bob.id,
  identitySigningPub: bob.signingKey.publicKey,
  identityExchangePub: bob.exchangeKey.publicKey,
  exchangeKeySig: bob.exchangeKeySignature,
  signedPreKeyPub: bob.signedPreKeys[0].publicKey,
  signedPreKeyIndex: 0,
  signedPreKeySig: bob.signedPreKeySigs[0],
  oneTimePreKeyPub: bob.preKeys[0]!.publicKey,
  oneTimePreKeyIndex: 0,
};

// Alice initiates a session
const { session: aliceSess, preKeyMessage } = await createSessionInitiator(alice, bundle);

// Bob receives and creates his session
const bobSess = await createSessionResponder(bob, preKeyMessage);

// Alice encrypts and gets a wire-ready frame
const wire = await aliceSess.seal(new TextEncoder().encode("hello"));

// Bob verifies and decrypts
const plaintext = await bobSess.open(wire);
console.log(new TextDecoder().decode(plaintext)); // "hello"
```

The `seal()` and `open()` methods handle wire marshalling, HMAC construction, and
signing internally. For advanced use (custom transports, batching, audit tooling)
the lower-level `encryptMessage()` / `decryptMessage()` + `marshal*` functions are
also exported.

### Binding a session to its context

When a relay or other intermediary carries the handshake, pass a session context. It is
signed by the initiator, delivered in the PreKeyMessage, and mixed into every key. The
responder must check it before acting.

```typescript
const ctx = new TextEncoder().encode(JSON.stringify({ sid: "s_123", origin: location.origin }));
const { session: aliceSess, preKeyMessage } = await createSessionInitiator(alice, bundle, ctx);
const bobSess = await createSessionResponder(bob, preKeyMessage);
// bobSess.sessionContext must equal what Bob expects before he acts on the session.

// Keying material both peers share, e.g. a channel binding value for approvals.
const cb = await bobSess.exportKeyingMaterial("goodkey approval", opDigest, 32);
```

## Dependencies

| Package               | Purpose                                     |
| --------------------- | ------------------------------------------- |
| `@noble/post-quantum` | ML-KEM-768 (FIPS 203), ML-DSA-65 (FIPS 204) |
| `@noble/curves`       | X25519                                      |

WebCrypto (built-in) handles AES-256-GCM, HMAC-SHA-256, HKDF-SHA-256.

## Tests

```bash
npm test
```

Tests cover KEM round-trip, DSA sign/verify, the symmetric chain, X3DH on both sides, full sessions, multi-turn messaging, OPK restoration on auth failure, the seal/open API, session context and responder binding, the exporter, wire version rejection, and the shared Go pairing-code vectors. See [CONTRIBUTING.md](https://github.com/usegoodkey/pqc-ratchet/blob/main/CONTRIBUTING.md) for all checks and the Go interop test.

## Go interop

The wire format (public key and ciphertext layouts, HKDF info strings, transcript structure, wire version 0x02) is identical to the Go implementation. The interop test also checks that both sides agree on the session context, the transcript hash and exporter output. A Go server and TypeScript client can exchange messages directly.

Private key storage differs: Go stores the 64-byte ML-KEM seed; TypeScript stores the 2400-byte expanded secret key. Both produce identical public keys and ciphertexts.
