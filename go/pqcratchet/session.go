package pqcratchet

// session.go manages Double Ratchet sessions with a KEM ratchet.
//
// The key structural difference from the classical implementation is the
// KEM ratchet step:
//
//   Classical: sender computes DH(ourPriv, theirPub) → shared secret
//   KEM:       sender encapsulates against theirPub → (ct, ss)
//              ct is sent in the message header
//              receiver decapsulates with theirPriv → ss
//
// This means:
//   - EncryptMessage must generate a new KEM keypair, encapsulate against the
//     remote ratchet key, and include the ciphertext in the message.
//   - DecryptMessage receives that ciphertext and decapsulates using the local
//     ratchet private key.
//   - The session must track both the current local KEM keypair (for the
//     sending ratchet) and the remote ratchet KEM public key.

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/hkdf"
)

// DefaultSkippedKeyTTL is how long skipped message keys are retained.
const DefaultSkippedKeyTTL = 1 * time.Hour

type skippedKeyEntry struct {
	Keys     *MessageKeys
	CachedAt time.Time
	// Speculative marks a key cached when its epoch ended, for a message that
	// may never have been sent. These make room for other keys when the cache
	// is full; keys of messages known to be missing do not.
	Speculative bool
}

// Session manages the Double Ratchet state for a single peer connection.
type Session struct {
	mu sync.Mutex

	Identity       *Identity
	RemoteIdentity *RemoteIdentity

	RootKey     []byte // 32-byte ratchet root key
	CurrentStep *KEMRatchetStep
	Steps       []*KEMRatchetStep

	// Our current KEM ratchet keypair.
	// On the sending ratchet, we encapsulate against RemoteRatchetKey.
	// The private key stays local; only the ciphertext is transmitted.
	RatchetKP *HybridKEMKeyPair

	// AD is the Associated Data for this session:
	//   AD = Encode(IKA) || Encode(IKB) || TranscriptHash
	// where IKA and IKB are the initiator's and responder's identity
	// exchange public keys. X3DH spec §3.3 requires at least the two
	// identity keys; the transcript hash additionally ties every message to
	// this particular handshake, including its session context and protocol
	// version. AD is the GCM additional data and is part of every outer HMAC.
	AD []byte

	// TranscriptHash is SHA-256 of the signed X3DH transcript. Both peers
	// hold the same value. It is public and can serve as a session identifier.
	TranscriptHash []byte

	// SessionContext is the application context both peers bound into the
	// handshake. The responder must check it against what it expects.
	SessionContext []byte

	// exporterSecret backs ExportKeyingMaterial. It is fixed for the life of
	// the session and does not ratchet.
	exporterSecret []byte

	// Signing key bytes for HMAC authentication.
	// These use stable session roles (initiator/responder) rather than the
	// dynamic local/remote perspective, so both sides compute the same HMAC
	// input regardless of who is encrypting.
	//
	// InitiatorSigningKeyBytes: Alice's ML-DSA-65 public key bytes (never changes).
	// ResponderSigningKeyBytes: Bob's ML-DSA-65 public key bytes (never changes).
	InitiatorSigningKeyBytes []byte
	ResponderSigningKeyBytes []byte

	// SkippedKeys caches message keys for out-of-order delivery.
	// Key: "ratchetKeyHex:counter"
	SkippedKeys   map[string]*skippedKeyEntry
	SkippedKeyTTL time.Duration
}

// ─── Bundle / message verification ───────────────────────────────────────────

// PreKeyBundle is a verified, parsed PreKeyBundle ready for session creation.
type PreKeyBundle struct {
	RegistrationID          int
	IdentitySigningPub      *DSAPublicKey
	IdentitySigningPubBytes []byte
	IdentityExchangePub     *HybridKEMPublicKey
	SignedPreKeyPub         *HybridKEMPublicKey
	SignedPreKeyIndex       int
	OneTimePreKeyPub        *HybridKEMPublicKey // may be nil
	OneTimePreKeyIndex      int                 // -1 if none
}

// PreKeyMessage is a verified, parsed PreKeyMessage ready for session creation.
type PreKeyMessage struct {
	RegistrationID          int
	SignedPreKeyIndex       int
	OneTimePreKeyIndex      int // -1 if none
	IdentitySigningPub      *DSAPublicKey
	IdentitySigningPubBytes []byte
	IdentityExchangePub     *HybridKEMPublicKey
	// BaseKey is Alice's ephemeral KEM public key (EK_A).
	// This becomes the initial remote ratchet key for Bob.
	BaseKey *HybridKEMPublicKey
	// KEM ciphertexts from Alice's X3DH computation.
	CT1, CT2 *HybridKEMCiphertext
	CT4      *HybridKEMCiphertext // nil if no OPK
	// SessionContext is the application context the initiator signed.
	// Authenticated by InitiatorSig; the responder must still check it.
	SessionContext []byte
	// InitiatorSig is Alice's ML-DSA-65 signature over the X3DH transcript.
	// Verified by AuthenticateB before any decapsulation.
	InitiatorSig []byte
	// The first encrypted message, if bundled.
	SignedMessage *ParsedMessageSigned
}

// ─── Session creation ─────────────────────────────────────────────────────────

// CreateSessionInitiator builds a session from a verified PreKeyBundle with
// an empty session context. This is Alice's side.
//
// Deployments that route sessions through an intermediary should use
// CreateSessionInitiatorWithContext so the session id and origin are bound
// into the handshake.
func CreateSessionInitiator(identity *Identity, bundle *PreKeyBundle) (*Session, *KEMInitiatorResult, error) {
	return createSessionInitiator(identity, bundle, nil, rand.Reader)
}

// CreateSessionInitiatorWithContext builds a session from a verified
// PreKeyBundle and binds sessionContext into the signed X3DH transcript and
// every derived key. The context travels to the responder in the
// PreKeyMessage (see ToPreKeyMessageWire). It must be at most
// MaxSessionContextSize bytes.
func CreateSessionInitiatorWithContext(identity *Identity, bundle *PreKeyBundle, sessionContext []byte) (*Session, *KEMInitiatorResult, error) {
	return createSessionInitiator(identity, bundle, sessionContext, rand.Reader)
}

// buildAD constructs the session Associated Data:
//
//	AD = Encode(IKA) || Encode(IKB) || TranscriptHash
//
// IKA is the initiator's identity exchange public key; IKB is the responder's.
// These are the KEM exchange keys, not the signing keys. The transcript hash
// binds the AD to this handshake. AD is stable for the lifetime of the
// session and is used as GCM additional data and mixed into every outer HMAC.
//
// Ordering constraint: the initiator (Alice) key MUST be passed first. Both
// parameters have the same type, so a transposition compiles silently but
// produces a different AD than the peer, causing every GCM Open and every
// outer HMAC verification to fail. If adding a new session creation path,
// verify against the existing call sites that Alice's key is argument 1.
func buildAD(initiatorExchangePub, responderExchangePub *HybridKEMPublicKey, transcriptHash []byte) []byte {
	ad := make([]byte, 0, HybridPublicKeySize*2+len(transcriptHash))
	ad = append(ad, initiatorExchangePub[:]...)
	ad = append(ad, responderExchangePub[:]...)
	ad = append(ad, transcriptHash...)
	return ad
}

func createSessionInitiator(identity *Identity, bundle *PreKeyBundle, sessionContext []byte, r io.Reader) (*Session, *KEMInitiatorResult, error) {
	result, err := authenticateA(
		r,
		identity.SigningKey.Private,
		&identity.ExchangeKey.Public,
		&ResponderKeys{
			SigningPubBytes:  DSAPublicKeyBytes(bundle.IdentitySigningPub),
			ExchangePub:      bundle.IdentityExchangePub,
			SignedPreKeyPub:  bundle.SignedPreKeyPub,
			OneTimePreKeyPub: bundle.OneTimePreKeyPub,
		},
		sessionContext,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("x3dh initiator: %w", err)
	}

	// Alice is the initiator, Bob is the responder.
	initiatorSigningPubBytes := DSAPublicKeyBytes(identity.SigningKey.Public)
	responderSigningPubBytes := DSAPublicKeyBytes(bundle.IdentitySigningPub)

	// AD = Encode(IKA) || Encode(IKB) || th: initiator exchange key first.
	ad := buildAD(&identity.ExchangeKey.Public, bundle.IdentityExchangePub, result.TranscriptHash)

	// The session owns its ratchet key pair. Move the ephemeral private key
	// into it and clear the one in the result, so no copy outlives the first
	// ratchet step (X3DH spec §3.3).
	ratchetKP := *result.EphemeralKP
	ZeroKEMKeyPair(result.EphemeralKP)

	sess := &Session{
		Identity: identity,
		RemoteIdentity: &RemoteIdentity{
			ID:               bundle.RegistrationID,
			SigningKeyBytes:  responderSigningPubBytes,
			ExchangeKeyBytes: bundle.IdentityExchangePub[:],
			Thumbprint:       Thumbprint(responderSigningPubBytes),
		},
		RootKey: cloneBytes(result.RootKey),
		// Alice's ephemeral keypair is also the initial ratchet keypair. The
		// ratchet zeroes and replaces it when she first sends after receiving
		// from Bob.
		RatchetKP: &ratchetKP,
		CurrentStep: &KEMRatchetStep{
			// Bob's signed pre-key is Alice's initial remote ratchet key.
			RemoteRatchetKey: bundle.SignedPreKeyPub,
		},
		AD:                       ad,
		TranscriptHash:           cloneBytes(result.TranscriptHash),
		SessionContext:           cloneBytes(result.SessionContext),
		exporterSecret:           cloneBytes(result.exporterSecret),
		InitiatorSigningKeyBytes: initiatorSigningPubBytes,
		ResponderSigningKeyBytes: responderSigningPubBytes,
		SkippedKeys:              make(map[string]*skippedKeyEntry),
		SkippedKeyTTL:            DefaultSkippedKeyTTL,
	}

	// The session holds its own copy; clear the one in the result.
	for i := range result.exporterSecret {
		result.exporterSecret[i] = 0
	}
	result.exporterSecret = nil

	return sess, result, nil
}

// CreateSessionResponder builds a session from a verified PreKeyMessage.
// This is Bob's side. Returns ErrInvalidSignature if Alice's X3DH transcript
// signature does not verify — the session must not be used in that case.
//
// The session context carried in msg has been authenticated by the
// initiator's signature, which proves only that the initiator asserted it.
// Callers MUST compare Session.SessionContext with the context they expect
// (for example the rendezvous session id they joined) before acting on the
// session.
//
// Replay warning: If no one-time pre-key was used, Alice's PreKeyMessage can be
// replayed to Bob and he will accept it, deriving the same root key each time.
// Per X3DH spec §4.2, the post-X3DH protocol (this Double Ratchet) mitigates
// this by requiring Bob to contribute fresh randomness before sending, which
// randomises the encryption key. Applications SHOULD use one-time pre-keys
// whenever possible to eliminate the replay window entirely.
func CreateSessionResponder(identity *Identity, msg *PreKeyMessage) (*Session, error) {
	if msg.SignedPreKeyIndex < 0 || msg.SignedPreKeyIndex >= len(identity.SignedPreKeys) {
		return nil, fmt.Errorf("signed pre-key %d not found", msg.SignedPreKeyIndex)
	}

	signedPreKP := identity.SignedPreKeys[msg.SignedPreKeyIndex]

	// Look up the one-time pre-key without reserving it. The signature check
	// below needs its public key, and a PreKeyMessage that fails that check
	// must not touch the slot at all.
	//
	// The public key is copied while holding the lock. A concurrent call that
	// wins the reservation zeroes the key pair only after it has cleared the
	// slot, so a copy taken under the lock never races with that zeroing.
	var oneTimePreKeyKP *HybridKEMKeyPair
	var opkPub *HybridKEMPublicKey
	oneTimePreKeyIndex := -1
	identity.mu.Lock()
	if msg.OneTimePreKeyIndex >= 0 && msg.OneTimePreKeyIndex < len(identity.PreKeys) {
		if kp := identity.PreKeys[msg.OneTimePreKeyIndex]; kp != nil {
			oneTimePreKeyKP = kp
			oneTimePreKeyIndex = msg.OneTimePreKeyIndex
			opkPub = new(HybridKEMPublicKey)
			copy(opkPub[:], kp.Public[:])
		}
	}
	identity.mu.Unlock()

	var ownExchangePub, ownSignedPreKeyPub HybridKEMPublicKey
	copy(ownExchangePub[:], identity.ExchangeKey.Public[:])
	copy(ownSignedPreKeyPub[:], signedPreKP.Public[:])
	responder := &ResponderKeys{
		SigningPubBytes:  DSAPublicKeyBytes(identity.SigningKey.Public),
		ExchangePub:      &ownExchangePub,
		SignedPreKeyPub:  &ownSignedPreKeyPub,
		OneTimePreKeyPub: opkPub,
	}

	// Step 1: verify Alice's signature over the transcript. The transcript
	// covers Bob's identity key, signed pre-key and one-time pre-key, so a
	// message built for another responder, or with a rewritten pre-key index,
	// is rejected here, before any decapsulation and before the OPK is used.
	th, err := verifyInitiatorTranscript(
		responder,
		msg.IdentitySigningPub,
		msg.IdentityExchangePub,
		msg.BaseKey,
		msg.CT1, msg.CT2, msg.CT4,
		msg.SessionContext,
		msg.InitiatorSig,
	)
	if err != nil {
		return nil, fmt.Errorf("x3dh responder: %w", err)
	}

	// Step 2: reserve the one-time pre-key under identity.mu so concurrent
	// CreateSessionResponder calls cannot both use it. If another call took it
	// between the lookup and here, fail rather than use a key twice.
	if oneTimePreKeyKP != nil {
		identity.mu.Lock()
		if identity.PreKeys[oneTimePreKeyIndex] != oneTimePreKeyKP {
			identity.mu.Unlock()
			return nil, fmt.Errorf("x3dh responder: one-time pre-key %d already used", oneTimePreKeyIndex)
		}
		identity.PreKeys[oneTimePreKeyIndex] = nil
		identity.mu.Unlock()
	}

	var oneTimePreKeyPriv *HybridKEMPrivateKey
	if oneTimePreKeyKP != nil {
		oneTimePreKeyPriv = &oneTimePreKeyKP.Private
	}

	// Step 3: decapsulate and derive.
	x3dh, err := deriveResponderKeys(th, &identity.ExchangeKey.Private, &signedPreKP.Private, oneTimePreKeyPriv, msg.CT1, msg.CT2, msg.CT4)
	if err != nil {
		// Restore the OPK slot so a malformed request that got past the
		// signature check does not permanently consume the key. The private
		// key bytes have not been zeroed yet, so restoration is safe.
		if oneTimePreKeyKP != nil {
			identity.mu.Lock()
			if identity.PreKeys[oneTimePreKeyIndex] == nil {
				identity.PreKeys[oneTimePreKeyIndex] = oneTimePreKeyKP
			}
			identity.mu.Unlock()
		}
		return nil, fmt.Errorf("x3dh responder: %w", err)
	}
	// Zero the OPK private key NOW, after it has been used and only on
	// success. Per X3DH spec §3.4: "Bob deletes any one-time prekey private
	// key that was used."
	if oneTimePreKeyKP != nil {
		ZeroKEMKeyPair(oneTimePreKeyKP)
	}

	// Alice is the initiator (msg sender), Bob is the responder (identity).
	initiatorSigningPubBytes := DSAPublicKeyBytes(msg.IdentitySigningPub)
	responderSigningPubBytes := DSAPublicKeyBytes(identity.SigningKey.Public)

	// AD = Encode(IKA) || Encode(IKB) || th: initiator (Alice) exchange key first.
	// msg.IdentityExchangePub is Alice's IKA; identity.ExchangeKey.Public is Bob's IKB.
	ad := buildAD(msg.IdentityExchangePub, &ownExchangePub, x3dh.TranscriptHash)

	// The ratchet zeroes RatchetKP when it replaces it, so the session needs
	// its own copy: the identity's signed pre-key stays in use for other
	// initiators until the application rotates it.
	ratchetKP := *signedPreKP

	sess := &Session{
		Identity: identity,
		RemoteIdentity: &RemoteIdentity{
			ID:               msg.RegistrationID,
			SigningKeyBytes:  initiatorSigningPubBytes,
			ExchangeKeyBytes: msg.IdentityExchangePub[:],
			Thumbprint:       Thumbprint(initiatorSigningPubBytes),
		},
		RootKey: x3dh.RootKey,
		// Bob's initial ratchet KP is a copy of the signed pre-key.
		RatchetKP: &ratchetKP,
		CurrentStep: &KEMRatchetStep{
			// Alice's ephemeral KEM public key (BaseKey) is Bob's initial remote ratchet key.
			RemoteRatchetKey: msg.BaseKey,
		},
		AD:                       ad,
		TranscriptHash:           x3dh.TranscriptHash,
		SessionContext:           cloneBytes(msg.SessionContext),
		exporterSecret:           x3dh.exporterSecret,
		InitiatorSigningKeyBytes: initiatorSigningPubBytes,
		ResponderSigningKeyBytes: responderSigningPubBytes,
		SkippedKeys:              make(map[string]*skippedKeyEntry),
		SkippedKeyTTL:            DefaultSkippedKeyTTL,
	}

	return sess, nil
}

// ─── KEM ratchet ─────────────────────────────────────────────────────────────

// CreateChainFromKEM derives a new symmetric chain from a KEM shared secret.
//
// These two functions implement the KEM-based Continuous Key Agreement (CKA)
// scheme of Alwen, Coretti, Dodis (ACD19) [1], Section 3.3:
//
//	createSendingChain  → ACD19 CKA-S (sender step)
//	createReceivingChain → ACD19 CKA-R (receiver step)
//
// In ACD19 terms, CKA-S generates a fresh public key (RatchetKP.Public) and
// encapsulates against the remote ratchet key (EpochRatchetCT). CKA-R
// decapsulates the ciphertext using the local ratchet private key. Both
// functions feed the resulting KEM shared secret into advanceRootKey (KDF_RK
// in the Double Ratchet spec [2] §2.2) to produce a new root key and chain key.
//
// Security: ACD19 Theorem 2 proves CKA security under IND-CCA2 of the KEM.
// ML-KEM-768 is IND-CCA2 secure under MLWE (FIPS 203).
//
//	[1] https://eprint.iacr.org/2018/1037
//	[2] https://signal.org/docs/specifications/doubleratchet/
//
// The encapsulator side:
//
//	(ct, ss) = KEM.Encap(remoteRatchetPub)
//	newRootKey, chainKey = HKDF(ss, oldRootKey, "InfoRatchet")
//
// The decapsulator side:
//
//	ss = KEM.Decap(localRatchetPriv, ct)
//	newRootKey, chainKey = HKDF(ss, oldRootKey, "InfoRatchet")
//
// Both sides derive the same newRootKey and chainKey from the same ss.
func (s *Session) createSendingChain(r io.Reader, remoteRatchetPub *HybridKEMPublicKey) (*SymmetricChain, *HybridKEMCiphertext, error) {
	ct, ss, err := Encapsulate(r, remoteRatchetPub)
	if err != nil {
		return nil, nil, fmt.Errorf("ratchet encap: %w", err)
	}
	chain, err := s.advanceRootKey(ss)
	if err != nil {
		return nil, nil, err
	}
	return chain, ct, nil
}

func (s *Session) createReceivingChain(localRatchetPriv *HybridKEMPrivateKey, ct *HybridKEMCiphertext) (*SymmetricChain, error) {
	ss, err := Decapsulate(localRatchetPriv, ct)
	if err != nil {
		return nil, fmt.Errorf("ratchet decap: %w", err)
	}
	// After decapsulation, s.RatchetKP.Private is still held in session state.
	// It is NOT zeroed here — it is needed as the decapsulation key for the
	// current epoch and is only replaced (and the old key zeroed) when
	// encryptMessage() generates a new keypair for the next sending epoch.
	//
	// This means ∆_CKA = 1: if an adversary compromises state between receiving
	// epoch t and sending the first message of epoch t+1, they can reconstruct
	// the receiving chain key for epoch t. Post-compromise security (PCS) is
	// therefore restored in ∆_SM = 3 rounds rather than the theoretical minimum
	// of 2 (which would require zeroing RatchetKP.Private here, at the cost of
	// a more complex sending-epoch bootstrapping path). This matches Signal's
	// deployed DH ratchet behaviour. See ACD19 §3.3 and DESIGN.md §Formal security.
	return s.advanceRootKey(ss)
}

// advanceRootKey implements KDF_RK from the Double Ratchet spec [1] §2.2,
// and corresponds to the PRF-PRNG component of the ACD19 modular framework [2].
//
// ACD19 requires a two-input function F(k, r) that is a PRF in the first
// input (k = ss, the KEM shared secret) and a PRG in the second input
// (r = RootKey, the chained state). HKDF-SHA-256 satisfies this in the
// random oracle model.
//
//	KDF_RK(rootKey, ss) → (newRootKey, chainKey)
//
// Per the DR spec §2.2, rootKey is the HKDF key (PRK) and ss (the KEM shared
// secret) is the input key material. Using HKDF-Extract(salt=rootKey, IKM=ss)
// gives a tighter security reduction than using rootKey as the HKDF salt:
// the output is pseudorandom under the assumption that rootKey is pseudorandom,
// regardless of the distribution of ss. This matches the spec's intent that
// KDF_RK "uses RK as the HKDF key".
//
//	[1] https://signal.org/docs/specifications/doubleratchet/
//	[2] https://eprint.iacr.org/2018/1037
func (s *Session) advanceRootKey(ss []byte) (*SymmetricChain, error) {
	// HKDF-Extract: PRK = HMAC-SHA256(salt=RootKey, IKM=ss)
	//
	// RFC 5869 §2.2 defines: PRK = HMAC-Hash(salt, IKM)
	// Go's hkdf.Extract signature is: Extract(hash, secret, salt) — note the
	// argument order differs from the RFC. Mapping: secret=ss (IKM), salt=RootKey.
	// https://www.rfc-editor.org/rfc/rfc5869#section-2.2
	//
	// RootKey acts as the HKDF salt. Per the DR spec §2.2, KDF_RK is keyed
	// by the root key, which maps to the salt position in RFC 5869 Extract.
	prk := hkdf.Extract(sha256.New, ss, s.RootKey)

	// HKDF-Expand: derive 64 bytes — first 32 are the new root key,
	// next 32 are the new chain key.
	expander := hkdf.Expand(sha256.New, prk, infoRatchet)

	newRootKey := make([]byte, 32)
	chainKey := make([]byte, 32)
	if _, err := io.ReadFull(expander, newRootKey); err != nil {
		return nil, fmt.Errorf("ratchet HKDF root: %w", err)
	}
	if _, err := io.ReadFull(expander, chainKey); err != nil {
		return nil, fmt.Errorf("ratchet HKDF chain: %w", err)
	}

	s.RootKey = newRootKey
	return &SymmetricChain{RootKey: chainKey}, nil
}

// ─── Encrypt ─────────────────────────────────────────────────────────────────

// EncryptResult bundles everything the caller needs to build a wire message.
type EncryptResult struct {
	Ciphertext []byte
	// HMACKey is the outer session HMAC key for MarshalSignedMessage.
	// This is separate from AES-GCM's internal authentication tag — see
	// MessageKeys for the two-layer authentication explanation.
	HMACKey []byte
	Counter int
	// RatchetCT is the KEM ciphertext for this sending epoch. Non-nil on every
	// message so any message can bootstrap the receiver's chain for out-of-order
	// delivery.
	RatchetCT *HybridKEMCiphertext
	// NewRatchetPub is a pointer into the session's live RatchetKP.Public.
	// Valid only until the next ratchet step — serialise before the next
	// EncryptMessage call.
	NewRatchetPub *HybridKEMPublicKey
}

// ─── High-level API ───────────────────────────────────────────────────────────
//
// Seal and Open are the recommended API for most callers.
// They handle wire marshalling, HMAC construction, and signing internally so
// the caller only deals with plaintext bytes and opaque wire frames.
//
// The lower-level EncryptMessage / DecryptSignedMessage + Marshal* functions
// remain available for advanced use: custom transports, server-side batching,
// audit tooling.
