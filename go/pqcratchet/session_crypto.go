package pqcratchet

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"time"

	"golang.org/x/crypto/hkdf"
)

// Seal encrypts plaintext and returns a self-contained, authenticated wire
// frame ready to transmit.  Pass the returned bytes to the recipient's Open.
// The plaintext may be at most 1 MiB minus the 16-byte tag.
//
// The frame includes: message counter, sender ratchet public key, optional KEM
// ciphertext (on the first message of a new ratchet turn), the AES-256-GCM
// ciphertext, and an outer HMAC-SHA-256 authentication tag.
func (s *Session) Seal(plaintext []byte) ([]byte, error) {
	enc, err := s.EncryptMessage(plaintext)
	if err != nil {
		return nil, err
	}
	inner := MarshalMessageProtocol(&ParsedMessageProtocol{
		Counter:          uint32(enc.Counter),
		SenderRatchetPub: enc.NewRatchetPub,
		RatchetCT:        enc.RatchetCT,
		CipherText:       enc.Ciphertext,
	})
	return MarshalSignedMessage(inner, enc.HMACKey, s.AD, s.InitiatorSigningKeyBytes, s.ResponderSigningKeyBytes), nil
}

// Open verifies and decrypts a wire frame produced by the remote side's Seal.
// Returns the plaintext or an error if authentication fails, the ratchet state
// is inconsistent, or the message is a duplicate.
func (s *Session) Open(wireBytes []byte) ([]byte, error) {
	msg, err := UnmarshalSignedMessage(wireBytes)
	if err != nil {
		return nil, err
	}
	return s.DecryptSignedMessage(msg)
}

// ExportKeyingMaterial derives length bytes of keying material bound to this
// session, in the manner of the TLS exporter (RFC 5705 / RFC 8446 §7.5).
// Both peers obtain the same output for the same label and context.
//
//	info = "pqcratchet/v1/Exporter" || u32 len(label) || label || u32 len(context) || context
//	out  = HKDF-Expand(PRK=ExporterSecret, info, length)
//
// The exporter secret is derived once at X3DH and does not ratchet, so the
// output is stable for the life of the session. Use distinct labels for
// distinct purposes. Typical uses are a channel binding value that an
// approver device signs together with the operation it approves, or a key
// for an out-of-band confirmation.
//
// length must be between 1 and 8160 (255 × 32) bytes.
func (s *Session) ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error) {
	if length < 1 || length > 255*sha256.Size {
		return nil, ErrExporterLength
	}
	s.mu.Lock()
	secret := s.exporterSecret
	s.mu.Unlock()
	if len(secret) != 32 {
		return nil, errors.New("pqcratchet: session has no exporter secret")
	}
	info := make([]byte, 0, len(infoExporter)+8+len(label)+len(context))
	info = append(info, infoExporter...)
	info = appendUint32(info, uint32(len(label)))
	info = append(info, label...)
	info = appendUint32(info, uint32(len(context)))
	info = append(info, context...)
	out := make([]byte, length)
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, secret, info), out); err != nil {
		return nil, fmt.Errorf("pqcratchet: exporter HKDF: %w", err)
	}
	return out, nil
}

// EncryptMessage encrypts plaintext, advancing the ratchet if necessary. It
// returns ErrMessageTooLarge, and leaves the session as it was, if the peer
// would refuse the ciphertext for its size.
func (s *Session) EncryptMessage(plaintext []byte) (*EncryptResult, error) {
	return s.encryptMessage(plaintext, rand.Reader)
}

func (s *Session) encryptMessage(plaintext []byte, r io.Reader) (*EncryptResult, error) {
	if len(plaintext) > maxCiphertextSize-AESGCMTagSize {
		return nil, ErrMessageTooLarge
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	res := &EncryptResult{}

	// If we have a receiving chain but no sending chain, take a KEM ratchet step:
	// generate a new KEM keypair and encapsulate against the remote ratchet key.
	// Zero the old ratchet private key before replacing it — per X3DH spec §3.3,
	// ephemeral private keys must be deleted after use to provide forward secrecy.
	// The swap waits until the step has succeeded: if it fails, the session
	// keeps the key pair the peer still encapsulates against.
	var newKP *HybridKEMKeyPair
	if s.CurrentStep.ReceivingChain != nil && s.CurrentStep.SendingChain == nil {
		var err error
		if newKP, err = GenerateKEMKeyPair(r); err != nil {
			return nil, fmt.Errorf("ratchet keygen: %w", err)
		}
	}

	// Ensure we have a sending chain.
	if s.CurrentStep.SendingChain == nil {
		if s.CurrentStep.RemoteRatchetKey == nil {
			return nil, ErrNoRatchetKey
		}
		chain, ct, err := s.createSendingChain(r, s.CurrentStep.RemoteRatchetKey)
		if err != nil {
			return nil, err
		}
		s.CurrentStep.SendingChain = chain
		s.CurrentStep.EpochRatchetCT = ct
		if newKP != nil {
			ZeroKEMKeyPair(s.RatchetKP)
			s.RatchetKP = newKP
		}
	}

	// Step the symmetric chain.
	cipherKey, err := s.CurrentStep.SendingChain.Step()
	if err != nil {
		return nil, err
	}

	mk, err := DeriveMessageKeys(cipherKey)
	if err != nil {
		return nil, err
	}

	ct, err := AESGCMEncrypt(mk.AESKey, mk.Nonce, s.AD, plaintext)
	if err != nil {
		return nil, err
	}

	res.Ciphertext = ct
	res.HMACKey = mk.HMACKey
	res.Counter = s.CurrentStep.SendingChain.Counter - 1
	// Always carry the epoch's RatchetCT so any message can bootstrap the
	// receiver's chain regardless of arrival order.
	res.RatchetCT = s.CurrentStep.EpochRatchetCT
	// Always carry the current ratchet public key so the receiver can
	// identify which epoch this message belongs to.
	res.NewRatchetPub = &s.RatchetKP.Public

	return res, nil
}

// ─── Decrypt ─────────────────────────────────────────────────────────────────

// IncomingMessage contains everything needed to decrypt a received message.
type IncomingMessage struct {
	Ciphertext []byte
	// RatchetPub is the sender's current ratchet KEM public key.
	RatchetPub *HybridKEMPublicKey
	// RatchetCT is the KEM ciphertext for this ratchet step (nil if sender
	// reused the existing chain without a ratchet step).
	RatchetCT *HybridKEMCiphertext
	Counter   int
}

// ratchetSnapshot captures all session state that deriveMessageKeys might
// mutate so we can roll back if HMAC verification fails.
//
// RatchetKP is included even though deriveMessageKeysLocked does not modify
// it directly. This closes a structural gap: createReceivingChain reads
// s.RatchetKP.Private, and if encryptMessage ever zeroes RatchetKP between
// snapshot and HMAC verification (impossible under the current mutex design,
// but fragile if threading changes), a rollback must also restore RatchetKP.
// Snapshotting it here makes the invariant explicit and enforced rather than
// relying on an implicit ordering assumption.
//
// Note: we snapshot the pointer, not a deep copy of the key material. This is
// safe because encryptMessage replaces s.RatchetKP with a new allocation
// (ZeroKEMKeyPair(oldKP); s.RatchetKP = newKP) rather than mutating the
// existing struct in place. Restoring the pointer restores the old keypair.
type ratchetSnapshot struct {
	rootKey     []byte
	currentStep *KEMRatchetStep
	steps       []*KEMRatchetStep
	skippedKeys map[string]*skippedKeyEntry
	ratchetKP   *HybridKEMKeyPair
	// AD, InitiatorSigningKeyBytes, and ResponderSigningKeyBytes are immutable
	// after session creation and read by Seal without holding s.mu, so they
	// must not be rewritten on restore.
}

func (s *Session) snapshot() *ratchetSnapshot {
	rootKeyCopy := make([]byte, len(s.RootKey))
	copy(rootKeyCopy, s.RootKey)

	// Deep-copy CurrentStep (chains mutate their counter and root key).
	//
	// RemoteRatchetKey and EpochRatchetCT are copied as pointers, not values.
	// This is safe because HybridKEMPublicKey and HybridKEMCiphertext are
	// fixed-size [N]byte arrays — they cannot be mutated through a pointer
	// without reassigning the pointer itself. When a new ratchet step replaces
	// these fields in the live CurrentStep, the snapshot retains the old
	// pointers unaffected. If this code is ever changed to use mutable types
	// here, these must be deep-copied instead.
	stepCopy := &KEMRatchetStep{
		RemoteRatchetKey: s.CurrentStep.RemoteRatchetKey,
		EpochRatchetCT:   s.CurrentStep.EpochRatchetCT,
	}
	if s.CurrentStep.SendingChain != nil {
		sc := *s.CurrentStep.SendingChain
		stepCopy.SendingChain = &sc
	}
	if s.CurrentStep.ReceivingChain != nil {
		rc := *s.CurrentStep.ReceivingChain
		stepCopy.ReceivingChain = &rc
	}

	// Shallow-copy steps slice — we only need to restore the slice header.
	stepsCopy := make([]*KEMRatchetStep, len(s.Steps))
	copy(stepsCopy, s.Steps)

	// Shallow-copy skipped keys map — entries are immutable once written.
	skippedKeysCopy := make(map[string]*skippedKeyEntry, len(s.SkippedKeys))
	for k, v := range s.SkippedKeys {
		skippedKeysCopy[k] = v
	}

	return &ratchetSnapshot{
		rootKey:     rootKeyCopy,
		currentStep: stepCopy,
		steps:       stepsCopy,
		skippedKeys: skippedKeysCopy,
		ratchetKP:   s.RatchetKP,
	}
}

func (s *Session) restore(snap *ratchetSnapshot) {
	s.RootKey = snap.rootKey
	s.CurrentStep = snap.currentStep
	s.Steps = snap.steps
	s.SkippedKeys = snap.skippedKeys
	s.RatchetKP = snap.ratchetKP
}

// DecryptSignedMessage decrypts a received message after verifying its HMAC.
//
// Security ordering:
//  1. Snapshot session state (so we can roll back on auth failure).
//  2. Speculatively derive message keys (advances ratchet in the snapshot copy).
//  3. Verify HMAC over (WireVersion || AD || initiatorSigningKey || responderSigningKey || messageRaw).
//     AD = Encode(IKA) || Encode(IKB) || TranscriptHash binds the MAC to the
//     session identity keys and to this handshake. Initiator and responder keys are
//     stable session roles so both sides compute the same input regardless of
//     who is currently sending.
//     messageRaw already contains the RatchetCT bytes (the MessageProtocol wire
//     format includes HasRatchetCT + RatchetCT verbatim), so no separate binding
//     of the KEM ciphertext is needed.
//  4. Only on HMAC success: commit the derived state.
//     On failure: restore the snapshot and return ErrHMACVerifyFailed.
//  5. Decrypt with AES-256-GCM (GCM tag is the last 16 bytes of CipherText).
func (s *Session) DecryptSignedMessage(msg *ParsedMessageSigned) ([]byte, error) {
	if msg.Message == nil || msg.MessageRaw == nil {
		return nil, errors.New("signed message missing fields")
	}
	if len(s.InitiatorSigningKeyBytes) == 0 || len(s.ResponderSigningKeyBytes) == 0 {
		return nil, ErrMissingSigningKey
	}

	incoming := &IncomingMessage{
		Ciphertext: msg.Message.CipherText,
		RatchetPub: msg.Message.SenderRatchetPub,
		RatchetCT:  msg.Message.RatchetCT,
		Counter:    int(msg.Message.Counter),
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Step 1: snapshot — so we can roll back if HMAC fails.
	snap := s.snapshot()

	// Step 2: speculatively derive message keys, mutating session state.
	mk, err := s.deriveMessageKeysLocked(incoming)
	if err != nil {
		s.restore(snap)
		return nil, err
	}

	// Step 3: verify HMAC before any use of derived keys or decryption.
	//
	// Signed data layout: WireVersion || AD || initiatorSigningKey || responderSigningKey || messageRaw
	//
	// Initiator and responder roles are stable session properties, so both
	// sides compute the same byte string regardless of who is currently
	// encrypting. This avoids the Local/Remote perspective inversion bug
	// where sender and receiver would disagree on field order.
	//
	// messageRaw already contains RatchetCT verbatim (HasRatchetCT + bytes),
	// so no separate binding of the KEM ciphertext is needed.
	expected := hmacSHA256(mk.HMACKey, buildHMACInput(s.AD, s.InitiatorSigningKeyBytes, s.ResponderSigningKeyBytes, msg.MessageRaw))

	if subtle.ConstantTimeCompare(expected, msg.Signature) != 1 {
		// Roll back: unauthenticated input must not advance ratchet state.
		s.restore(snap)
		return nil, ErrHMACVerifyFailed
	}

	// Step 4: HMAC verified — state is committed (snapshot discarded).
	// Step 5: decrypt with AES-256-GCM (tag is included in CipherText).
	// s.AD is passed as GCM additional data — the decrypt will fail if the
	// ciphertext was produced in a different session (different identity keys).
	return AESGCMDecrypt(mk.AESKey, mk.Nonce, s.AD, msg.Message.CipherText)
}

func (s *Session) deriveMessageKeysLocked(msg *IncomingMessage) (*MessageKeys, error) {
	// Prune expired skipped keys.
	if s.SkippedKeyTTL > 0 {
		now := time.Now()
		for id, e := range s.SkippedKeys {
			if now.Sub(e.CachedAt) > s.SkippedKeyTTL {
				delete(s.SkippedKeys, id)
			}
		}
	}

	// Check for a cached skipped key (out-of-order delivery).
	skID := skippedKeyID(msg.RatchetPub, msg.Counter)
	if entry, ok := s.SkippedKeys[skID]; ok {
		delete(s.SkippedKeys, skID)
		return entry.Keys, nil
	}

	// Determine if this is a new ratchet key.
	needNewStep := false
	if s.CurrentStep.RemoteRatchetKey != nil {
		if !bytes.Equal(s.CurrentStep.RemoteRatchetKey[:], msg.RatchetPub[:]) {
			needNewStep = true
		}
	}

	if needNewStep {
		if s.CurrentStep.ReceivingChain != nil {
			// Cache any remaining out-of-order keys from the old epoch.
			// We cache up to maxOldEpochSkip ahead of the current chain counter
			// to allow late delivery of messages from the previous ratchet epoch.
			// We do NOT use MaxSkip here — that would derive 1000 keys on every
			// turn, nearly all for messages that were never sent.
			oldTarget := s.CurrentStep.ReceivingChain.Counter + maxOldEpochSkip
			if err := s.cacheSkippedKeys(s.CurrentStep.RemoteRatchetKey, s.CurrentStep.ReceivingChain, oldTarget, true); err != nil && !errors.Is(err, ErrSkippedKeyCapacity) {
				return nil, err
			}
		}
		s.Steps = append(s.Steps, s.CurrentStep)
		if len(s.Steps) > maxRatchetStackSize {
			s.Steps = s.Steps[len(s.Steps)-maxRatchetStackSize:]
		}
		s.CurrentStep = &KEMRatchetStep{
			RemoteRatchetKey: msg.RatchetPub,
		}
	}

	if s.CurrentStep.ReceivingChain == nil {
		s.CurrentStep.RemoteRatchetKey = msg.RatchetPub
		if msg.RatchetCT == nil {
			return nil, errors.New("pqcratchet: ratchet step required but no KEM ciphertext in message")
		}
		chain, err := s.createReceivingChain(&s.RatchetKP.Private, msg.RatchetCT)
		if err != nil {
			return nil, err
		}
		s.CurrentStep.ReceivingChain = chain
	}

	// Validate counter.
	if msg.Counter < s.CurrentStep.ReceivingChain.Counter {
		return nil, ErrDuplicateMessage
	}
	if msg.Counter-s.CurrentStep.ReceivingChain.Counter > MaxSkip {
		return nil, ErrCounterTooLarge
	}

	if err := s.cacheSkippedKeys(msg.RatchetPub, s.CurrentStep.ReceivingChain, msg.Counter, false); err != nil {
		return nil, err
	}

	cipherKey, err := s.CurrentStep.ReceivingChain.Step()
	if err != nil {
		return nil, err
	}
	return DeriveMessageKeys(cipherKey)
}

func (s *Session) cacheSkippedKeys(ratchetPub *HybridKEMPublicKey, chain *SymmetricChain, target int, speculative bool) error {
	s.evictSpeculativeKeys(len(s.SkippedKeys) + target - chain.Counter - MaxSkip)
	for chain.Counter < target {
		if len(s.SkippedKeys) >= MaxSkip {
			// Cache is full of keys for messages known to be missing. Keys
			// between chain.Counter and target-1 are lost.
			// Return a sentinel so callers can surface this to the application;
			// messages whose keys were not cached cannot be decrypted later.
			// This is a deliberate DoS defence: an unbounded cache is exploitable
			// by a sender who forces the receiver to store millions of skipped keys.
			return ErrSkippedKeyCapacity
		}
		cipherKey, err := chain.Step()
		if err != nil {
			return err
		}
		mk, err := DeriveMessageKeys(cipherKey)
		if err != nil {
			return err
		}
		s.SkippedKeys[skippedKeyID(ratchetPub, chain.Counter-1)] = &skippedKeyEntry{
			Keys:        mk,
			CachedAt:    time.Now(),
			Speculative: speculative,
		}
	}
	return nil
}

// evictSpeculativeKeys removes up to n speculative keys from the cache, oldest
// first.
func (s *Session) evictSpeculativeKeys(n int) {
	if n <= 0 {
		return
	}
	var ids []string
	for id, e := range s.SkippedKeys {
		if e.Speculative {
			ids = append(ids, id)
		}
	}
	slices.SortFunc(ids, func(a, b string) int {
		return s.SkippedKeys[a].CachedAt.Compare(s.SkippedKeys[b].CachedAt)
	})
	for _, id := range ids[:min(n, len(ids))] {
		delete(s.SkippedKeys, id)
	}
}

// skippedKeyID returns the cache key for a skipped message entry.
// Uses the first 32 bytes of the ratchet public key as the epoch discriminator.
//
// Security note: only 32 of 1216 bytes are used. For honest senders, all
// bytes are high-entropy random material and collision probability is
// negligible (~2^-128 for 32 bytes of uniform randomness). An adversary who
// crafts a public key matching the first 32 bytes of a prior ratchet key at
// a given counter would cause the wrong MessageKeys to be returned; the
// subsequent HMAC check would then fail and roll back state — no corruption,
// just a decryption failure. The full key is not used to avoid the allocation
// cost of hex.EncodeToString(pub[:]) = 2432 chars on the hot decrypt path.
func skippedKeyID(pub *HybridKEMPublicKey, counter int) string {
	return hex.EncodeToString(pub[:32]) + ":" + strconv.Itoa(counter)
}

// ToPreKeyMessageWire builds the PreKeyMessageWire struct from the X3DH result
// so it can be passed directly to MarshalPreKeyMessageWire.
// This is a convenience method to avoid field-by-field construction at the call site.
func (r *KEMInitiatorResult) ToPreKeyMessageWire(alice *Identity, bundle *PreKeyBundle) *PreKeyMessageWire {
	m := &PreKeyMessageWire{
		RegistrationID:     uint32(alice.ID),
		SignedPreKeyIndex:  uint32(bundle.SignedPreKeyIndex),
		OneTimePreKeyIndex: NoOneTimePreKey,
	}
	if bundle.OneTimePreKeyIndex >= 0 && r.CT4 != nil {
		m.OneTimePreKeyIndex = uint32(bundle.OneTimePreKeyIndex)
		m.HasCT4 = true
		copy(m.CT4[:], r.CT4[:])
	}
	m.SessionContext = cloneBytes(r.SessionContext)
	copy(m.SigningPub[:], DSAPublicKeyBytes(alice.SigningKey.Public))
	copy(m.ExchangeKeySig[:], alice.ExchangeKeySignature)
	copy(m.ExchangePub[:], alice.ExchangeKey.Public[:])
	copy(m.BaseKey[:], r.EphemeralKP.Public[:])
	copy(m.CT1[:], r.CT1[:])
	copy(m.CT2[:], r.CT2[:])
	copy(m.InitiatorSig[:], r.InitiatorSig)
	return m
}
