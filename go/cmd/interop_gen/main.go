// interop_gen — produces interop fixtures and checks reply files between Go and TypeScript.
//
// Usage:
//   interop_gen generate <fixture.json>   — Go=Alice, writes fixture for TS=Bob
//   interop_gen verify   <reply.json> <alice_state.json>
//                                         — checks that TS=Bob replies parse; does not decrypt them

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	pqc "github.com/usegoodkey/pqc-ratchet/go/pqcratchet"
)

type Fixture struct {
	BobIdentityJSON  string   `json:"bobIdentityJSON"`
	PreKeyMessageHex string   `json:"preKeyMessageHex"`
	GoToTSMessages   []string `json:"goToTSMessages"` // hex-encoded signed message wires
	Plaintexts       []string `json:"plaintexts"`
}

type ReplyFixture struct {
	TSToGoMessages  []string `json:"tsToGoMessages"`
	ReplyPlaintexts []string `json:"replyPlaintexts"`
}

type AliceState struct {
	AliceIdentityJSON string `json:"aliceIdentityJSON"`
	BobIdentityJSON   string `json:"bobIdentityJSON"`
	PreKeyMessageHex  string `json:"preKeyMessageHex"`
}

func main() {
	if len(os.Args) < 2 {
		fatalf("usage: interop_gen <generate|verify> ...")
	}
	var err error
	switch os.Args[1] {
	case "generate":
		if len(os.Args) < 3 {
			fatalf("generate: usage: generate <fixture.json>")
		}
		err = generate(os.Args[2])
	case "verify":
		if len(os.Args) < 4 {
			fatalf("verify: usage: verify <reply.json> <alice_state.json>")
		}
		err = verify(os.Args[2], os.Args[3])
	default:
		fatalf("unknown command: %s", os.Args[1])
	}
	if err != nil {
		fatalf("%s: %v", os.Args[1], err)
	}
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

// ─── generate ────────────────────────────────────────────────────────────────

func generate(fixturePath string) error {
	bob, err := pqc.GenerateIdentity(42, 3, 10)
	if err != nil {
		return fmt.Errorf("GenerateIdentity bob: %w", err)
	}
	bobJSON, err := json.Marshal(bob)
	if err != nil {
		return fmt.Errorf("marshal bob: %w", err)
	}

	bundleWire, err := pqc.MakeBundleWire(bob, 0, 0)
	if err != nil {
		return fmt.Errorf("MakeBundleWire: %w", err)
	}

	alice, err := pqc.GenerateIdentity(7, 1, 0)
	if err != nil {
		return fmt.Errorf("GenerateIdentity alice: %w", err)
	}
	aliceJSON, err := json.Marshal(alice)
	if err != nil {
		return fmt.Errorf("marshal alice: %w", err)
	}

	bundle, err := pqc.ParseBundleWire(bundleWire)
	if err != nil {
		return fmt.Errorf("ParseBundleWire: %w", err)
	}

	aliceSess, initResult, err := pqc.CreateSessionInitiator(alice, bundle)
	if err != nil {
		return fmt.Errorf("CreateSessionInitiator: %w", err)
	}

	pkmWire := buildPKMWire(alice, bundle, initResult)
	pkmBytes := pqc.MarshalPreKeyMessageWire(pkmWire)

	plaintexts := []string{
		"hello from Go (message 1)",
		"second message from Go",
		"third — ratchet advance test",
		"fourth message",
		"fifth and final message from Go",
	}
	var msgWires []string
	for _, pt := range plaintexts {
		enc, err := aliceSess.EncryptMessage([]byte(pt))
		if err != nil {
			return fmt.Errorf("EncryptMessage: %w", err)
		}
		wire := buildSignedMessageWire(aliceSess, enc)
		msgWires = append(msgWires, hex.EncodeToString(wire))
	}

	fixture := Fixture{
		BobIdentityJSON:  string(bobJSON),
		PreKeyMessageHex: hex.EncodeToString(pkmBytes),
		GoToTSMessages:   msgWires,
		Plaintexts:       plaintexts,
	}
	if err := writeJSON(fixturePath, fixture); err != nil {
		return err
	}

	state := AliceState{
		AliceIdentityJSON: string(aliceJSON),
		BobIdentityJSON:   string(bobJSON),
		PreKeyMessageHex:  hex.EncodeToString(pkmBytes),
	}
	statePath := fixturePath + ".alice_state.json"
	if err := writeJSON(statePath, state); err != nil {
		return err
	}

	fmt.Printf("✓  fixture:     %s\n", fixturePath)
	fmt.Printf("✓  alice state: %s\n", statePath)
	return nil
}

// ─── verify ──────────────────────────────────────────────────────────────────

func verify(replyPath, statePath string) error {
	var reply ReplyFixture
	if err := readJSON(replyPath, &reply); err != nil {
		return err
	}
	var state AliceState
	if err := readJSON(statePath, &state); err != nil {
		return err
	}

	// Reconstruct Alice's identity.
	var alice pqc.Identity
	if err := json.Unmarshal([]byte(state.AliceIdentityJSON), &alice); err != nil {
		return fmt.Errorf("unmarshal alice identity: %w", err)
	}

	// Reconstruct Bob's identity (needed to rebuild the bundle).
	var bob pqc.Identity
	if err := json.Unmarshal([]byte(state.BobIdentityJSON), &bob); err != nil {
		return fmt.Errorf("unmarshal bob identity: %w", err)
	}

	// Rebuild the bundle from Bob's identity.
	bundleWire, err := pqc.MakeBundleWire(&bob, 0, -1) // OPK already consumed
	if err != nil {
		return fmt.Errorf("MakeBundleWire: %w", err)
	}
	bundle, err := pqc.ParseBundleWire(bundleWire)
	if err != nil {
		return fmt.Errorf("ParseBundleWire: %w", err)
	}

	// Decode the original PreKeyMessage to get initResult's data.
	pkmBytes, err := hex.DecodeString(state.PreKeyMessageHex)
	if err != nil {
		return fmt.Errorf("decode pkm hex: %w", err)
	}
	pkmWireMsg, err := pqc.UnmarshalPreKeyMessageWire(bytes.NewReader(pkmBytes))
	if err != nil {
		return fmt.Errorf("UnmarshalPreKeyMessageWire: %w", err)
	}
	_ = pkmWireMsg
	_ = bundle

	// Only the structure of the replies is checked. Decrypting them needs
	// Alice's session, which the state file does not hold; TestInteropGoTS
	// keeps that session in memory and decrypts the replies.
	for i, msgHex := range reply.TSToGoMessages {
		msgBytes, err := hex.DecodeString(msgHex)
		if err != nil {
			return fmt.Errorf("reply message %d: decode hex: %w", i, err)
		}
		sm, err := pqc.UnmarshalSignedMessage(msgBytes)
		if err != nil {
			return fmt.Errorf("reply message %d: unmarshal: %w", i, err)
		}
		fmt.Printf("  message %d: counter=%d ciphertext=%d bytes ✓\n",
			i, sm.Message.Counter, len(sm.Message.CipherText))
	}
	fmt.Printf("✓  %d reply messages structurally valid\n", len(reply.TSToGoMessages))
	fmt.Println("  (not decrypted: TestInteropGoTS does that)")
	return nil
}

// ─── wire helpers (mirrors ratchet_test.go) ──────────────────────────────────

func buildPKMWire(alice *pqc.Identity, bundle *pqc.PreKeyBundle, result *pqc.KEMInitiatorResult) *pqc.PreKeyMessageWire {
	var signingPub [pqc.DSAPublicKeySize]byte
	copy(signingPub[:], pqc.DSAPublicKeyBytes(alice.SigningKey.Public))

	var exchangeKeySig [pqc.DSASignatureSize]byte
	copy(exchangeKeySig[:], alice.ExchangeKeySignature)

	var exchangePub [pqc.HybridPublicKeySize]byte
	copy(exchangePub[:], alice.ExchangeKey.Public[:])

	var baseKey [pqc.HybridPublicKeySize]byte
	copy(baseKey[:], result.EphemeralKP.Public[:])

	var ct1 [pqc.HybridCiphertextSize]byte
	copy(ct1[:], result.CT1[:])

	var ct2 [pqc.HybridCiphertextSize]byte
	copy(ct2[:], result.CT2[:])

	var initiatorSig [pqc.DSASignatureSize]byte
	copy(initiatorSig[:], result.InitiatorSig)

	opkIndex := uint32(pqc.NoOneTimePreKey)
	hasCT4 := false
	var ct4 [pqc.HybridCiphertextSize]byte
	if bundle.OneTimePreKeyIndex >= 0 {
		opkIndex = uint32(bundle.OneTimePreKeyIndex)
		hasCT4 = true
		copy(ct4[:], result.CT4[:])
	}

	return &pqc.PreKeyMessageWire{
		RegistrationID:     uint32(alice.ID),
		SignedPreKeyIndex:  uint32(bundle.SignedPreKeyIndex),
		OneTimePreKeyIndex: opkIndex,
		SigningPub:         signingPub,
		ExchangeKeySig:     exchangeKeySig,
		ExchangePub:        exchangePub,
		BaseKey:            baseKey,
		CT1:                ct1,
		CT2:                ct2,
		HasCT4:             hasCT4,
		CT4:                ct4,
		InitiatorSig:       initiatorSig,
		SessionContext:     result.SessionContext,
	}
}

func buildSignedMessageWire(sess *pqc.Session, enc *pqc.EncryptResult) []byte {
	inner := pqc.MarshalMessageProtocol(&pqc.ParsedMessageProtocol{
		Counter:          uint32(enc.Counter),
		SenderRatchetPub: enc.NewRatchetPub,
		RatchetCT:        enc.RatchetCT,
		CipherText:       enc.Ciphertext,
	})
	return pqc.MarshalSignedMessage(inner, enc.HMACKey,
		sess.AD, sess.InitiatorSigningKeyBytes, sess.ResponderSigningKeyBytes)
}

// ─── JSON helpers ─────────────────────────────────────────────────────────────

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", path, err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil { //nolint:gosec // CLI tool writes operator-specified fixture path.
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path) //nolint:gosec // CLI tool reads operator-specified fixture path.
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("unmarshal %s: %w", path, err)
	}
	return nil
}
