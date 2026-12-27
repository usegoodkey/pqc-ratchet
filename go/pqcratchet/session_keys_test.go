package pqcratchet_test

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"testing"

	pqc "github.com/usegoodkey/pqc-ratchet/go/pqcratchet"
)

// openSession runs a handshake from a new initiator against bob's bundle,
// without a one-time pre-key.
func openSession(t *testing.T, bob *pqc.Identity) (aliceSess, bobSess *pqc.Session, result *pqc.KEMInitiatorResult) {
	t.Helper()
	alice, err := pqc.GenerateIdentity(1, 0, 0)
	must(t, err, "GenerateIdentity alice")
	bundleWire, err := pqc.MakeBundleWire(bob, 0, -1)
	must(t, err, "MakeBundleWire")
	bundle, err := pqc.ParseBundleWire(bundleWire)
	must(t, err, "ParseBundleWire")
	aliceSess, result, err = pqc.CreateSessionInitiator(alice, bundle)
	must(t, err, "CreateSessionInitiator")
	pkm, err := pqc.ParsePreKeyMessageWire(result.ToPreKeyMessageWire(alice, bundle))
	must(t, err, "ParsePreKeyMessageWire")
	bobSess, err = pqc.CreateSessionResponder(bob, pkm)
	must(t, err, "CreateSessionResponder")
	return aliceSess, bobSess, result
}

// TestSignedPreKeySharedByInitiators checks that sessions from several
// initiators can use one published bundle, and that running them leaves the
// identity's signed pre-key intact.
func TestSignedPreKeySharedByInitiators(t *testing.T) {
	bob, err := pqc.GenerateIdentity(2, 1, 0)
	must(t, err, "GenerateIdentity bob")
	want := *bob.SignedPreKeys[0]

	alice1, bob1, _ := openSession(t, bob)
	alice2, bob2, _ := openSession(t, bob)

	for range 2 {
		sendRecv(t, alice1, bob1, "first initiator")
		sendRecv(t, bob1, alice1, "reply to first")
	}
	if *bob.SignedPreKeys[0] != want {
		t.Fatal("a session changed the identity's signed pre-key")
	}
	for range 2 {
		sendRecv(t, alice2, bob2, "second initiator")
		sendRecv(t, bob2, alice2, "reply to second")
	}

	// A handshake started after the others have ratcheted.
	alice3, bob3, _ := openSession(t, bob)
	sendRecv(t, alice3, bob3, "third initiator")
	sendRecv(t, bob3, alice3, "reply to third")
}

// TestInitiatorResultDoesNotAliasSession checks that the session owns its
// ratchet key pair: the result carries no private key, and clearing it, as
// earlier documentation asked callers to, does not affect the session.
func TestInitiatorResultDoesNotAliasSession(t *testing.T) {
	bob, err := pqc.GenerateIdentity(2, 1, 0)
	must(t, err, "GenerateIdentity bob")
	aliceSess, bobSess, result := openSession(t, bob)

	pqc.ZeroKEMKeyPair(result.EphemeralKP)
	sendRecv(t, aliceSess, bobSess, "hello")
	sendRecv(t, bobSess, aliceSess, "reply")

	_, _, result = openSession(t, bob)
	if result.EphemeralKP.Private != (pqc.HybridKEMPrivateKey{}) {
		t.Fatal("result still holds the ephemeral private key")
	}
}

// TestLostMessageAfterManyTurns checks that a lost message leaves later ones
// readable however many turns came before, and that keys of messages known to
// be missing, and of the latest turns, survive in the full cache.
func TestLostMessageAfterManyTurns(t *testing.T) {
	bob, err := pqc.GenerateIdentity(2, 1, 0)
	must(t, err, "GenerateIdentity bob")
	alice, bobSess, _ := openSession(t, bob)
	seal := func(text string) []byte {
		t.Helper()
		wire, err := alice.Seal([]byte(text))
		must(t, err, "Seal")
		return wire
	}
	open := func(wire []byte, want string) {
		t.Helper()
		got, err := bobSess.Open(wire)
		must(t, err, "Open "+want)
		if string(got) != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}

	early := seal("early gap")
	sendRecv(t, alice, bobSess, "after the early gap")
	sendRecv(t, bobSess, alice, "reply")
	for range 25 {
		sendRecv(t, alice, bobSess, "ping")
		sendRecv(t, bobSess, alice, "pong")
	}

	sendRecv(t, alice, bobSess, "end of a turn")
	late := seal("late from the previous turn")
	sendRecv(t, bobSess, alice, "next turn")
	sendRecv(t, alice, bobSess, "new epoch")
	lost := seal("lost")
	for i := range 3 {
		open(seal(fmt.Sprintf("after loss %d", i)), fmt.Sprintf("after loss %d", i))
	}
	if n := len(bobSess.SkippedKeys); n > pqc.MaxSkip {
		t.Fatalf("%d cached keys, limit %d", n, pqc.MaxSkip)
	}
	open(late, "late from the previous turn")
	open(lost, "lost")
	open(early, "early gap")
}

// TestSkippedKeyCacheFullOfGaps checks that a cache full of keys for messages
// known to be missing refuses another gap, and that the session stays usable.
func TestSkippedKeyCacheFullOfGaps(t *testing.T) {
	bob, err := pqc.GenerateIdentity(2, 1, 0)
	must(t, err, "GenerateIdentity bob")
	alice, bobSess, _ := openSession(t, bob)
	skip := func(n int) []byte {
		t.Helper()
		for range n {
			_, err := alice.Seal(nil)
			must(t, err, "Seal")
		}
		wire, err := alice.Seal([]byte("after the gap"))
		must(t, err, "Seal")
		return wire
	}

	_, err = bobSess.Open(skip(pqc.MaxSkip))
	must(t, err, "Open after a gap of MaxSkip")
	sendRecv(t, alice, bobSess, "in order")
	sendRecv(t, bobSess, alice, "reply")
	sendRecv(t, alice, bobSess, "new epoch")
	if _, err := bobSess.Open(skip(1)); !errors.Is(err, pqc.ErrSkippedKeyCapacity) {
		t.Fatalf("got %v, want ErrSkippedKeyCapacity", err)
	}
	if n := len(bobSess.SkippedKeys); n != pqc.MaxSkip {
		t.Fatalf("%d cached keys, want %d", n, pqc.MaxSkip)
	}
}

// TestConcurrentSealOpen checks that a Session may be shared by goroutines:
// every frame has its own counter and opens, including on the first message.
func TestConcurrentSealOpen(t *testing.T) {
	bob, err := pqc.GenerateIdentity(2, 1, 0)
	must(t, err, "GenerateIdentity bob")
	alice, bobSess, _ := openSession(t, bob)

	const n = 16
	for _, dir := range []struct{ from, to *pqc.Session }{{alice, bobSess}, {bobSess, alice}} {
		frames := make([][]byte, n)
		errs := make([]error, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() { frames[i], errs[i] = dir.from.Seal([]byte{byte(i)}) })
		}
		wg.Wait()
		seen := make(map[uint32]bool)
		for i := range n {
			must(t, errs[i], "Seal")
			sm, err := pqc.UnmarshalSignedMessage(frames[i])
			must(t, err, "UnmarshalSignedMessage")
			seen[sm.Message.Counter] = true
		}
		if len(seen) != n {
			t.Fatalf("%d distinct counters for %d frames", len(seen), n)
		}
		for i := range n {
			wg.Go(func() {
				pt, err := dir.to.Open(frames[i])
				if err == nil && !bytes.Equal(pt, []byte{byte(i)}) {
					err = fmt.Errorf("got %x", pt)
				}
				errs[i] = err
			})
		}
		wg.Wait()
		for i := range n {
			must(t, errs[i], "Open")
		}
	}
}

// TestRejectedNewEpochFrame checks that a frame which starts a new epoch but
// was not made by the peer leaves the session usable, on either side.
func TestRejectedNewEpochFrame(t *testing.T) {
	bob, err := pqc.GenerateIdentity(2, 1, 0)
	must(t, err, "GenerateIdentity bob")
	alice, bobSess, _ := openSession(t, bob)

	reject := func(s *pqc.Session) {
		t.Helper()
		kp, err := pqc.GenerateKEMKeyPair(nil)
		must(t, err, "GenerateKEMKeyPair")
		ct, _, err := pqc.Encapsulate(nil, &kp.Public)
		must(t, err, "Encapsulate")
		inner := pqc.MarshalMessageProtocol(&pqc.ParsedMessageProtocol{
			SenderRatchetPub: &kp.Public, RatchetCT: ct, CipherText: make([]byte, 16),
		})
		_, err = s.Open(pqc.MarshalSignedMessage(inner, make([]byte, 32), nil, nil, nil))
		if !errors.Is(err, pqc.ErrHMACVerifyFailed) {
			t.Fatalf("got %v, want ErrHMACVerifyFailed", err)
		}
	}
	reject(bobSess)
	sendRecv(t, alice, bobSess, "first")
	reject(alice)
	sendRecv(t, bobSess, alice, "second")
	reject(bobSess)
	sendRecv(t, alice, bobSess, "third")
}

// TestFailedSendStepKeepsRatchetKey checks that a send whose ratchet step
// fails does not discard the key pair the peer still encapsulates to.
func TestFailedSendStepKeepsRatchetKey(t *testing.T) {
	bob, err := pqc.GenerateIdentity(2, 1, 0)
	must(t, err, "GenerateIdentity bob")
	alice, bobSess, _ := openSession(t, bob)
	sendRecv(t, alice, bobSess, "first")
	sendRecv(t, bobSess, alice, "second")
	sendRecv(t, alice, bobSess, "third")

	before := *bobSess.RatchetKP
	remote := bobSess.CurrentStep.RemoteRatchetKey
	invalid := new(pqc.HybridKEMPublicKey) // all-zero X25519 point is rejected
	bobSess.CurrentStep.RemoteRatchetKey = invalid
	if _, err := bobSess.Seal([]byte("reply")); err == nil {
		t.Fatal("Seal to an invalid ratchet key succeeded")
	}
	if *bobSess.RatchetKP != before {
		t.Fatal("a failed send replaced the ratchet key pair")
	}
	bobSess.CurrentStep.RemoteRatchetKey = remote
	sendRecv(t, bobSess, alice, "reply")
}

// TestIdentityUsableWhileAccepting checks that bundles can be built and the
// identity saved while sessions consume its one-time pre-keys. The race
// detector does the checking.
func TestIdentityUsableWhileAccepting(t *testing.T) {
	const n = 8
	bob, err := pqc.GenerateIdentity(2, 1, n)
	must(t, err, "GenerateIdentity bob")
	alice, err := pqc.GenerateIdentity(1, 0, 0)
	must(t, err, "GenerateIdentity alice")
	msgs := make([]*pqc.PreKeyMessage, n)
	for i := range msgs {
		bundleWire, err := pqc.MakeBundleWire(bob, 0, i)
		must(t, err, "MakeBundleWire")
		bundle, err := pqc.ParseBundleWire(bundleWire)
		must(t, err, "ParseBundleWire")
		_, result, err := pqc.CreateSessionInitiator(alice, bundle)
		must(t, err, "CreateSessionInitiator")
		msgs[i], err = pqc.ParsePreKeyMessageWire(result.ToPreKeyMessageWire(alice, bundle))
		must(t, err, "ParsePreKeyMessageWire")
	}

	var wg sync.WaitGroup
	accepted := make(chan struct{})
	wg.Go(func() {
		defer close(accepted)
		for _, m := range msgs {
			if _, err := pqc.CreateSessionResponder(bob, m); err != nil {
				t.Errorf("CreateSessionResponder: %v", err)
			}
		}
	})
	whileAccepting := func(f func() error) {
		wg.Go(func() {
			for {
				if err := f(); err != nil {
					t.Error(err)
					return
				}
				select {
				case <-accepted:
					return
				default:
				}
			}
		})
	}
	whileAccepting(func() error {
		for i := range n {
			if _, err := pqc.MakeBundleWire(bob, 0, i); err != nil {
				return err
			}
		}
		return nil
	})
	whileAccepting(func() error {
		_, err := bob.MarshalJSON()
		return err
	})
	wg.Wait()
}

// TestSealSizeLimit checks that the largest plaintext a peer accepts
// round-trips, and that Seal refuses a larger one and leaves the session as
// it was.
func TestSealSizeLimit(t *testing.T) {
	bob, err := pqc.GenerateIdentity(2, 1, 0)
	must(t, err, "GenerateIdentity bob")
	alice, bobSess, _ := openSession(t, bob)
	largest := bytes.Repeat([]byte{0xab}, 1<<20-pqc.AESGCMTagSize)

	if _, err := alice.Seal(append(largest, 0)); !errors.Is(err, pqc.ErrMessageTooLarge) {
		t.Fatalf("got %v, want ErrMessageTooLarge", err)
	}
	if alice.CurrentStep.SendingChain != nil {
		t.Fatal("a refused message advanced the ratchet")
	}
	wire, err := alice.Seal(largest)
	must(t, err, "Seal")
	got, err := bobSess.Open(wire)
	must(t, err, "Open")
	if !bytes.Equal(got, largest) {
		t.Fatal("plaintext changed in transit")
	}
}
