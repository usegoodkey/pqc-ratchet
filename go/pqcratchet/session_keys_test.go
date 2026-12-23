package pqcratchet_test

import (
	"bytes"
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
