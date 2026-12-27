package pqcratchet_test

import (
	"sync"
	"testing"

	pqc "github.com/usegoodkey/pqc-ratchet/go/pqcratchet"
)

// TestOPKConcurrentReservation fires many concurrent CreateSessionResponder
// calls targeting the same OPK index. The mutex in CreateSessionResponder must
// ensure the OPK is consumed exactly once; all other goroutines must find a nil
// slot and receive an error, not a duplicate session derived from the reused key.
func TestOPKConcurrentReservation(t *testing.T) {
	alice, err := pqc.GenerateIdentity(1, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := pqc.GenerateIdentity(2, 1, 1) // 1 OPK
	if err != nil {
		t.Fatal(err)
	}

	// Build a bundle that uses OPK index 0.
	bundleWire, err := pqc.MakeBundleWire(bob, 0, 0) // spkIdx=0, opkIdx=0
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := pqc.ParseBundleWire(bundleWire)
	if err != nil {
		t.Fatal(err)
	}

	_, result, err := pqc.CreateSessionInitiator(alice, bundle)
	if err != nil {
		t.Fatal(err)
	}

	// Build the wire PreKeyMessage that all goroutines will present to Bob.
	pkmWire := buildPKMWire(t, alice, bundle, result)
	pkm, err := pqc.ParsePreKeyMessageWire(pkmWire)
	if err != nil {
		t.Fatal(err)
	}

	const goroutines = 50
	successes := make(chan bool, goroutines)
	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := pqc.CreateSessionResponder(bob, pkm)
			successes <- (err == nil)
		}()
	}
	wg.Wait()
	close(successes)

	var nSuccess int
	for ok := range successes {
		if ok {
			nSuccess++
		}
	}
	if nSuccess != 1 {
		t.Errorf("expected exactly 1 successful OPK use, got %d", nSuccess)
	}
}

// TestConcurrentSealAndFailedOpen verifies that concurrent Seal calls do not
// race with failed Open calls that trigger session.restore rollback.
func TestConcurrentSealAndFailedOpen(t *testing.T) {
	alice, err := pqc.GenerateIdentity(1, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := pqc.GenerateIdentity(2, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	bundleWire, err := pqc.MakeBundleWire(bob, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := pqc.ParseBundleWire(bundleWire)
	if err != nil {
		t.Fatal(err)
	}
	aliceSess, result, err := pqc.CreateSessionInitiator(alice, bundle)
	if err != nil {
		t.Fatal(err)
	}
	pkmWire := buildPKMWire(t, alice, bundle, result)
	pkm, err := pqc.ParsePreKeyMessageWire(pkmWire)
	if err != nil {
		t.Fatal(err)
	}
	bobSess, err := pqc.CreateSessionResponder(bob, pkm)
	if err != nil {
		t.Fatal(err)
	}

	validFrame, err := bobSess.Seal([]byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	// Flip a bit in the HMAC so Open enters DecryptSignedMessage and triggers restore.
	badFrame := append([]byte(nil), validFrame...)
	badFrame[len(badFrame)-1] ^= 0xff

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			if _, err := aliceSess.Seal([]byte("ping")); err != nil {
				t.Errorf("Seal: %v", err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			if _, err := aliceSess.Open(badFrame); err == nil {
				t.Errorf("expected tampered frame to fail")
				return
			}
		}
	}()
	wg.Wait()
}

// TestNegativeSignedPreKeyIndexRejected checks that negative signed pre-key
// indices return an error rather than panicking.
func TestNegativeSignedPreKeyIndexRejected(t *testing.T) {
	bob, err := pqc.GenerateIdentity(2, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pqc.MakeBundleWire(bob, -1, -1); err == nil {
		t.Fatal("MakeBundleWire accepted negative spkIndex")
	}
	if _, err := pqc.CreateSessionResponder(bob, &pqc.PreKeyMessage{SignedPreKeyIndex: -1}); err == nil {
		t.Fatal("CreateSessionResponder accepted negative SignedPreKeyIndex")
	}
}
