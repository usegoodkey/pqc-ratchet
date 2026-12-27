// challenge_vectors_gen writes the shared ComputeChallengeV2 test vectors.
//
// Usage (from go/):
//
//	challenge_vectors_gen <testdata dir>    # e.g. pqcratchet/testdata
//
// The argument is a directory, not a file: it writes challenge_v2_vectors.json into it.
// Keys are real ML-DSA-65 public keys and nonces are derived from fixed seeds, so the output is reproducible.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	pqc "github.com/usegoodkey/pqc-ratchet/go/pqcratchet"
)

func main() {
	if len(os.Args) != 2 {
		fatalf("usage: challenge_vectors_gen <testdata dir>\n\nWrites challenge_v2_vectors.json into <testdata dir> (pqcratchet/testdata from go/).")
	}
	if err := generateV2(filepath.Join(os.Args[1], "challenge_v2_vectors.json")); err != nil {
		fatalf("generate: %v", err)
	}
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

// pubKey derives the i-th ML-DSA-65 public key from seed SHA-256("challenge_vectors_gen/<i>").
func pubKey(i int) []byte {
	seed := sha256.Sum256([]byte(fmt.Sprintf("challenge_vectors_gen/%d", i)))
	pub, _ := mldsa65.NewKeyFromSeed(&seed)
	return pqc.DSAPublicKeyBytes(pub)
}

func writeJSON(path string, v any) error {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(out, '\n'), 0o600) //nolint:gosec // CLI tool writes operator-specified vector path.
}

type VectorV2 struct {
	Note             string `json:"note"`
	ServerSigningPub string `json:"serverSigningPub"`
	ClientSigningPub string `json:"clientSigningPub"`
	ClientNonce      string `json:"clientNonce"`
	ServerNonce      string `json:"serverNonce"`
	Commit           string `json:"commit"`
	Pin              string `json:"pin"`
}

type FileV2 struct {
	Description string     `json:"description"`
	Vectors     []VectorV2 `json:"vectors"`
}

// nonce derives the i-th challenge nonce as SHA-256("challenge_vectors_gen/nonce/<i>").
func nonce(i int) []byte {
	n := sha256.Sum256([]byte(fmt.Sprintf("challenge_vectors_gen/nonce/%d", i)))
	return n[:]
}

func vectorV2(note string, server, client, clientNonce, serverNonce []byte) (VectorV2, error) {
	commit, err := pqc.CommitChallengeNonce(client, clientNonce)
	if err != nil {
		return VectorV2{}, err
	}
	pin, err := pqc.ComputeChallengeV2(server, client, clientNonce, serverNonce)
	if err != nil {
		return VectorV2{}, err
	}
	return VectorV2{
		Note:             note,
		ServerSigningPub: hex.EncodeToString(server),
		ClientSigningPub: hex.EncodeToString(client),
		ClientNonce:      hex.EncodeToString(clientNonce),
		ServerNonce:      hex.EncodeToString(serverNonce),
		Commit:           hex.EncodeToString(commit),
		Pin:              pin,
	}, nil
}

// checkV2 finds the swap, serverNonce-only and clientNonce-only pairs by content and checks each changes what it should.
func checkV2(vs []VectorV2) error {
	found := map[string]bool{}
	for _, x := range vs {
		for _, y := range vs {
			sameNonces := x.ClientNonce == y.ClientNonce && x.ServerNonce == y.ServerNonce
			sameKeys := x.ServerSigningPub == y.ServerSigningPub && x.ClientSigningPub == y.ClientSigningPub
			switch {
			case sameNonces && x.ServerSigningPub == y.ClientSigningPub && x.ClientSigningPub == y.ServerSigningPub && x.ServerSigningPub != x.ClientSigningPub:
				if x.Pin == y.Pin || x.Commit == y.Commit {
					return errors.New("swapped keys give the same PIN or commit")
				}
				found["swap"] = true
			case sameKeys && x.ClientNonce == y.ClientNonce && x.ServerNonce != y.ServerNonce:
				if x.Pin == y.Pin || x.Commit != y.Commit {
					return errors.New("serverNonce-only change must keep the commit and change the PIN")
				}
				found["serverNonce"] = true
			case sameKeys && x.ClientNonce != y.ClientNonce && x.ServerNonce == y.ServerNonce:
				if x.Pin == y.Pin || x.Commit == y.Commit {
					return errors.New("clientNonce-only change must change the commit and the PIN")
				}
				found["clientNonce"] = true
			}
		}
	}
	for _, k := range []string{"swap", "serverNonce", "clientNonce"} {
		if !found[k] {
			return fmt.Errorf("no %s pair among the vectors", k)
		}
	}
	return nil
}

func generateV2(path string) error {
	a, b, c, d := pubKey(0), pubKey(1), pubKey(2), pubKey(3)
	cn, sn := nonce(0), nonce(1)

	cases := []struct {
		note                           string
		server, client, cNonce, sNonce []byte
	}{
		{"base", a, b, cn, sn},
		{"vector 0 with server and client keys swapped", b, a, cn, sn},
		{"vector 0 with only serverNonce changed", a, b, cn, nonce(2)},
		{"vector 0 with only clientNonce changed", a, b, nonce(3), sn},
		{"independent key pair and nonces", c, d, nonce(4), nonce(5)},
	}
	var vs []VectorV2
	for _, k := range cases {
		v, err := vectorV2(k.note, k.server, k.client, k.cNonce, k.sNonce)
		if err != nil {
			return err
		}
		vs = append(vs, v)
	}
	if err := checkV2(vs); err != nil {
		return err
	}

	// Search the serverNonce sequence for a PIN with a leading zero.
	for i := 6; ; i++ {
		if i > 10_000 {
			return errors.New("no leading-zero PIN found")
		}
		v, err := vectorV2("leading-zero PIN", a, b, cn, nonce(i))
		if err != nil {
			return err
		}
		if strings.HasPrefix(v.Pin, "0") {
			vs = append(vs, v)
			break
		}
	}

	return writeJSON(path, FileV2{
		Description: `pqcratchet commit-then-reveal pairing-code vectors (generated by go/cmd/challenge_vectors_gen; do not edit). ` +
			`thumb(k) = SHA-256(k); commit = SHA-256("pqcratchet/v1/Commit" || thumb(clientSigningPub) || clientNonce); ` +
			`digest = SHA-256("pqcratchet/v1/Challenge2" || thumb(serverSigningPub) || thumb(clientSigningPub) || clientNonce || serverNonce); ` +
			`pin = big-endian uint64(digest[0:8]) mod 1000000, zero-padded to 6 digits. ` +
			`Keys are hex-encoded ML-DSA-65 public keys; nonces are 32 bytes, hex-encoded.`,
		Vectors: vs,
	})
}
