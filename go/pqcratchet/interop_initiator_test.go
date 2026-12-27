package pqcratchet_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	pqc "github.com/usegoodkey/pqc-ratchet/go/pqcratchet"
)

// TestInteropGoTSInitiator is TestInteropGoTS with the roles swapped: the
// TypeScript package initiates and Go responds, over several ratchet turns.
// Two TypeScript initiators use the same bundle, one after the other.
// It skips, or fails under PQC_REQUIRE_INTEROP=1, on the same conditions.
func TestInteropGoTSInitiator(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping interop test in short mode")
	}
	skip := t.Skipf
	if os.Getenv("PQC_REQUIRE_INTEROP") == "1" {
		skip = t.Fatalf
	}
	ts, err := filepath.Abs("../../ts")
	must(t, err, "locate ts/")
	if _, err := os.Stat(filepath.Join(ts, "build", "index.js")); err != nil {
		skip("TS build missing (%v); run `npm run build` in %s", err, ts)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		skip("node not found in PATH; skipping interop test")
	}

	bob, err := pqc.GenerateIdentity(42, 1, 1)
	must(t, err, "GenerateIdentity bob")
	for _, opk := range []int{0, -1} {
		t.Run(fmt.Sprintf("oneTimePreKey=%d", opk), func(t *testing.T) {
			runTSInitiator(t, node, filepath.Join(ts, "scripts", "interop_initiator.mjs"), bob, opk)
		})
	}
}

func runTSInitiator(t *testing.T, node, script string, bob *pqc.Identity, opk int) {
	const exporterLabel = "goodkey approval"
	sessionContext := []byte("sid=s_interop;\x00\xff")

	cmd := exec.CommandContext(t.Context(), node, script)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	must(t, err, "stdin")
	stdout, err := cmd.StdoutPipe()
	must(t, err, "stdout")
	must(t, cmd.Start(), "start node")
	enc, dec := json.NewEncoder(stdin), json.NewDecoder(stdout)

	b, err := pqc.MakeBundleWire(bob, 0, opk)
	must(t, err, "MakeBundleWire")
	bundle := map[string]any{
		"registrationId":      b.RegistrationID,
		"identitySigningPub":  hex.EncodeToString(b.SigningPub[:]),
		"identityExchangePub": hex.EncodeToString(b.ExchangePub[:]),
		"exchangeKeySig":      hex.EncodeToString(b.ExchangeKeySig[:]),
		"signedPreKeyPub":     hex.EncodeToString(b.SignedPreKeyPub[:]),
		"signedPreKeyIndex":   b.SignedPreKeyIndex,
		"signedPreKeySig":     hex.EncodeToString(b.SignedPreKeySig[:]),
	}
	if b.HasOneTimePreKey {
		bundle["oneTimePreKeyPub"] = hex.EncodeToString(b.OneTimePreKeyPub[:])
		bundle["oneTimePreKeyIndex"] = b.OneTimePreKeyIndex
	}
	must(t, enc.Encode(map[string]any{
		"bundle": bundle, "contextHex": hex.EncodeToString(sessionContext), "exporterLabel": exporterLabel,
	}), "send bundle")

	var hello struct {
		PreKeyMessageHex, TranscriptHashHex, ExporterHex string
		Frames                                           []string
	}
	must(t, dec.Decode(&hello), "read handshake")
	pkmBytes, err := hex.DecodeString(hello.PreKeyMessageHex)
	must(t, err, "decode PreKeyMessage")
	raw, err := pqc.UnmarshalPreKeyMessageWire(bytes.NewReader(pkmBytes))
	must(t, err, "UnmarshalPreKeyMessageWire")
	pkm, err := pqc.ParsePreKeyMessageWire(raw)
	must(t, err, "ParsePreKeyMessageWire")
	sess, err := pqc.CreateSessionResponder(bob, pkm)
	must(t, err, "CreateSessionResponder")

	if sess.RemoteIdentity.ID != 7 {
		t.Fatalf("remote identity id %d, want the TS initiator's 7", sess.RemoteIdentity.ID)
	}
	if !bytes.Equal(sess.SessionContext, sessionContext) {
		t.Fatalf("session context %x, want %x", sess.SessionContext, sessionContext)
	}
	if got := hex.EncodeToString(sess.TranscriptHash); got != hello.TranscriptHashHex {
		t.Fatalf("transcript hash: Go %s, TS %s", got, hello.TranscriptHashHex)
	}
	export, err := sess.ExportKeyingMaterial(exporterLabel, nil, 32)
	must(t, err, "ExportKeyingMaterial")
	if got := hex.EncodeToString(export); got != hello.ExporterHex {
		t.Fatalf("exporter: Go %s, TS %s", got, hello.ExporterHex)
	}

	frames := hello.Frames
	for turn := 1; ; turn++ {
		if len(frames) != 3 {
			t.Fatalf("turn %d: %d frames from TS, want 3", turn, len(frames))
		}
		for i, f := range frames {
			wire, err := hex.DecodeString(f)
			must(t, err, "decode frame")
			pt, err := sess.Open(wire)
			must(t, err, fmt.Sprintf("Open turn %d frame %d", turn, i))
			if want := fmt.Sprintf("TS turn %d message %d", turn, i+1); string(pt) != want {
				t.Fatalf("got %q, want %q", pt, want)
			}
		}
		if turn == 4 {
			break
		}

		var want, replies []string
		for i := range 3 {
			text := fmt.Sprintf("Go turn %d message %d", turn, i+1)
			wire, err := sess.Seal([]byte(text))
			must(t, err, "Seal")
			want, replies = append(want, text), append(replies, hex.EncodeToString(wire))
		}
		must(t, enc.Encode(map[string]any{"frames": replies}), "send replies")
		var reply struct{ Plaintexts, Frames []string }
		must(t, dec.Decode(&reply), "read turn")
		if fmt.Sprint(reply.Plaintexts) != fmt.Sprint(want) {
			t.Fatalf("TS read %q, want %q", reply.Plaintexts, want)
		}
		frames = reply.Frames
	}
	must(t, stdin.Close(), "close stdin")
	must(t, cmd.Wait(), "node exit")
}
