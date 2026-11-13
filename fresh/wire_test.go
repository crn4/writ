package fresh

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

var chainID = []byte("writ-test")

type signer struct {
	k  sig.PrivateKey
	id op.KeyID
}

func anchors(t *testing.T, n int) ([]signer, []Anchor) {
	t.Helper()
	var ss []signer
	var as []Anchor
	for range n {
		k, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		p := k.Public()
		pk, _ := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
		ss = append(ss, signer{k, pk.ID()})
		as = append(as, Anchor{ID: pk.ID(), Key: p})
	}
	return ss, as
}

func (s *signer) respond(t *testing.T, nonce *Nonce, height uint64) Response {
	t.Helper()
	r := Response{Anchor: s.id, Height: height, HeaderHash: sha256.Sum256([]byte{byte(height)})}
	sg, err := s.k.Sign(rand.Reader, AppendMessage(nil, chainID, nonce, &r.HeaderHash))
	if err != nil {
		t.Fatal(err)
	}
	r.Sig = sg
	return r
}

func (s *signer) respondHash(t *testing.T, nonce *Nonce, height uint64, hash [32]byte) Response {
	t.Helper()
	r := Response{Anchor: s.id, Height: height, HeaderHash: hash}
	sg, err := s.k.Sign(rand.Reader, AppendMessage(nil, chainID, nonce, &r.HeaderHash))
	if err != nil {
		t.Fatal(err)
	}
	r.Sig = sg
	return r
}

func check(height uint64, hash [32]byte) (Head, error) {
	if hash != sha256.Sum256([]byte{byte(height)}) {
		return Head{}, errors.New("unknown header")
	}
	return Head{Height: height, Time: 1000 + height}, nil
}

func TestWireRoundTrip(t *testing.T) {
	var n Nonce
	n[3] = 7
	got, err := DecodeRequest(AppendRequest(nil, &n))
	if err != nil || got != n {
		t.Fatalf("request: %v", err)
	}
	ss, _ := anchors(t, 1)
	r := ss[0].respond(t, &n, 9)
	b := r.Append(nil)
	back, err := DecodeResponse(b)
	if err != nil || back != r {
		t.Fatalf("response: %v", err)
	}
	for _, bad := range [][]byte{b[:len(b)-1], append(b, 0), {0x82, 0x02, 0x40}} {
		if _, err := DecodeResponse(bad); err == nil {
			t.Fatalf("%x decoded", bad)
		}
	}
	if _, err := DecodeRequest(AppendRequest(nil, &n)[:10]); err == nil {
		t.Fatal("a truncated request decoded")
	}
}

func FuzzDecode(f *testing.F) {
	var n Nonce
	f.Add(AppendRequest(nil, &n))
	f.Add((&Response{Height: 1}).Append(nil))
	f.Fuzz(func(t *testing.T, b []byte) {
		if n, err := DecodeRequest(b); err == nil && string(AppendRequest(nil, &n)) != string(b) {
			t.Fatal("request not canonical")
		}
		if r, err := DecodeResponse(b); err == nil && string(r.Append(nil)) != string(b) {
			t.Fatal("response not canonical")
		}
		if s, err := DecodeRuleState(b); err == nil && string(s.Append(nil)) != string(b) {
			t.Fatal("saved rule state not canonical")
		}
	})
}
