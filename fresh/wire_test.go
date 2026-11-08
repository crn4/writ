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

func TestCollect(t *testing.T) {
	var nonce, other Nonce
	nonce[0], other[0] = 1, 2
	ss, as := anchors(t, 4)
	_, strangers := anchors(t, 1)
	stranger := ss[0]
	stranger.id = strangers[0].ID
	forged := ss[1].respond(t, &nonce, 5)
	forged.Height = 6
	forged.HeaderHash = sha256.Sum256([]byte{6})
	for _, c := range []struct {
		name   string
		resps  []Response
		head   uint64
		quorum bool
	}{
		{"three of four", []Response{ss[0].respond(t, &nonce, 5), ss[1].respond(t, &nonce, 7), ss[2].respond(t, &nonce, 6)}, 7, true},
		{"two of four", []Response{ss[0].respond(t, &nonce, 5), ss[1].respond(t, &nonce, 7)}, 7, false},
		{"duplicates", []Response{ss[0].respond(t, &nonce, 5), ss[0].respond(t, &nonce, 6), ss[1].respond(t, &nonce, 5)}, 6, false},
		{"other nonce", []Response{ss[0].respond(t, &nonce, 5), ss[1].respond(t, &nonce, 5), ss[2].respond(t, &other, 5)}, 5, false},
		{"stranger", []Response{ss[0].respond(t, &nonce, 5), ss[1].respond(t, &nonce, 5), stranger.respond(t, &nonce, 5)}, 5, false},
		{"forged header", []Response{ss[0].respond(t, &nonce, 5), ss[2].respond(t, &nonce, 5), forged}, 5, false},
		{"signed unverifiable header", []Response{ss[0].respond(t, &nonce, 5), ss[1].respond(t, &nonce, 5),
			ss[2].respondHash(t, &nonce, 9, sha256.Sum256([]byte("fork")))}, 5, false},
		{"unknown header", []Response{ss[0].respond(t, &nonce, 5), ss[1].respond(t, &nonce, 5), {Anchor: ss[2].id, Height: 9}}, 5, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, q := Collect(chainID, &nonce, as, c.resps, check)
			if h.Height != c.head || q != c.quorum {
				t.Fatalf("head %d quorum %v", h.Height, q)
			}
		})
	}
}

func TestCollectOneAnchor(t *testing.T) {
	var nonce, other Nonce
	nonce[0], other[0] = 1, 2
	ss, as := anchors(t, 1)
	strangers, _ := anchors(t, 1)
	stranger := strangers[0]
	forged := ss[0].respond(t, &nonce, 5)
	forged.Height = 6
	for _, c := range []struct {
		name   string
		resps  []Response
		head   uint64
		quorum bool
	}{
		{"its answer", []Response{ss[0].respond(t, &nonce, 5)}, 5, true},
		{"twice", []Response{ss[0].respond(t, &nonce, 5), ss[0].respond(t, &nonce, 7)}, 7, true},
		{"no answer", nil, 0, false},
		{"other nonce", []Response{ss[0].respond(t, &other, 5)}, 0, false},
		{"a key outside the set", []Response{stranger.respond(t, &nonce, 5)}, 0, false},
		{"forged header", []Response{forged}, 0, false},
		{"signed unverifiable header", []Response{ss[0].respondHash(t, &nonce, 9, sha256.Sum256([]byte("fork")))}, 0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, q := Collect(chainID, &nonce, as, c.resps, check)
			if h.Height != c.head || q != c.quorum {
				t.Fatalf("head %d quorum %v", h.Height, q)
			}
		})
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
		if s, err := DecodeSaved(b); err == nil && string(s.Append(nil)) != string(b) && (s.Wall || string(appendSavedV1(nil, &s)) != string(b)) {
			t.Fatal("saved round not canonical")
		}
	})
}
