package intro

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

var chain = []byte("writ-test")

func key(t testing.TB, alg sig.Alg) (sig.PrivateKey, op.PubKey) {
	t.Helper()
	k, err := sig.GenerateKey(alg, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := k.Public()
	pub, err := op.NewPubKey(alg, p.AppendBytes(nil))
	if err != nil {
		t.Fatal(err)
	}
	return k, pub
}

func delegated(t testing.TB, alg sig.Alg, label string) (delegation.Delegation, sig.PrivateKey) {
	t.Helper()
	pk, pool := key(t, alg)
	mk, member := key(t, alg)
	d := delegation.Delegation{ChainID: chain, Pool: pool, Member: member, WireGuard: [32]byte{7}, NotAfter: 1_800_000_000,
		TrustHeight: 9, TrustHash: [32]byte{1}, Label: []byte(label)}
	if err := d.Sign(&pk, rand.Reader); err != nil {
		t.Fatal(err)
	}
	return d, mk
}

func flip(b []byte, i int) []byte {
	c := bytes.Clone(b)
	c[i] ^= 1
	return c
}

func TestKinds(t *testing.T) {
	n, id, mac := Nonce{1}, op.KeyID{2}, MAC{3}
	for _, c := range []struct {
		b    []byte
		want Type
	}{
		{AppendHello(nil, &n, &id), Hello},
		{AppendCookie(nil, &n, &id, &mac), Cookie},
		{[]byte("WPIN"), Introduce},
		{[]byte("WPIA"), Ack},
		{[]byte("WPLV"), Leave},
		{[]byte("WPRQ"), None},
		{[]byte("WPPO"), None},
		{[]byte("WRHI"), None},
		{[]byte("WPH"), None},
		{[]byte{4, 'P', 'H', 'L'}, None},
		{nil, None},
	} {
		if got := Kind(c.b); got != c.want {
			t.Errorf("%q: %v, want %v", c.b, got, c.want)
		}
		if len(c.b) > 0 && c.b[0] >= 1 && c.b[0] <= 4 && Kind(c.b) != None {
			t.Errorf("%q starts like WireGuard", c.b)
		}
	}
}

func TestSizes(t *testing.T) {
	if HelloSize != 68 || CookieSize != 68 || IntroduceHead != 68 || AckSize != 140 || LeaveSize != 116 || MaxIntroduce != 512 {
		t.Fatal("sizes moved")
	}
	if CookieSize > HelloSize || AckSize > MinIntroduce {
		t.Fatal("an answer is larger than what it answers")
	}
	d, _ := delegated(t, sig.Ed25519, "")
	d.ChainID, d.NotAfter, d.TrustHeight = []byte{'c'}, 1, 1
	if n := len(d.Append(nil)); n != delegation.MinSize {
		t.Fatalf("smallest delegation %d bytes, delegation.MinSize %d", n, delegation.MinSize)
	}
}

func TestHelloAndCookie(t *testing.T) {
	n, id, mac := Nonce{1, 2}, op.KeyID{3, 4}, MAC{5, 6}
	h := AppendHello(nil, &n, &id)
	gn, gid, ok := ParseHello(h)
	if !ok || gn != n || gid != id || len(h) != HelloSize {
		t.Fatal("hello does not round-trip")
	}
	c := AppendCookie(nil, &n, &id, &mac)
	cn, cid, cm, ok := ParseCookie(c)
	if !ok || cn != n || cid != id || cm != mac || len(c) != CookieSize {
		t.Fatal("cookie does not round-trip")
	}
	for name, b := range map[string][]byte{
		"short": h[:HelloSize-1], "long": append(bytes.Clone(h), 0), "magic": flip(h, 3), "padding": flip(h, HelloSize-1), "cookie": c,
	} {
		if _, _, ok := ParseHello(b); ok {
			t.Errorf("hello %s accepted", name)
		}
	}
	for name, b := range map[string][]byte{"short": c[:CookieSize-1], "long": append(bytes.Clone(c), 0), "magic": flip(c, 2), "hello": h} {
		if _, _, _, ok := ParseCookie(b); ok {
			t.Errorf("cookie %s accepted", name)
		}
	}
}

func TestIntroduce(t *testing.T) {
	for _, alg := range []sig.Alg{sig.Ed25519, sig.P256} {
		d, mk := delegated(t, alg, "job 7")
		cookie := MAC{9, 9}
		b, err := AppendIntroduce(nil, &cookie, &Nonce{3}, &d, &mk, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if len(b) > MaxIntroduce || len(b) < MinIntroduce {
			t.Fatalf("%d bytes", len(b))
		}
		var in Introduction
		if err := ParseIntroduce(b, &in); err != nil {
			t.Fatal(err)
		}
		if in.Member != d.Member.ID() || in.Cookie != cookie || in.Nonce != (Nonce{3}) || in.Delegation.NotAfter != d.NotAfter || in.Delegation.Verify() != nil {
			t.Fatal("introduce does not round-trip")
		}
		mp, _ := sig.ParsePublicKey(d.Member.Alg, d.Member.Bytes)
		if !VerifyIntroduce(b, &mp) {
			t.Fatal("the member signature does not verify")
		}
		id, mac, ok := IntroduceHeader(b)
		if !ok || id != in.Member || mac != cookie {
			t.Fatal("header differs")
		}
		pp, _ := sig.ParsePublicKey(d.Pool.Alg, d.Pool.Bytes)
		for name, bad := range map[string][]byte{"cookie": flip(b, IntroduceHead-NonceSize-1), "nonce": flip(b, IntroduceHead-1), "delegation": flip(b, IntroduceHead+20), "signature": flip(b, len(b)-1)} {
			if VerifyIntroduce(bad, &mp) {
				t.Errorf("%s changed and still verified", name)
			}
		}
		if VerifyIntroduce(b, &pp) {
			t.Fatal("verified with the pool key")
		}
		other := flip(b, 5)
		if err := ParseIntroduce(other, &in); !errors.Is(err, ErrMember) {
			t.Fatalf("another member key id: %v", err)
		}
		for name, bad := range map[string][]byte{"short": b[:MinIntroduce-1], "magic": flip(b, 3), "long": append(bytes.Clone(b), make([]byte, MaxIntroduce)...)} {
			if _, _, ok := IntroduceHeader(bad); ok {
				t.Errorf("%s header accepted", name)
			}
			if ParseIntroduce(bad, &in) == nil {
				t.Errorf("%s introduce accepted", name)
			}
		}
		if _, err := AppendIntroduce(nil, &cookie, &Nonce{3}, &d, &d2key(t, alg).k, rand.Reader); !errors.Is(err, ErrMember) {
			t.Fatalf("signed by a stranger: %v", err)
		}
	}
}

type signer struct{ k sig.PrivateKey }

func d2key(t *testing.T, alg sig.Alg) *signer {
	k, _ := key(t, alg)
	return &signer{k}
}

func TestLargestIntroduceFits(t *testing.T) {
	pk, pool := key(t, sig.P256)
	mk, member := key(t, sig.P256)
	d := delegation.Delegation{ChainID: bytes.Repeat([]byte{'c'}, op.MaxChainID), Pool: pool, Member: member, WireGuard: [32]byte{1},
		NotAfter: ^uint64(0), TrustHeight: ^uint64(0), Label: bytes.Repeat([]byte{'~'}, delegation.MaxLabel)}
	if err := d.Sign(&pk, rand.Reader); err != nil {
		t.Fatal(err)
	}
	b, err := AppendIntroduce(nil, &MAC{}, &Nonce{3}, &d, &mk, rand.Reader)
	if err != nil || len(b) > MaxIntroduce {
		t.Fatalf("%d bytes, %v", len(b), err)
	}
	var in Introduction
	if err := ParseIntroduce(b, &in); err != nil {
		t.Fatal(err)
	}
}

func TestAck(t *testing.T) {
	nk, _ := key(t, sig.Ed25519)
	np := nk.Public()
	id := op.KeyID{8}
	cookie := MAC{6, 6}
	nonce := Nonce{4, 4}
	b, err := AppendAck(nil, chain, &id, 1234, &cookie, &nonce, &nk, rand.Reader)
	if err != nil || len(b) != AckSize {
		t.Fatalf("%d %v", len(b), err)
	}
	a, ok := ParseAck(b)
	if !ok || a.Member != id || a.NotAfter != 1234 || a.Cookie != cookie || a.Nonce != nonce || !VerifyAck(b, chain, &np) {
		t.Fatal("ack does not round-trip")
	}
	other, _ := key(t, sig.Ed25519)
	op2 := other.Public()
	for name, c := range map[string]bool{
		"other chain": VerifyAck(b, []byte("writ-other"), &np),
		"no chain":    VerifyAck(b, nil, &np),
		"other node":  VerifyAck(b, chain, &op2),
		"not after":   VerifyAck(flip(b, MagicSize+op.KeyIDSize+7), chain, &np),
		"member":      VerifyAck(flip(b, MagicSize), chain, &np),
		"cookie":      VerifyAck(flip(b, MagicSize+op.KeyIDSize+8), chain, &np),
		"nonce":       VerifyAck(flip(b, MagicSize+op.KeyIDSize+8+MACSize), chain, &np),
	} {
		if c {
			t.Errorf("%s verified", name)
		}
	}
	bare := bytes.Clone(b[:AckSize-sig.SignatureSize])
	bare, err = sign(bare, 0, ackDomain, &nk, nil, rand.Reader)
	if err != nil || VerifyAck(bare, chain, &np) {
		t.Fatal("an ack signed without the chain id verified")
	}
	for name, bad := range map[string][]byte{"short": b[:AckSize-1], "long": append(bytes.Clone(b), 0), "magic": flip(b, 3)} {
		if _, ok := ParseAck(bad); ok {
			t.Errorf("ack %s accepted", name)
		}
	}
}

func TestLeave(t *testing.T) {
	mk, member := key(t, sig.Ed25519)
	mp := mk.Public()
	cookie := MAC{4}
	b, err := AppendLeave(nil, &cookie, &mk, rand.Reader)
	if err != nil || len(b) != LeaveSize {
		t.Fatalf("%d %v", len(b), err)
	}
	id, mac, ok := LeaveHeader(b)
	if !ok || id != member.ID() || mac != cookie || !VerifyLeave(b, &mp) {
		t.Fatal("leave does not round-trip")
	}
	other, _ := key(t, sig.Ed25519)
	op2 := other.Public()
	if VerifyLeave(b, &op2) || VerifyLeave(flip(b, MagicSize+op.KeyIDSize), &mp) {
		t.Fatal("a leave verified by another key or with another cookie")
	}
	for name, bad := range map[string][]byte{"short": b[:LeaveSize-1], "long": append(bytes.Clone(b), 0), "magic": flip(b, 3)} {
		if _, _, ok := LeaveHeader(bad); ok {
			t.Errorf("leave %s accepted", name)
		}
	}
	d, dk := delegated(t, sig.Ed25519, "")
	in, _ := AppendIntroduce(nil, &cookie, &Nonce{3}, &d, &dk, rand.Reader)
	dp, _ := sig.ParsePublicKey(d.Member.Alg, d.Member.Bytes)
	if VerifyLeave(in[:LeaveSize-sig.SignatureSize+0], &dp) {
		t.Fatal("a cut introduce reads as a leave")
	}
}

func TestDomainsSeparate(t *testing.T) {
	mk, _ := key(t, sig.Ed25519)
	mp := mk.Public()
	cookie := MAC{1}
	lv, _ := AppendLeave(nil, &cookie, &mk, rand.Reader)
	re := bytes.Clone(lv)
	copy(re, ackMagic[:])
	if verify(re, introduceDomain, &mp, nil) || verify(lv, ackDomain, &mp, nil) || verify(lv, introduceDomain, &mp, nil) {
		t.Fatal("a leave signature verifies under another domain")
	}
}

func TestParseNoAllocs(t *testing.T) {
	n, id, mac := Nonce{1}, op.KeyID{2}, MAC{3}
	h, c := AppendHello(nil, &n, &id), AppendCookie(nil, &n, &id, &mac)
	nk, _ := key(t, sig.Ed25519)
	a, _ := AppendAck(nil, chain, &id, 1, &mac, &n, &nk, rand.Reader)
	l, _ := AppendLeave(nil, &mac, &nk, rand.Reader)
	d, mk := delegated(t, sig.Ed25519, "x")
	in, _ := AppendIntroduce(nil, &mac, &Nonce{3}, &d, &mk, rand.Reader)
	buf := make([]byte, 0, CookieSize)
	if allocs := testing.AllocsPerRun(100, func() {
		Kind(in)
		ParseHello(h)
		ParseCookie(c)
		ParseAck(a)
		LeaveHeader(l)
		IntroduceHeader(in)
		AppendCookie(buf[:0], &n, &id, &mac)
	}); allocs != 0 {
		t.Fatalf("%v allocations", allocs)
	}
}

func FuzzHello(f *testing.F) {
	n, id, mac := Nonce{1}, op.KeyID{2}, MAC{3}
	f.Add(AppendHello(nil, &n, &id))
	f.Add(AppendCookie(nil, &n, &id, &mac))
	f.Fuzz(func(t *testing.T, b []byte) {
		if n, id, ok := ParseHello(b); ok && !bytes.Equal(AppendHello(nil, &n, &id), b) {
			t.Fatal("hello does not round-trip")
		}
		if n, id, m, ok := ParseCookie(b); ok && !bytes.Equal(AppendCookie(nil, &n, &id, &m), b) {
			t.Fatal("cookie does not round-trip")
		}
		if k := Kind(b); k != None && (len(b) < MagicSize || b[0] != 'W') {
			t.Fatal("kind without a magic")
		}
	})
}

func FuzzIntroduce(f *testing.F) {
	d, mk := delegated(f, sig.Ed25519, "fuzz")
	b, err := AppendIntroduce(nil, &MAC{1}, &Nonce{3}, &d, &mk, rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		var in Introduction
		err := ParseIntroduce(b, &in)
		_, _, ok := IntroduceHeader(b)
		if err == nil && !ok {
			t.Fatal("parsed without a valid header")
		}
		if err != nil {
			return
		}
		if len(b) < MinIntroduce || len(b) > MaxIntroduce || in.Delegation.Member.ID() != in.Member {
			t.Fatal("accepted out of bounds")
		}
		re := append(append(append(append(append([]byte(nil), introduceMagic[:]...), in.Member[:]...), in.Cookie[:]...), in.Nonce[:]...), in.Delegation.Append(nil)...)
		if !bytes.Equal(append(re, in.Sig[:]...), b) {
			t.Fatal("introduce does not round-trip")
		}
	})
}

func FuzzAck(f *testing.F) {
	nk, _ := key(f, sig.Ed25519)
	a, _ := AppendAck(nil, chain, &op.KeyID{1}, 5, &MAC{2}, &Nonce{3}, &nk, rand.Reader)
	f.Add(a)
	f.Fuzz(func(t *testing.T, b []byte) {
		a, ok := ParseAck(b)
		if !ok {
			return
		}
		re := append(append([]byte(nil), ackMagic[:]...), a.Member[:]...)
		re = append(re, b[MagicSize+op.KeyIDSize:MagicSize+op.KeyIDSize+8]...)
		re = append(re, a.Cookie[:]...)
		re = append(re, a.Nonce[:]...)
		if !bytes.Equal(append(re, a.Sig[:]...), b) {
			t.Fatal("ack does not round-trip")
		}
	})
}

func FuzzLeave(f *testing.F) {
	mk, _ := key(f, sig.Ed25519)
	l, _ := AppendLeave(nil, &MAC{2}, &mk, rand.Reader)
	f.Add(l)
	mp := mk.Public()
	f.Fuzz(func(t *testing.T, b []byte) {
		id, mac, ok := LeaveHeader(b)
		if !ok {
			if VerifyLeave(b, &mp) {
				t.Fatal("verified without a header")
			}
			return
		}
		re := append(append(append([]byte(nil), leaveMagic[:]...), id[:]...), mac[:]...)
		if !bytes.Equal(re, b[:LeaveSize-sig.SignatureSize]) {
			t.Fatal("leave does not round-trip")
		}
	})
}
