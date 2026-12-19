package draft

import (
	"crypto/rand"
	"testing"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

const now = 1_800_000_000

var chain = []byte("writ-draft")

type world struct {
	t     *testing.T
	s     *state.State
	f     *fold.Fold
	roots []sig.PrivateKey
	lim   op.Limits
}

func key(t *testing.T) sig.PrivateKey {
	t.Helper()
	k, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pub(t *testing.T, k *sig.PrivateKey) op.PubKey {
	t.Helper()
	p := k.Public()
	o, err := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func newWorld(t *testing.T, roots, threshold int) *world {
	w := &world{t: t}
	g := &state.Genesis{ChainID: chain, Params: params.Default(), Threshold: uint8(threshold)}
	for range roots {
		k := key(t)
		w.roots = append(w.roots, k)
		g.RootKeys = append(g.RootKeys, pub(t, &k))
	}
	anchor := key(t)
	g.Anchors = []op.Anchor{{Validator: op.ValidatorKey{1}, Freshness: pub(t, &anchor)}}
	s, err := state.New(g)
	if err != nil {
		t.Fatal(err)
	}
	s.Commit()
	w.s, w.f, w.lim = s, fold.New(s, fold.Ed25519P256{}), s.Params().Limits
	return w
}

func (w *world) pass(d *Draft) *Draft {
	w.t.Helper()
	got, err := Decode(d.Append(nil), &w.lim)
	if err != nil {
		w.t.Fatalf("draft does not survive a round trip: %v", err)
	}
	return got
}

func (w *world) submit(d *Draft, threshold int) error {
	w.t.Helper()
	enc, err := d.AppendEnvelope(nil, threshold)
	if err != nil {
		return err
	}
	var e op.Envelope
	if err := e.Decode(enc, &w.lim); err != nil {
		w.t.Fatalf("envelope: %v", err)
	}
	return w.f.Apply(&e, now)
}

func adminCaps(t *testing.T) op.Caps {
	p, err := op.NewPath("t1")
	if err != nil {
		t.Fatal(err)
	}
	a, err := op.NewArea(op.AreaItem{Path: p, Subtree: true})
	if err != nil {
		t.Fatal(err)
	}
	c, err := op.NewCaps(op.Cap{Action: op.ActGrant, Area: a}, op.Cap{Action: op.ActEnroll, Area: a})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func grantOp(t *testing.T, author op.KeyID, counter uint64, subject op.PubKey, label string) op.Op {
	t.Helper()
	o := op.Op{ChainID: chain, Author: author, Counter: counter, NotAfter: now + params.Day, Kind: op.KindGrant}
	o.Body.Grant = op.Grant{Subject: subject, Label: []byte(label), Caps: adminCaps(t), NodeLimit: 2, DeviceLimit: 2,
		FactLimit: 20, Term: now + 30*params.Day}
	return o
}

func TestRootThresholdCeremony(t *testing.T) {
	w := newWorld(t, 3, 2)
	admin := key(t)
	o := grantOp(t, op.KeyID{}, 1, pub(t, &admin), "admin")
	d, err := New(&o, op.KeyID{}, &w.lim)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Slots()) != 1 || d.Slots()[0] != pub(t, &admin).ID() {
		t.Fatal("a root grant has one slot, the subject")
	}
	if err := d.SignRoot(&w.roots[2], 2, 2, rand.Reader); err != nil {
		t.Fatal(err)
	}
	d = w.pass(d)
	if err := d.SignRoot(&w.roots[1], 2, 2, rand.Reader); err != ErrSigned {
		t.Fatalf("second signature at index 2: got %v", err)
	}
	if _, err := d.AppendEnvelope(nil, 2); err != ErrMissing {
		t.Fatalf("one of two root signatures: got %v", err)
	}
	if err := d.SignRoot(&w.roots[0], 0, 2, rand.Reader); err != nil {
		t.Fatal(err)
	}
	d = w.pass(d)
	if r := d.RootSigs(); len(r) != 2 || r[0].Index != 0 || r[1].Index != 2 {
		t.Fatalf("root signatures out of order: %+v", r)
	}
	if _, err := d.AppendEnvelope(nil, 2); err != ErrMissing {
		t.Fatalf("subject unsigned: got %v", err)
	}
	if err := d.SignRoot(&w.roots[1], 1, 2, rand.Reader); err != ErrEnough {
		t.Fatalf("a third root signature: got %v", err)
	}
	if _, err := d.Sign(&admin, rand.Reader); err != nil {
		t.Fatal(err)
	}
	if err := w.submit(w.pass(d), 2); err != nil {
		t.Fatalf("the fold rejects the ceremony: %v", err)
	}
}

func TestMemberSignsInAnyOrder(t *testing.T) {
	w := newWorld(t, 1, 1)
	admin, member, stranger := key(t), key(t), key(t)
	g := grantOp(t, op.KeyID{}, 1, pub(t, &admin), "admin")
	d, err := New(&g, op.KeyID{}, &w.lim)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SignRoot(&w.roots[0], 0, 1, rand.Reader); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Sign(&admin, rand.Reader); err != nil {
		t.Fatal(err)
	}
	if err := w.submit(d, 1); err != nil {
		t.Fatal(err)
	}
	o := grantOp(t, pub(t, &admin).ID(), 1, pub(t, &member), "member")
	o.HasEra, o.Era = true, op.EraRef{Counter: 1}
	if d, err = New(&o, op.KeyID{}, &w.lim); err != nil {
		t.Fatal(err)
	}
	if err := d.SignRoot(&w.roots[0], 0, 1, rand.Reader); err != ErrRootOnly {
		t.Fatalf("root signature on a member operation: got %v", err)
	}
	if _, err := d.Sign(&stranger, rand.Reader); err != ErrNotSlot {
		t.Fatalf("stranger: got %v", err)
	}
	if i, err := d.Sign(&member, rand.Reader); err != nil || i != 1 {
		t.Fatalf("member slot: %d, %v", i, err)
	}
	d = w.pass(d)
	if !d.Signed(1) || d.Signed(0) {
		t.Fatal("signatures moved between slots")
	}
	if _, err := d.Sign(&member, rand.Reader); err != ErrSigned {
		t.Fatalf("member twice: got %v", err)
	}
	if i, err := d.Sign(&admin, rand.Reader); err != nil || i != 0 {
		t.Fatalf("author slot: %d, %v", i, err)
	}
	if err := w.submit(w.pass(d), 1); err != nil {
		t.Fatalf("the fold rejects the member grant: %v", err)
	}
}

func TestReplacedSlotIsKept(t *testing.T) {
	w := newWorld(t, 1, 1)
	node, old := key(t), key(t)
	paths, _ := op.NewPaths()
	area, _ := op.NewPath("t1")
	o := op.Op{ChainID: chain, Author: op.KeyID{9}, HasEra: true, Era: op.EraRef{Counter: 1}, Counter: 2,
		NotAfter: now + params.Day, Kind: op.KindEnroll}
	o.Body.Enroll = op.Enroll{Node: pub(t, &node), Owner: op.Owner{Area: area}, Name: []byte("n"), Tags: paths,
		HasReplace: true, Replace: op.Replace{Node: op.FactRef{Counter: 1}, Transfer: true}}
	d, err := New(&o, pub(t, &old).ID(), &w.lim)
	if err != nil {
		t.Fatal(err)
	}
	got := w.pass(d)
	if s := got.Slots(); len(s) != 3 || s[2] != pub(t, &old).ID() {
		t.Fatal("the replaced node slot was lost")
	}
	if _, err := got.Sign(&old, rand.Reader); err != nil {
		t.Fatal(err)
	}
}

func TestDecodeRejects(t *testing.T) {
	w := newWorld(t, 1, 1)
	admin := key(t)
	o := grantOp(t, op.KeyID{7}, 1, pub(t, &admin), "admin")
	o.HasEra, o.Era = true, op.EraRef{Counter: 1}
	d, err := New(&o, op.KeyID{}, &w.lim)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Sign(&admin, rand.Reader); err != nil {
		t.Fatal(err)
	}
	b := d.Append(nil)
	for i := range b {
		c := append([]byte(nil), b...)
		c[i] ^= 0x01
		if got, err := Decode(c, &w.lim); err == nil && string(got.Append(nil)) != string(c) {
			t.Fatalf("byte %d: accepted a non-canonical draft", i)
		}
	}
	for n := range len(b) {
		if _, err := Decode(b[:n], &w.lim); err == nil {
			t.Fatalf("truncated to %d: accepted", n)
		}
	}
	if _, err := Decode(append(b, 0), &w.lim); err == nil {
		t.Fatal("trailing byte accepted")
	}
}

func FuzzDecode(f *testing.F) {
	lim := params.Default().Limits
	k, _ := sig.GenerateKey(sig.Ed25519, rand.Reader)
	p := k.Public()
	subject, _ := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	o := op.Op{ChainID: chain, Counter: 1, NotAfter: now, Kind: op.KindGrant}
	o.Body.Grant = op.Grant{Subject: subject, Label: []byte("a"), Term: now}
	if d, err := New(&o, op.KeyID{}, &lim); err == nil {
		f.Add(d.Append(nil))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := Decode(b, &lim)
		if err != nil {
			return
		}
		if string(d.Append(nil)) != string(b) {
			t.Fatal("decoded draft does not encode back to the same bytes")
		}
	})
}

func TestDecodeRejectsUnorderedRoot(t *testing.T) {
	w := newWorld(t, 3, 2)
	admin := key(t)
	o := grantOp(t, op.KeyID{}, 1, pub(t, &admin), "admin")
	d, err := New(&o, op.KeyID{}, &w.lim)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range []uint8{0, 2} {
		if err := d.SignRoot(&w.roots[i], i, 2, rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	d.root[0], d.root[1] = d.root[1], d.root[0]
	if _, err := Decode(d.Append(nil), &w.lim); err != ErrFormat {
		t.Fatalf("root signatures out of order: got %v", err)
	}
	d.root[1] = d.root[0]
	if _, err := Decode(d.Append(nil), &w.lim); err != ErrFormat {
		t.Fatalf("repeated root index: got %v", err)
	}
	if _, err := d.Sign(&admin, rand.Reader); err != nil {
		t.Fatal(err)
	}
	if !d.Complete(2) || d.Complete(3) || d.Complete(1) {
		t.Fatal("complete must need exactly the threshold of root signatures")
	}
}

func TestAddChecksTheSignature(t *testing.T) {
	w := newWorld(t, 1, 1)
	admin, member, stranger := key(t), key(t), key(t)
	g := grantOp(t, op.KeyID{}, 1, pub(t, &admin), "admin")
	d, err := New(&g, op.KeyID{}, &w.lim)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SignRoot(&w.roots[0], 0, 1, rand.Reader); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Sign(&admin, rand.Reader); err != nil {
		t.Fatal(err)
	}
	if err := w.submit(d, 1); err != nil {
		t.Fatal(err)
	}
	o := grantOp(t, pub(t, &admin).ID(), 1, pub(t, &member), "member")
	o.HasEra, o.Era = true, op.EraRef{Counter: 1}
	if d, err = New(&o, op.KeyID{}, &w.lim); err != nil {
		t.Fatal(err)
	}
	good, err := member.Sign(rand.Reader, d.Message())
	if err != nil {
		t.Fatal(err)
	}
	other, err := stranger.Sign(rand.Reader, d.Message())
	if err != nil {
		t.Fatal(err)
	}
	bent := good
	bent[0] ^= 1
	for _, tc := range []struct {
		name string
		key  op.PubKey
		sig  sig.Signature
		want error
	}{
		{"not a slot", pub(t, &stranger), other, ErrNotSlot},
		{"another key's signature", pub(t, &member), other, ErrSignature},
		{"a bent signature", pub(t, &member), bent, ErrSignature},
		{"the member", pub(t, &member), good, nil},
		{"the member twice", pub(t, &member), good, ErrSigned},
	} {
		if err := d.Add(tc.key, &tc.sig); err != tc.want {
			t.Fatalf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}
	if _, err := d.Sign(&admin, rand.Reader); err != nil {
		t.Fatal(err)
	}
	if err := w.submit(w.pass(d), 1); err != nil {
		t.Fatalf("the fold rejects a draft with an added signature: %v", err)
	}
}

func TestEnvelopeSize(t *testing.T) {
	w := newWorld(t, 3, 2)
	admin := key(t)
	o := grantOp(t, op.KeyID{}, 1, pub(t, &admin), "admin")
	d, err := New(&o, op.KeyID{}, &w.lim)
	if err != nil {
		t.Fatal(err)
	}
	want := d.EnvelopeSize(3, 2)
	for i, r := range []int{2, 0} {
		if err := d.SignRoot(&w.roots[r], uint8(r), 2, rand.Reader); err != nil {
			t.Fatal(i, err)
		}
	}
	if _, err := d.Sign(&admin, rand.Reader); err != nil {
		t.Fatal(err)
	}
	env, err := d.AppendEnvelope(nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(env) != want || d.EnvelopeSize(3, 3) != want+2+sig.SignatureSize+2 {
		t.Fatalf("a root operation: %d bytes before signing, %d signed; %d with a third root signature", want, len(env), d.EnvelopeSize(3, 3))
	}
	user := key(t)
	o = grantOp(t, pub(t, &admin).ID(), 1, pub(t, &user), "user")
	d, err = New(&o, op.KeyID{}, &w.lim)
	if err != nil {
		t.Fatal(err)
	}
	want = d.EnvelopeSize(3, 2)
	for _, k := range []*sig.PrivateKey{&admin, &user} {
		if _, err := d.Sign(k, rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	env, err = d.AppendEnvelope(nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(env) != want || d.EnvelopeSize(32, 5) != want {
		t.Fatalf("an operation by a key: %d bytes before signing, %d signed, %d at another root threshold", want, len(env), d.EnvelopeSize(32, 5))
	}
}

func TestEnvelopeSizeHighRootIndices(t *testing.T) {
	const roots, threshold = op.MaxSignatures, 17
	w := newWorld(t, roots, threshold)
	admin := key(t)
	for _, c := range []struct {
		name    string
		signers []int
		under   int
	}{
		{"the highest indices", []int{15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31}, 0},
		{"the lowest indices", []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, 8},
		{"mixed", []int{31, 0, 24, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}, 6},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := grantOp(t, op.KeyID{}, 1, pub(t, &admin), "admin")
			d, err := New(&o, op.KeyID{}, &w.lim)
			if err != nil {
				t.Fatal(err)
			}
			before := d.EnvelopeSize(roots, threshold)
			for i, r := range c.signers {
				if err := d.SignRoot(&w.roots[r], uint8(r), threshold, rand.Reader); err != nil {
					t.Fatal(r, err)
				}
				if got := d.EnvelopeSize(roots, threshold); got > before || got < before-c.under {
					t.Fatalf("with %v signed: %d, unsigned %d", c.signers[:i+1], got, before)
				}
			}
			if _, err := d.Sign(&admin, rand.Reader); err != nil {
				t.Fatal(err)
			}
			env, err := d.AppendEnvelope(nil, threshold)
			if err != nil {
				t.Fatal(err)
			}
			if len(env) != before-c.under || d.EnvelopeSize(roots, threshold) != len(env) {
				t.Fatalf("signed by %v: %d bytes, %d before signing, %d after", c.signers, len(env), before, d.EnvelopeSize(roots, threshold))
			}
			var e op.Envelope
			if err := e.Decode(env, &w.lim); err != nil || e.Size() != len(env) || len(e.RootSigs()) != threshold {
				t.Fatalf("the signed envelope: %v, size %d of %d", err, e.Size(), len(env))
			}
		})
	}
}
