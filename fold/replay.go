package fold

import (
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

type window struct{ off, n int }

type pendingSig struct {
	key, msg window
	sig      *sig.Signature
}

func (f *Fold) take(b []byte) window {
	w := window{len(f.buf), len(b)}
	f.buf = append(f.buf, b...)
	return w
}

func (f *Fold) prime(txs [][]byte) {
	c, ok := f.verify.(*SigCache)
	if !ok {
		return
	}
	s := f.s
	lim := s.Params().Limits
	roots, _ := s.Root()
	e := &f.env
	f.buf, f.pend = f.buf[:0], f.pend[:0]
	add := func(alg sig.Alg, key []byte, msg window, sg *sig.Signature) {
		if alg == sig.Ed25519 {
			f.pend = append(f.pend, pendingSig{f.take(key), msg, sg})
		}
	}
	for _, tx := range txs {
		if e.Decode(tx, &lim) != nil {
			continue
		}
		o := &e.Op
		start := len(f.buf)
		f.buf = e.AppendSigned(f.buf)
		msg := window{start, len(f.buf) - start}
		sigs := e.Sigs()
		f.keys = f.keys[:0]
		if !o.Author.IsRoot() {
			if k, ok := s.KeyByID(o.Author); ok {
				key := s.Key(k)
				f.keys = append(f.keys, op.PubKey{Alg: key.Alg, Bytes: key.Raw()})
			} else {
				f.keys = append(f.keys, op.PubKey{})
			}
		}
		f.keys = o.AppendIntroduced(f.keys)
		if o.Kind == op.KindEnroll && o.Body.Enroll.HasReplace && o.Body.Enroll.Replace.Transfer {
			if old, ok := s.FactByRef(o.Body.Enroll.Replace.Node); ok && s.Fact(old).Kind == state.FactNode {
				key := s.Key(s.Node(old).Key)
				f.keys = append(f.keys, op.PubKey{Alg: key.Alg, Bytes: key.Raw()})
			}
		}
		for i, k := range f.keys {
			if i < len(sigs) {
				add(k.Alg, k.Bytes, msg, sigs[i])
			}
		}
		for _, r := range e.RootSigs() {
			if int(r.Index) < len(roots) {
				key := s.Key(roots[r.Index])
				add(key.Alg, key.Raw(), msg, r.Sig)
			}
		}
	}
	f.items = f.items[:0]
	for _, p := range f.pend {
		f.items = append(f.items, batchItem{f.buf[p.key.off : p.key.off+p.key.n], f.buf[p.msg.off : p.msg.off+p.msg.n], p.sig})
	}
	c.batch(f.items)
}
