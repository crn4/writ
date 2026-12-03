package invite

import (
	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

const (
	MaxMessage = 64 << 10
	maxRequest = 512
	maxNotice  = 64
)

type Platform uint8

const (
	Linux Platform = 1 + iota
	MacOS
	IOS
	Android
)

func (p Platform) String() string {
	switch p {
	case Linux:
		return "linux"
	case MacOS:
		return "macos"
	case IOS:
		return "ios"
	case Android:
		return "android"
	}
	return "unknown"
}

func (p Platform) Phone() bool { return p == IOS || p == Android }

type Request struct {
	Node      op.PubKey
	WireGuard [op.WireGuardKeySize]byte
	Name      []byte
	Platform  Platform
}

func (r *Request) append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 4)
	dst = r.Node.Append(dst)
	dst = codec.AppendBytes(dst, r.WireGuard[:])
	dst = codec.AppendLabel(dst, r.Name)
	return codec.AppendUint(dst, uint64(r.Platform))
}

func (r *Request) valid() bool {
	_, err := sig.ParsePublicKey(r.Node.Alg, r.Node.Bytes)
	return err == nil && codec.ValidLabel(r.Name) && r.Platform >= Linux && r.Platform <= Android
}

func decodeRequest(b []byte) (Request, error) {
	var r Request
	d := codec.NewDecoder(b)
	if d.ArrayOf(4) != nil {
		return r, ErrMessage
	}
	var err error
	if r.Node, err = op.DecodePubKey(&d); err != nil {
		return r, ErrMessage
	}
	if d.FixedBytes(r.WireGuard[:]) != nil {
		return r, ErrMessage
	}
	if r.Name, err = d.Label(); err != nil {
		return r, ErrMessage
	}
	p, err := d.Uint()
	if err != nil || p > 0xff || d.Done() != nil {
		return r, ErrMessage
	}
	r.Platform = Platform(p)
	if !r.valid() {
		return r, ErrMessage
	}
	return r, nil
}

type offer struct {
	nonce  [nonceSize]byte
	bundle []byte
	op     []byte
}

func (o *offer) append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 3)
	dst = codec.AppendBytes(dst, o.nonce[:])
	dst = codec.AppendBytes(dst, o.bundle)
	return codec.AppendBytes(dst, o.op)
}

func decodeOffer(b []byte) (offer, error) {
	var o offer
	d := codec.NewDecoder(b)
	if d.ArrayOf(3) != nil || d.FixedBytes(o.nonce[:]) != nil {
		return o, ErrMessage
	}
	var err error
	if o.bundle, err = d.Bytes(); err != nil {
		return o, ErrMessage
	}
	if o.op, err = d.Bytes(); err != nil || d.Done() != nil {
		return o, ErrMessage
	}
	return o, nil
}

type Outcome uint8

const (
	Added Outcome = 1 + iota
	Refused
	Cancelled
)

type Notice struct {
	Outcome Outcome
	Height  uint64
}

func (n *Notice) append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 2)
	dst = codec.AppendUint(dst, uint64(n.Outcome))
	return codec.AppendUint(dst, n.Height)
}

func decodeNotice(b []byte) (Notice, error) {
	var n Notice
	d := codec.NewDecoder(b)
	if d.ArrayOf(2) != nil {
		return n, ErrMessage
	}
	o, err := d.Uint()
	if err != nil || o > 0xff {
		return n, ErrMessage
	}
	n.Outcome = Outcome(o)
	if n.Height, err = d.Uint(); err != nil || d.Done() != nil || !n.valid() {
		return n, ErrMessage
	}
	return n, nil
}

func (n *Notice) valid() bool {
	return n.Outcome >= Added && n.Outcome <= Cancelled && (n.Outcome == Added) == (n.Height > 0)
}

func appendHello(dst, guest, box []byte) []byte {
	dst = codec.AppendArray(dst, 2)
	dst = codec.AppendBytes(dst, guest)
	return codec.AppendBytes(dst, box)
}

func decodeHello(b []byte) (guest [32]byte, box []byte, err error) {
	if len(b) > maxRequest {
		return guest, nil, ErrMessage
	}
	d := codec.NewDecoder(b)
	if d.ArrayOf(2) != nil || d.FixedBytes(guest[:]) != nil {
		return guest, nil, ErrMessage
	}
	if box, err = d.Bytes(); err != nil || d.Done() != nil {
		return guest, nil, ErrMessage
	}
	return guest, box, nil
}
