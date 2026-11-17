package gate

import (
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/url"
	"time"

	"github.com/crn4/writ/anchortls"
)

var (
	errDecode      = errors.New("the answer does not decode")
	errOtherAnchor = errors.New("the answer is signed by another anchor than the entry's")
	errSignature   = errors.New("the answer's signature does not verify")
	errPulse       = errors.New("the pulse's signatures do not verify")
	errHead        = errors.New("the pulse's block does not verify")
	errBehind      = errors.New("this node does not know the anchors at the pulse's height")
	errAhead       = errors.New("the pulse is above the blocks this node applied")
	errLate        = errors.New("the answer came later than the request timeout by this node's continuous clock")
	errNotCounted  = errors.New("the pulse is not counted: late by the anchor's clock or not newer than the last grant")
)

type class uint8

const (
	classNoAnswer class = iota
	classTLS
	classHTTP
	classInvalid
	classNotCounted
	classBehind
	classAhead
	classLate
	classOther
	classes
)

var classNames = [classes]string{"no_answer", "tls", "http", "invalid", "not_counted", "behind", "ahead", "late", "other"}

func (c class) answered() bool { return c != classNoAnswer && c != classTLS && c != classOther }

type miss struct {
	code   Code
	status uint16
	class  class
	err    error
}

func invalid(err error) miss { return miss{code: CodeInvalid, class: classInvalid, err: err} }

type outcome struct {
	asked, answered, counted int
	by                       [classes]int
	first                    string
	firstAt                  int
}

func (o *outcome) add(i int, name string, m miss) {
	if m.err == nil {
		return
	}
	o.asked++
	if m.class.answered() {
		o.answered++
	}
	o.by[m.class]++
	if i < o.firstAt {
		o.firstAt, o.first = i, name+": "+describe(m.err)
	}
}

func (o *outcome) attrs() []any {
	out := []any{slog.Int("asked", o.asked), slog.Int("answered", o.answered), slog.Int("counted", o.counted)}
	for c, n := range o.by {
		if n > 0 {
			out = append(out, slog.Int(classNames[c], n))
		}
	}
	if o.first != "" {
		out = append(out, slog.String("first", o.first))
	}
	return out
}

func (g *Gate) report(clock uint64, passed bool, o *outcome) {
	if passed {
		g.told = false
		return
	}
	if g.cfg.Log == nil {
		return
	}
	every := uint64(g.cfg.LogEvery / time.Second)
	if g.told && g.last == *o && clock >= g.toldAt && clock-g.toldAt < every {
		return
	}
	g.told, g.toldAt, g.last = true, clock, *o
	g.cfg.Log.Warn("freshness round failed", o.attrs()...)
}

func handshake(err error) bool {
	var op *net.OpError
	var record tls.RecordHeaderError
	var verify *tls.CertificateVerificationError
	return errors.As(err, &op) && (op.Op == "remote error" || op.Op == "local error") ||
		errors.As(err, &record) || errors.As(err, &verify) ||
		errors.Is(err, anchortls.ErrCert) || errors.Is(err, anchortls.ErrBinding) || errors.Is(err, anchortls.ErrChain) ||
		errors.Is(err, anchortls.ErrAnchor) || errors.Is(err, anchortls.ErrExpired)
}

func describe(err error) string {
	var u *url.Error
	if errors.As(err, &u) {
		err = u.Err
	}
	var op *net.OpError
	if !errors.As(err, &op) {
		return err.Error()
	}
	s := op.Op
	if op.Net != "" {
		s += " " + op.Net
	}
	if op.Addr != nil {
		s += " " + op.Addr.String()
	}
	if op.Err != nil {
		s += ": " + op.Err.Error()
	}
	return s
}
