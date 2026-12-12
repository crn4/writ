package gate

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/fresh"
)

var (
	errDecode      = errors.New("the answer does not decode")
	errOtherAnchor = errors.New("the answer is signed by another anchor than the entry's")
	errSignature   = errors.New("the answer's signature does not verify")
	errPulse       = errors.New("the pulse's signatures do not verify by the anchors this node knows; after a change of the anchor set the node needs a trusted block above the change and a start from a snapshot below it")
	errHead        = errors.New("the pulse's block does not verify")
	errHeadLate    = errors.New("the pulse's block is later than the pulse by more than the clock drift")
	errBehind      = errors.New("this node does not know the anchors at the pulse's height")
	errAhead       = errors.New("the pulse is above the blocks this node applied")
	errLeft        = errors.New("the anchor is not in the set at the head the round climbed to")
	errLate        = errors.New("the answer came later than the request timeout by this node's continuous clock")
	errLateFailure = errors.New("the request failed later than the request timeout by this node's continuous clock")
)

var refusals = [...]error{
	fresh.RefusedNone:      errors.New("the pulse is not counted"),
	fresh.RefusedLag:       errors.New("the pulse is not counted: it is older than LAG by the anchor's own clock"),
	fresh.RefusedHeadAge:   errors.New("the pulse is not counted: its block is older than the trusting period"),
	fresh.RefusedHeight:    errors.New("the pulse is not counted: it is not newer than the last grant"),
	fresh.RefusedReference: errors.New("the pulse is not counted: its offset is below this node's reference by more than eps"),
	fresh.RefusedTrust:     errors.New("the pulse is not counted: the trusting period since the last grant ran out"),
}

func refused(r fresh.Refusal) miss {
	err := refusals[fresh.RefusedNone]
	if int(r) < len(refusals) {
		err = refusals[r]
	}
	if r == fresh.RefusedReference {
		return miss{code: CodeReference, class: classBelowReference, err: err}
	}
	return miss{code: CodeStale, class: classNotCounted, err: err}
}

type class uint8

const (
	classNoAnswer class = iota
	classTLS
	classHTTP
	classInvalid
	classNotCounted
	classBelowReference
	classBehind
	classAhead
	classLate
	classOther
	classes
)

var classNames = [classes]string{"no_answer", "tls", "http", "invalid", "not_counted", "below_reference", "behind", "ahead", "late", "other"}

func (c class) answered() bool { return c != classNoAnswer && c != classTLS && c != classOther }

type miss struct {
	code   Code
	status uint16
	class  class
	err    error
	unsent bool
}

func invalid(err error) miss { return miss{code: CodeInvalid, class: classInvalid, err: err} }

type outcome struct {
	asked, answered, counted int
	unknown                  int
	by                       [classes]int
	first                    string
	firstAt                  int
}

func (o *outcome) add(i int, name string, m miss) {
	if m.err == nil {
		return
	}
	if !m.unsent {
		o.asked++
	}
	if m.class.answered() {
		o.answered++
	}
	o.by[m.class]++
	if errors.Is(m.err, errPulse) || errors.Is(m.err, errSignature) {
		o.unknown++
	}
	if i < o.firstAt {
		o.firstAt, o.first = i, name+": "+strings.TrimPrefix(describe(m.err), name+": ")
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
	if g.told && clock >= g.toldAt && clock-g.toldAt < every {
		return
	}
	g.told, g.toldAt = true, clock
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

var localSource = regexp.MustCompile(`(\[[0-9A-Za-z:.%_-]+\]|[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+):[0-9]+->`)

func describe(err error) string {
	return localSource.ReplaceAllString(plain(err), "")
}

func headFailed(err error) error {
	return fmt.Errorf("%w: %s", errHead, describe(err))
}

func plain(err error) string {
	switch e := err.(type) {
	case *url.Error:
		return origin(e.URL) + ": " + plain(e.Err)
	case *net.OpError:
		s := e.Op
		if e.Net != "" {
			s += " " + e.Net
		}
		if e.Addr != nil {
			s += " " + e.Addr.String()
		}
		if e.Err != nil {
			s += ": " + plain(e.Err)
		}
		return s
	case *net.DNSError:
		return "lookup " + e.Name + ": " + lookupFailure(e)
	}
	s := err.Error()
	for _, inner := range unwrapped(err) {
		if raw := inner.Error(); raw != "" {
			s = strings.Replace(s, raw, plain(inner), 1)
		}
	}
	return s
}

func unwrapped(err error) []error {
	switch e := err.(type) {
	case interface{ Unwrap() error }:
		if inner := e.Unwrap(); inner != nil {
			return []error{inner}
		}
	case interface{ Unwrap() []error }:
		return e.Unwrap()
	}
	return nil
}

func origin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	return u.Scheme + "://" + u.Host
}

func lookupFailure(e *net.DNSError) string {
	switch {
	case e.IsNotFound:
		return "no such host"
	case e.IsTimeout:
		return "timeout"
	case e.IsTemporary:
		return "temporary failure"
	}
	return "failure"
}
