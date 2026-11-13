package cli

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/optext"
	"github.com/crn4/writ/state"
)

const defaultDelegation = "2h"

func (e *Env) delegate(args []string) error {
	fs := newFlags("pool delegate")
	member := fs.String("member", "", "pool member key, ALG:HEX")
	wg := fs.String("wg", "", "WireGuard public key of the pool member, base64 or hex")
	lifetime := fs.String("for", defaultDelegation, "lifetime from the verified head, at most 24h")
	label := fs.String("label", "", "printable ASCII label")
	out := fs.String("out", "", "file for the delegation")
	name, err := parseNamed(fs, args)
	if err != nil {
		return err
	}
	mk, err := memberKey(*member)
	if err != nil {
		return err
	}
	w, err := parseWireGuardAny(*wg)
	if err != nil {
		return err
	}
	life, err := parseDuration(*lifetime)
	if err != nil {
		return err
	}
	if life == 0 || life > delegation.MaxLifetime {
		return fmt.Errorf("pool delegate: -for must be between 1s and 24h: %w", ErrValue)
	}
	if !delegation.ValidLabel([]byte(*label)) {
		return fmt.Errorf("pool delegate: -label must be printable ASCII of at most %d bytes: %w", delegation.MaxLabel, ErrValue)
	}
	pub, err := e.public(name)
	if err != nil {
		return err
	}
	if !e.chainMode() {
		return errors.New("pool delegate: a delegation names a verified head; follow a chain with writ chain init")
	}
	l, head, err := e.ledgerAt()
	if err != nil {
		return err
	}
	if head.Height == 0 || head.Time == 0 {
		return fmt.Errorf("pool delegate: no verified head: %w", ErrUnreachable)
	}
	if err := e.current(l); err != nil {
		return err
	}
	s := l.State()
	k, ok := s.KeyByID(pub.ID())
	if !ok || s.Key(k).Role != state.RolePool || !s.FactInForce(state.FID(s.Key(k).Owner), e.chainTime(l)) {
		return fmt.Errorf("pool delegate: %s is not the key of a pool in force", name)
	}
	if _, known := s.KeyByID(mk.ID()); known || mk.ID() == pub.ID() {
		return fmt.Errorf("pool delegate: the member key %s is already a key of the state", *member)
	}
	if _, known := s.KeyByID(op.WireGuardID(&w)); known {
		return fmt.Errorf("pool delegate: the WireGuard key %s is already a key of the state", *wg)
	}
	key, err := e.private(name)
	if err != nil {
		return err
	}
	d := delegation.Delegation{ChainID: s.ChainID(), Pool: pub, Member: mk, WireGuard: w, NotAfter: max(e.chainTime(l), head.Time) + life,
		TrustHeight: head.Height, TrustHash: head.Hash, Label: []byte(*label)}
	if err := d.Sign(&key, e.Rand); err != nil {
		return err
	}
	b := d.Append(nil)
	fmt.Fprintf(e.Out, "delegation by pool %s to %s until %s, trusting block %d:%x, %d bytes\n", name, *member, optext.Stamp(d.NotAfter),
		d.TrustHeight, d.TrustHash, len(b))
	if *out != "" {
		return os.WriteFile(*out, b, 0o600)
	}
	fmt.Fprintln(e.Out, base64.StdEncoding.EncodeToString(b))
	return nil
}

func memberKey(s string) (op.PubKey, error) {
	alg, raw, ok := strings.Cut(s, ":")
	if !ok {
		return op.PubKey{}, fmt.Errorf("member key %q: want ALG:HEX as writ-agent member init prints it: %w", s, ErrValue)
	}
	p, err := genesis.Key{Alg: alg, Public: raw}.PubKey()
	if err != nil {
		return op.PubKey{}, fmt.Errorf("member key %q: %w", s, ErrValue)
	}
	return p, nil
}

func parseWireGuardAny(s string) ([op.WireGuardKeySize]byte, error) {
	var k [op.WireGuardKeySize]byte
	if len(s) == 2*len(k) {
		return parseWireGuard(s)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(raw) != len(k) {
		return k, fmt.Errorf("WireGuard key %q: want %d bytes in base64 or hex: %w", s, len(k), ErrValue)
	}
	copy(k[:], raw)
	return k, nil
}
