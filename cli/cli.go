package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/crn4/writ/cli/config"
	"github.com/crn4/writ/cli/queue"
	"github.com/crn4/writ/cli/tint"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/osfile"
	"github.com/crn4/writ/keyfile"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

var (
	ErrUsage = errors.New("usage")
	ErrName  = errors.New("invalid key name: use 1-32 of a-z, 0-9 and -")
)

type Env struct {
	Config     config.Config
	Out        io.Writer
	Rand       io.Reader
	Now        func() uint64
	Passphrase func(name string, confirm bool) ([]byte, error)
	Prompt     func(name string) ([]byte, error)
	Chain      Follower
	Pulse      func(l *ledger.Ledger) (uint64, error)
	In         io.Reader
	System     System
	Paint      tint.Painter
	Implements uint64
	Dial       func(ctx context.Context, network, addr string) (net.Conn, error)
	names      map[op.KeyID]string
	chainNow   uint64
}

const usage = `writ [--color=auto|always|never] COMMAND …
writ key new NAME [-alg ed25519|p256] | key show NAME | key list
writ dev init -root NAMES [-threshold N] -anchor NAMES [-chain ID] [-name LABEL] [-time UNIX]
writ chain genesis -root NAMES -name LABEL [-threshold N] [-chain ID] [-time UNIX] [-rules N] [-anchors SPECS] -out FILE
writ chain init -genesis FILE -rpc URLS [-trust HEIGHT:HASH [-snapshot-max BYTES] [-snapshot-timeout DUR]] | chain sync | chain trust HEIGHT:HASH | chain submit | chain show
writ chain regenesis -record FILE -rpc URLS
writ chain bundle -server REF -endpoint IP:PORT [-rpc URLS] [-relay RELAYS] [-out FILE]
writ regen draft -export FILE -chain ID -anchors SPECS [-time UNIX] -out FILE | regen sign FILE -key NAME | regen show FILE
writ dev block [-after DURATION] | dev tick DURATION | dev show | dev orphans
writ op KIND ...                       (writ op help for kinds)
writ pool add KEY -as NAME -era REF -owner PATH [-tags PATHS] [-members N] | pool retire KEY|REF -as NAME [-era REF] | pool list
writ pool delegate KEY -member ALG:HEX -wg KEY [-for DUR] [-label TEXT] [-out FILE]
writ sign DRAFT -key NAME              (DRAFT is NAME:COUNTER or NAME:revoke-ID)
writ queue | queue drop DRAFT [-later]
` + anchorUsage + inviteUsage + gatewayUsage

func Run(e *Env, args []string) error {
	if len(args) == 0 {
		fmt.Fprintln(e.Out, usage)
		return ErrUsage
	}
	do, ok := map[string]func([]string) error{
		"key": e.key, "dev": e.dev, "chain": e.chain, "regen": e.regen, "op": e.op, "pool": e.poolCmd,
		"sign": e.sign, "queue": e.queueCmd, "anchor": e.anchorCmd, "gateway": e.gateway, "invite": e.invite,
	}[args[0]]
	if !ok {
		fmt.Fprintln(e.Out, usage)
		return ErrUsage
	}
	unlock, err := e.lock()
	if err != nil {
		return err
	}
	defer unlock()
	return do(args[1:])
}

func (e *Env) lock() (func(), error) {
	if err := os.MkdirAll(e.Config.Home, 0o700); err != nil {
		return nil, err
	}
	unlock, err := osfile.Lock(filepath.Join(e.Config.Home, "lock"))
	if errors.Is(err, osfile.ErrBusy) {
		return nil, errors.New("another writ command is using this home")
	}
	if err != nil {
		return nil, fmt.Errorf("lock of this home: %w", err)
	}
	return unlock, nil
}

var deviceNames = map[string]bool{"con": true, "prn": true, "aux": true, "nul": true}

func reserved(name string) bool {
	if deviceNames[name] {
		return true
	}
	return len(name) == 4 && (name[:3] == "com" || name[:3] == "lpt") && name[3] >= '0' && name[3] <= '9'
}

func validName(name string) bool {
	if name == "" || len(name) > 32 || name == "root" || reserved(name) {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func (e *Env) keyPath(name string) string {
	return filepath.Join(e.Config.Keys(), name+".key")
}

func (e *Env) public(name string) (op.PubKey, error) {
	if !validName(name) {
		return op.PubKey{}, ErrName
	}
	b, err := keyfile.Read(e.keyPath(name))
	if err != nil {
		return op.PubKey{}, fmt.Errorf("key %s: %w", name, err)
	}
	return keyfile.Public(b)
}

func (e *Env) nodeKey(s string) (op.PubKey, error) {
	if alg, raw, ok := strings.Cut(s, ":"); ok {
		p, err := genesis.Key{Alg: alg, Public: raw}.PubKey()
		if err != nil {
			return op.PubKey{}, fmt.Errorf("node key %q: %w", s, ErrValue)
		}
		return p, nil
	}
	return e.public(s)
}

func (e *Env) private(name string) (sig.PrivateKey, error) {
	if !validName(name) {
		return sig.PrivateKey{}, ErrName
	}
	b, err := keyfile.Read(e.keyPath(name))
	if err != nil {
		return sig.PrivateKey{}, fmt.Errorf("key %s: %w", name, err)
	}
	pass, err := e.Passphrase(name, false)
	if err != nil {
		return sig.PrivateKey{}, err
	}
	defer clear(pass)
	return keyfile.Open(b, pass)
}

func (e *Env) id(name string) (op.KeyID, error) {
	if name == "root" {
		return op.KeyID{}, nil
	}
	if len(name) == 2*op.KeyIDSize {
		var id op.KeyID
		if _, err := hex.Decode(id[:], []byte(name)); err == nil {
			return id, nil
		}
	}
	p, err := e.public(name)
	if err != nil {
		return op.KeyID{}, err
	}
	return p.ID(), nil
}

func (e *Env) nameOf(id op.KeyID) string {
	if id.IsRoot() {
		return "root"
	}
	if e.names == nil {
		e.names = map[op.KeyID]string{}
		entries, _ := os.ReadDir(e.Config.Keys())
		for _, en := range entries {
			name, ok := strings.CutSuffix(en.Name(), ".key")
			if !ok {
				continue
			}
			if p, err := e.public(name); err == nil {
				e.names[p.ID()] = name
			}
		}
	}
	if n, ok := e.names[id]; ok {
		return n
	}
	return hex.EncodeToString(id[:])
}

func (e *Env) key(args []string) error {
	if len(args) == 0 {
		return ErrUsage
	}
	switch args[0] {
	case "new":
		fs := newFlags("key new")
		alg := fs.String("alg", "ed25519", "ed25519 or p256")
		name, err := parseNamed(fs, args[1:])
		if err != nil {
			return err
		}
		return e.newKey(name, *alg)
	case "show":
		if len(args) != 2 {
			return ErrUsage
		}
		p, err := e.public(args[1])
		if err != nil {
			return err
		}
		id := p.ID()
		fmt.Fprintf(e.Out, "%s %s %x\nid %x\n", args[1], genesis.AlgName(p.Alg), p.Bytes, id[:])
		return nil
	case "list":
		entries, err := os.ReadDir(e.Config.Keys())
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		var names []string
		for _, en := range entries {
			if name, ok := strings.CutSuffix(en.Name(), ".key"); ok {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		for _, n := range names {
			if p, err := e.public(n); err == nil {
				id := p.ID()
				fmt.Fprintf(e.Out, "%-16s %-7s %x\n", n, genesis.AlgName(p.Alg), id[:8])
			}
		}
		return nil
	}
	return ErrUsage
}

func (e *Env) newKey(name, algName string) error {
	if !validName(name) {
		return ErrName
	}
	var alg sig.Alg
	switch algName {
	case "ed25519":
		alg = sig.Ed25519
	case "p256":
		alg = sig.P256
	default:
		return fmt.Errorf("unknown algorithm %q", algName)
	}
	k, err := sig.GenerateKey(alg, e.Rand)
	if err != nil {
		return err
	}
	pass, err := e.Passphrase(name, true)
	if err != nil {
		return err
	}
	defer clear(pass)
	b, err := keyfile.Seal(&k, pass, e.Config.KDF, e.Rand)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(e.Config.Keys(), 0o700); err != nil {
		return err
	}
	if err := keyfile.Write(e.keyPath(name), b); err != nil {
		return err
	}
	p := k.Public()
	pub, _ := op.NewPubKey(alg, p.AppendBytes(nil))
	id := pub.ID()
	e.names = nil
	fmt.Fprintf(e.Out, "%s %s id %x\n", name, algName, id[:8])
	return nil
}

func (e *Env) verifier() (fold.Verifier, error) {
	return fold.NewSigCache(fold.Ed25519P256{}, e.Config.SigCacheLog)
}

func (e *Env) ledger() (*ledger.Ledger, error) {
	if e.chainMode() {
		l, _, err := e.ledgerAt()
		return l, err
	}
	v, err := e.verifier()
	if err != nil {
		return nil, err
	}
	l, err := ledger.OpenTrackedFor(e.Config.Dev(), v, e.rules())
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("no dev chain: run writ dev init")
	}
	return l, err
}

func (e *Env) ledgerAt() (*ledger.Ledger, Head, error) {
	v, err := e.verifier()
	if err != nil {
		return nil, Head{}, err
	}
	l, err := ledger.OpenTrackedFor(e.Config.Chain(), v, e.rules())
	if err != nil {
		return nil, Head{}, err
	}
	if n := l.Cut(); n > 0 {
		fmt.Fprintf(e.Out, "the last record of the blocks file was torn and is cut (%d bytes); its block is fetched again\n", n)
	}
	head, err := e.sync(l, 0)
	if err != nil {
		if !errors.Is(err, ErrUnreachable) {
			return nil, Head{}, err
		}
		fmt.Fprintf(e.Out, "%v; using block %d\n", err, l.Height())
		return l, head, nil
	}
	if err := e.current(l); err != nil {
		fmt.Fprintf(e.Out, "%v; until a pulse, the time is block %d's\n", err, l.Height())
	}
	return l, head, nil
}

func (e *Env) rules() uint64 {
	return max(fold.Rules, e.Implements)
}

func (e *Env) queue() *queue.Queue {
	return queue.New(e.Config.Queue())
}

func (e *Env) recent(o *ledger.Orphan) bool {
	return o.Known && o.Introduced.Time <= o.RevokedAt && o.RevokedAt-o.Introduced.Time < e.Config.RecentIssue
}
