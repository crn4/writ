package cli

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/crn4/writ/cli/queue"
	"github.com/crn4/writ/cli/tint"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/optext"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/state"
)

func (e *Env) dev(args []string) error {
	if len(args) == 0 {
		return ErrUsage
	}
	switch args[0] {
	case "init":
		return e.devInit(args[1:])
	case "block":
		fs := newFlags("dev block")
		after := fs.String("after", "1s", "time since the last block")
		if err := parseFlags(fs, args[1:]); err != nil {
			return err
		}
		d, err := parseDuration(*after)
		if err != nil {
			return err
		}
		return e.block(max(d, 1), true)
	case "tick":
		if len(args) != 2 {
			return ErrUsage
		}
		d, err := parseDuration(args[1])
		if err != nil {
			return err
		}
		return e.block(max(d, 1), false)
	case "show":
		return e.show()
	case "orphans":
		l, err := e.ledger()
		if err != nil {
			return err
		}
		for _, o := range l.Orphans() {
			e.orphanLine(&o)
		}
		return nil
	}
	return ErrUsage
}

func (e *Env) orphanLine(o *ledger.Orphan) {
	what := "era"
	if !o.Era {
		what = fmt.Sprintf("%s .%d", kindName(o.Kind), o.Index)
	}
	mark := ""
	if warning := e.adoptWarning(o); warning != "" {
		mark = ", " + e.Paint.Paint(tint.Bad, warning)
	}
	fmt.Fprintf(e.Out, "%s %s (%s) orphan since %s, removed at %s%s\n", what, e.refString(o.Author, o.Counter),
		string(o.Subject), optext.Stamp(o.OrphanAt), optext.Stamp(o.RemovedAt), mark)
}

func (e *Env) devInit(args []string) error {
	if e.chainMode() {
		return errors.New("dev init: this home follows a chain")
	}
	fs := newFlags("dev init")
	chain := fs.String("chain", "writ-dev", "chain id")
	roots := fs.String("root", "", "root key names")
	threshold := fs.Uint("threshold", 1, "root threshold")
	anchors := fs.String("anchor", "", "anchor freshness key names")
	at := fs.Uint64("time", 0, "genesis time, unix (default now)")
	name := fs.String("name", "dev", "the network's DNS label")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *threshold > 255 {
		return fmt.Errorf("dev init: threshold %d: %w", *threshold, ErrValue)
	}
	g := &genesis.Genesis{ChainID: *chain, Time: *at, Params: params.Default(), Threshold: uint8(*threshold)}
	label, err := params.NewLabel([]byte(*name))
	if err != nil {
		return fmt.Errorf("dev init: -name %q: %w", *name, ErrValue)
	}
	g.Params.NetworkName = label
	ula, err := params.RandomULA(e.Rand)
	if err != nil {
		return err
	}
	g.Params.NetworkPrefix = ula
	if g.Time == 0 {
		g.Time = e.Now()
	}
	for _, name := range split(*roots) {
		p, err := e.public(name)
		if err != nil {
			return err
		}
		g.RootKeys = append(g.RootKeys, genesis.KeyOf(p))
	}
	for i, name := range split(*anchors) {
		p, err := e.public(name)
		if err != nil {
			return err
		}
		var v op.ValidatorKey
		if _, err := e.Rand.Read(v[:]); err != nil {
			return err
		}
		v[0] = byte(i)
		g.Anchors = append(g.Anchors, genesis.Anchor{Validator: fmt.Sprintf("%x", v[:]), Freshness: genesis.KeyOf(p)})
	}
	if err := ledger.Init(e.Config.Dev(), g); err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "dev chain %s at %s\n", *chain, optext.Stamp(g.Time))
	return nil
}

type pending struct {
	d    *draft.Draft
	name string
}

func (e *Env) last(s *state.State, author op.KeyID) uint64 {
	if author.IsRoot() {
		return s.LastCounter(state.NoKey)
	}
	if k, ok := s.KeyByID(author); ok {
		return s.LastCounter(k)
	}
	return 0
}

func (e *Env) collect(l *ledger.Ledger, q *queue.Queue, revokesOnly, drop bool) ([]pending, error) {
	s := l.State()
	_, threshold := s.Root()
	authors, err := q.Authors()
	if err != nil {
		return nil, err
	}
	lim := s.Params().Limits
	note := func(author op.KeyID, name, format string, args ...any) {
		if !revokesOnly {
			fmt.Fprintf(e.Out, "%s:%s %s\n", e.nameOf(author), name, fmt.Sprintf(format, args...))
		}
	}
	var out []pending
	for _, a := range authors {
		revokes, err := q.Revokes(a)
		if err != nil {
			return nil, err
		}
		for _, name := range revokes {
			d, err := q.Get(a, name, &lim)
			switch {
			case err != nil:
				note(a, name, "unreadable: %v", err)
			case revoked(s, &d.Op, l.Time()):
				if revokesOnly {
					continue
				}
				why, _ := revokeDone(s, &d.Op, l.Time())
				if !drop {
					note(a, name, "%s; the next submit drops it", why)
					continue
				}
				if err := q.Done(a, name); err != nil {
					return nil, err
				}
				note(a, name, "%s; dropped from the queue", why)
			case !d.Complete(int(threshold)):
				note(a, name, "%s", e.Paint.Paint(tint.Warn, "waits for signatures"))
			default:
				out = append(out, pending{d, name})
			}
		}
		if revokesOnly {
			continue
		}
		counters, err := q.Counters(a)
		if err != nil {
			return nil, err
		}
		last := e.last(s, a)
		next := last + 1
		for _, c := range counters {
			name := fmt.Sprint(c)
			if c <= last {
				if d, err := q.Get(a, name, &lim); err == nil {
					if in, ok := l.Included(a, c); ok && in.ID == opID(&d.Op) {
						if !drop {
							note(a, name, "is already applied %s; the next submit drops it", appliedAt(in))
							continue
						}
						if err := q.Done(a, name); err != nil {
							return nil, err
						}
						note(a, name, "is already applied %s; dropped from the queue", appliedAt(in))
						continue
					}
				}
				note(a, name, "is stale: counter %d is already used on the chain; drop it", c)
				continue
			}
			if c != next {
				note(a, name, "waits for %s:%d", e.nameOf(a), next)
				break
			}
			d, err := q.Get(a, name, &lim)
			if err != nil {
				note(a, name, "unreadable: %v", err)
				break
			}
			if !d.Complete(int(threshold)) {
				note(a, name, "%s", e.Paint.Paint(tint.Warn, "waits for signatures"))
				break
			}
			out = append(out, pending{d, name})
			next++
		}
	}
	return out, nil
}

func (e *Env) block(after uint64, submit bool) error {
	if e.chainMode() {
		return errors.New("dev block: this home follows a chain; use writ chain submit")
	}
	l, err := e.ledger()
	if err != nil {
		return err
	}
	q := e.queue()
	var ps []pending
	if submit {
		if ps, err = e.collect(l, q, false, true); err != nil {
			return err
		}
	}
	_, threshold := l.State().Root()
	txs := make([][]byte, len(ps))
	for i, p := range ps {
		if txs[i], err = p.d.AppendEnvelope(nil, int(threshold)); err != nil {
			return err
		}
	}
	t := l.Time() + after
	errs, err := l.Block(txs, t)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "block %d at %s\n", l.Height(), optext.Stamp(t))
	failed := map[op.KeyID]string{}
	for i, p := range ps {
		author := p.d.Op.Author
		ref := e.nameOf(author) + ":" + p.name
		if first, ok := failed[author]; ok && !p.d.Op.Kind.IsRevoke() {
			fmt.Fprintf(e.Out, "  %s %s: %s was rejected\n", ref, e.Paint.Paint(tint.Bad, "not applied"), first)
			continue
		}
		if errs[i] != nil {
			fmt.Fprintf(e.Out, "  %s %s: %v\n", ref, e.Paint.Paint(tint.Bad, "rejected"), errs[i])
			if !p.d.Op.Kind.IsRevoke() {
				failed[author] = ref
				if errors.Is(errs[i], fold.ErrDaily) {
					fmt.Fprintln(e.Out, dailyHint)
				} else {
					fmt.Fprintf(e.Out, "  the counter is signed: writ queue drop %s -later, then create the operations again\n", ref)
				}
			}
			continue
		}
		fmt.Fprintf(e.Out, "  %s %s\n", ref, e.Paint.Paint(tint.Good, "applied"))
		if err := q.Done(author, p.name); err != nil {
			return err
		}
	}
	return nil
}

func (e *Env) revokesFirst(l *ledger.Ledger) error {
	ps, err := e.collect(l, e.queue(), true, false)
	if err != nil {
		return err
	}
	if len(ps) == 0 {
		return nil
	}
	ref := e.nameOf(ps[0].d.Op.Author) + ":" + ps[0].name
	if ps[0].d.Op.NotAfter <= l.Time() {
		return fmt.Errorf("the Revoke %s is queued and signed but has expired (its NotAfter has passed): draft the Revoke again, then drop this one with writ queue drop %s", ref, ref)
	}
	return fmt.Errorf("the Revoke %s is queued and signed; send it first with writ chain submit, or drop it with writ queue drop %s", ref, ref)
}

func (e *Env) queuedRevokes(l *ledger.Ledger) ([][]byte, error) {
	ps, err := e.collect(l, e.queue(), true, false)
	if err != nil {
		return nil, err
	}
	_, threshold := l.State().Root()
	var txs [][]byte
	for _, p := range ps {
		tx, err := p.d.AppendEnvelope(nil, int(threshold))
		if err != nil {
			return nil, err
		}
		txs = append(txs, tx)
	}
	return txs, nil
}

func (e *Env) splitRef(ref string) (op.KeyID, string, error) {
	author, name, ok := strings.Cut(ref, ":")
	if !ok {
		return op.KeyID{}, "", fmt.Errorf("draft %q: want NAME:COUNTER or NAME:revoke-ID: %w", ref, ErrValue)
	}
	id, err := e.id(author)
	return id, name, err
}

func (e *Env) sign(args []string) error {
	fs := newFlags("sign")
	key := fs.String("key", "", "signing key name")
	ref, err := parseNamed(fs, args)
	if err != nil {
		return err
	}
	author, name, err := e.splitRef(ref)
	if err != nil {
		return err
	}
	l, err := e.ledger()
	if err != nil {
		return err
	}
	q := e.queue()
	s := l.State()
	lim := s.Params().Limits
	d, err := q.Get(author, name, &lim)
	if err != nil {
		return err
	}
	pub, err := e.public(*key)
	if err != nil {
		return err
	}
	roots, threshold := s.Root()
	index := slices.IndexFunc(roots, func(r state.KID) bool { return s.Key(r).ID == pub.ID() })
	root := d.Op.Author.IsRoot() && index >= 0 && !slices.Contains(d.Slots(), pub.ID())
	if !root && !slices.Contains(d.Slots(), pub.ID()) {
		return draft.ErrNotSlot
	}
	if root && len(d.RootSigs()) >= int(threshold) {
		return draft.ErrEnough
	}
	fmt.Fprint(e.Out, optext.Op(&d.Op, e.nameOf))
	k, err := e.private(*key)
	if err != nil {
		return err
	}
	if root {
		err = d.SignRoot(&k, uint8(index), int(threshold), e.Rand)
	} else {
		_, err = d.Sign(&k, e.Rand)
	}
	if err != nil {
		return err
	}
	if err := q.Update(d); err != nil {
		return err
	}
	fmt.Fprintf(e.Out, "signed %s with %s\n", ref, *key)
	e.printSlots(d, l)
	return nil
}

func (e *Env) queueCmd(args []string) error {
	q := e.queue()
	if len(args) > 0 && args[0] == "drop" {
		fs := newFlags("queue drop")
		later := fs.Bool("later", false, "also drop the later counters of the author")
		ref, err := parseNamed(fs, args[1:])
		if err != nil {
			return err
		}
		author, name, err := e.splitRef(ref)
		if err != nil {
			return err
		}
		dropped, err := q.Drop(author, name, *later)
		if errors.Is(err, queue.ErrLater) {
			return fmt.Errorf("%w: their counters follow %s; add -later to drop them too", err, ref)
		}
		if err != nil {
			return err
		}
		for _, n := range dropped {
			fmt.Fprintf(e.Out, "dropped %s:%s\n", e.nameOf(author), n)
		}
		return nil
	}
	if len(args) != 0 {
		return ErrUsage
	}
	l, err := e.ledger()
	if err != nil {
		return err
	}
	lim := l.State().Params().Limits
	authors, err := q.Authors()
	if err != nil {
		return err
	}
	for _, a := range authors {
		names, err := q.Revokes(a)
		if err != nil {
			return err
		}
		counters, err := q.Counters(a)
		if err != nil {
			return err
		}
		for _, c := range counters {
			names = append(names, fmt.Sprint(c))
		}
		for _, name := range names {
			d, err := q.Get(a, name, &lim)
			if err != nil {
				fmt.Fprintf(e.Out, "%s:%s unreadable: %v\n", e.nameOf(a), name, err)
				continue
			}
			fmt.Fprintf(e.Out, "%s:%s ", e.nameOf(a), name)
			fmt.Fprint(e.Out, optext.Op(&d.Op, e.nameOf))
			e.printSlots(d, l)
		}
	}
	e.collect(l, q, false, false)
	return nil
}

func (e *Env) show() error {
	l, err := e.ledger()
	if err != nil {
		return err
	}
	s, t := l.State(), l.Time()
	fmt.Fprintf(e.Out, "height %d, time %s\n", l.Height(), optext.Stamp(t))
	for _, a := range s.Control().Anchors {
		fmt.Fprintf(e.Out, "anchor %s freshness %s\n", specLine(s, &a), e.nameOf(s.Key(a.Freshness).ID))
	}
	for k := range state.KID(s.KeyCount()) {
		key := s.Key(k)
		if key.Role == state.RoleSubject {
			status := e.Paint.Paint(tint.Good, "active")
			if key.RevokedAt != 0 {
				status = e.Paint.Paint(tint.Bad, "revoked at "+optext.Stamp(key.RevokedAt))
			}
			fmt.Fprintf(e.Out, "subject %s (%s) %s\n", string(s.Bytes(key.Label)), e.nameOf(key.ID), status)
		}
	}
	for x := range state.EID(s.EraCount()) {
		era := s.Era(x)
		status := e.Paint.Paint(tint.Good, "alive")
		switch {
		case s.EraOrphan(x, t):
			status = e.Paint.Paint(tint.Warn, "orphan")
		case !s.Alive(x, t):
			status = e.Paint.Paint(tint.Muted, "dead")
		}
		issuer := "root"
		if era.Issuer != state.NoEra {
			ie := s.Era(era.Issuer)
			issuer = e.refString(e.keyID(s, ie.RefAuthor), ie.RefCounter)
		}
		fmt.Fprintf(e.Out, "era %s subject %s issuer %s term %s %s\n", e.refString(e.keyID(s, era.RefAuthor), era.RefCounter),
			string(s.Bytes(s.Key(era.Subject).Label)), issuer, optext.Stamp(era.Term), status)
	}
	for f := range state.FID(s.FactCount()) {
		fact := s.Fact(f)
		detail := ""
		switch fact.Kind {
		case state.FactNode:
			detail = " " + string(s.Bytes(s.Node(f).Name))
		case state.FactTag:
			detail = " " + pathString(s.Bytes(s.Attached(f).Path))
		case state.FactPool:
			detail = fmt.Sprintf(" key %s members %d", e.nameOf(s.Key(s.Pool(f).Key).ID), s.Pool(f).MemberLimit)
		}
		fmt.Fprintf(e.Out, "%s %s%s %s\n", kindName(fact.Kind), e.factString(s, f), detail, e.paintStatus(factStatus(s, f, t)))
	}
	return nil
}

type status struct {
	word string
	role tint.Role
}

func (e *Env) paintStatus(s status) string { return e.Paint.Paint(s.role, s.word) }

func factStatus(s *state.State, f state.FID, t uint64) status {
	switch {
	case s.FactInForce(f, t):
		return status{"in force", tint.Good}
	case s.FactOrphan(f, t):
		return status{"orphan", tint.Warn}
	case s.Fact(f).GoneAt == 0:
		return status{"not in force", tint.Muted}
	}
	return status{"gone", tint.Muted}
}

func (e *Env) factString(s *state.State, f state.FID) string {
	fact := s.Fact(f)
	return fmt.Sprintf("%s.%d", e.refString(e.keyID(s, fact.RefAuthor), fact.RefCounter), fact.RefIndex)
}

func (e *Env) poolCmd(args []string) error {
	if len(args) < 2 || strings.HasPrefix(args[1], "-") {
		if len(args) == 1 && args[0] == "list" {
			return e.pools()
		}
		return ErrUsage
	}
	for _, a := range args[2:] {
		if a == "-key" || a == "-pool" || a == "-node" || strings.HasPrefix(a, "-key=") || strings.HasPrefix(a, "-pool=") || strings.HasPrefix(a, "-node=") {
			return ErrUsage
		}
	}
	switch args[0] {
	case "delegate":
		return e.delegate(args[1:])
	case "add":
		return e.op(append([]string{"pool", "-key", args[1]}, args[2:]...))
	case "retire":
		return e.op(append([]string{"retire", "-pool", args[1]}, args[2:]...))
	}
	return ErrUsage
}

func (e *Env) pools() error {
	l, err := e.ledger()
	if err != nil {
		return err
	}
	s, t := l.State(), l.Time()
	tags := make([][]string, s.FactCount())
	for f := range state.FID(s.FactCount()) {
		if s.Fact(f).Kind != state.FactTag || !s.FactInForce(f, t) {
			continue
		}
		a := s.Attached(f)
		if s.Fact(a.Node).Kind == state.FactPool {
			tags[a.Node] = append(tags[a.Node], pathString(s.Bytes(a.Path)))
		}
	}
	for f := range state.FID(s.FactCount()) {
		if s.Fact(f).Kind != state.FactPool {
			continue
		}
		p := s.Pool(f)
		id := s.Key(p.Key).ID
		shown := "none"
		if len(tags[f]) > 0 {
			shown = strings.Join(tags[f], ",")
		}
		fmt.Fprintf(e.Out, "pool %s key %s id %x area %s tags %s members %d %s\n", e.factString(s, f), e.nameOf(id), id[:],
			optext.Path(s.PoolArea(f)), shown, p.MemberLimit, e.paintStatus(factStatus(s, f, t)))
	}
	return nil
}

func (e *Env) keyID(s *state.State, k state.KID) op.KeyID {
	if k == state.NoKey {
		return op.KeyID{}
	}
	return s.Key(k).ID
}

func pathString(raw []byte) string {
	p, err := op.ParsePath(raw)
	if err != nil {
		return "?"
	}
	return optext.Path(p)
}

func appliedAt(in ledger.Included) string {
	if in.Carried {
		return "before the snapshot this home started from"
	}
	return fmt.Sprintf("in block %d", in.Height)
}
