package cli

import (
	"encoding/hex"
	"flag"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

const opUsage = `writ op grant -as NAME [-era REF] -subject NAME -label L -caps CAPS -limit N [-facts N] -term DUR [-guards NAMES]
writ op extend -as NAME [-era REF] -target REF -term DUR
writ op revoke-era -as NAME [-era REF] -target REF
writ op revoke-subject -as NAME [-era REF] -subject NAME
writ op rotate -as NAME [-era REF] -new NAME
writ op enroll -as NAME -era REF -node NAME|ALG:HEX -wg HEX -name N (-area PATH | -personal) [-tags PATHS] [-ipv4 A] [-replace REF [-transfer]]
writ op enroll-invite -invite NAME -node NAME|ALG:HEX -wg HEX -name N
writ op invite -as NAME -era REF -key NAME -owner PATH [-tags PATHS] [-uses N] [-expires DUR] [-lifetime DUR]
writ op pool -as NAME -era REF -key NAME -owner PATH [-tags PATHS] [-members N]
writ op tag -as NAME -era REF -node REF -tag PATH
writ op allow -as NAME -era REF -from TAG -to TAG -ports PORTS [-prefixes CIDRS]
writ op route -as NAME -era REF -node REF -prefixes CIDRS
writ op retract -as NAME -era REF -facts REFS
writ op retire -as NAME [-era REF] (-node REF | -pool KEY|REF)
writ op adopt -as NAME [-era REF] [-eras REFS] [-facts REFS]
writ op anchor-set -as root [-add NAME@VALIDATOR,...] [-remove VALIDATOR,...]
writ op root-keys -as root -keys NAMES -threshold N
REF is NAME:COUNTER for an era and NAME:COUNTER.INDEX for a fact (root:COUNTER for the root);
TAG is a path or @NAME; CAPS is ACTION:PATH[/*][|PATH...],... ; DUR is 30s, 15m, 2h, 3d or @UNIX.`

type builder struct {
	e        *Env
	fs       *flag.FlagSet
	as, era  *string
	l        *ledger.Ledger
	o        op.Op
	replaced op.KeyID
	notice   func()
}

func (e *Env) op(args []string) error {
	if len(args) == 0 || args[0] == "help" {
		fmt.Fprintln(e.Out, opUsage)
		return nil
	}
	kind, rest := args[0], args[1:]
	b := &builder{e: e, fs: newFlags("op " + kind)}
	if kind != "enroll-invite" {
		b.as = b.fs.String("as", "", "author key name or root")
		b.era = b.fs.String("era", "", "era of the author")
	}
	build, ok := map[string]func() (func() error, error){
		"grant": b.grant, "extend": b.extend, "revoke-era": b.revokeEra, "revoke-subject": b.revokeSubject,
		"rotate": b.rotate, "enroll": b.enroll, "enroll-invite": b.enrollInvite, "invite": b.invite, "pool": b.pool,
		"tag": b.tag, "allow": b.allow, "route": b.route, "retract": b.retract, "retire": b.retire, "adopt": b.adopt,
		"anchor-set": b.anchorSet, "root-keys": b.rootKeys,
	}[kind]
	if !ok {
		fmt.Fprintln(e.Out, opUsage)
		return ErrUsage
	}
	fill, err := build()
	if err != nil {
		return err
	}
	if err := parseFlags(b.fs, rest); err != nil {
		return err
	}
	if b.l, err = e.ledger(); err != nil {
		return err
	}
	if err := b.header(); err != nil {
		return err
	}
	if err := fill(); err != nil {
		return err
	}
	return b.queue()
}

func (b *builder) now() uint64 {
	return b.l.Time()
}

func (b *builder) header() error {
	if err := b.e.current(b.l); err != nil {
		return err
	}
	s := b.l.State()
	b.o.ChainID = s.ChainID()
	b.o.NotAfter = b.now() + s.Params().NotAfterWindow
	if b.as == nil {
		return nil
	}
	if *b.as == "" {
		return fmt.Errorf("%s: -as is required", b.fs.Name())
	}
	id, err := b.e.id(*b.as)
	if err != nil {
		return err
	}
	b.o.Author = id
	if *b.era != "" {
		if b.o.Era, err = b.e.eraRef(*b.era); err != nil {
			return err
		}
		b.o.HasEra = true
	}
	return nil
}

func (b *builder) lastCounter() uint64 {
	return b.e.last(b.l.State(), b.o.Author)
}

func (b *builder) subject(id op.KeyID) op.KeyID {
	s := b.l.State()
	if k, ok := s.KeyByID(id); ok && s.Key(k).Role == state.RoleSubject {
		return s.Key(s.Subject(k)).ID
	}
	return id
}

func (b *builder) subjectOf(name string) (op.KeyID, error) {
	id, err := b.e.id(name)
	if err != nil {
		return id, err
	}
	return b.subject(id), nil
}

func (b *builder) subjects(s string) (op.Subjects, error) {
	var ids []op.KeyID
	for _, item := range split(s) {
		id, err := b.subjectOf(item)
		if err != nil {
			return op.Subjects{}, err
		}
		ids = append(ids, id)
	}
	return op.NewSubjects(ids...)
}

func (b *builder) parseTag(s string) (op.Tag, error) {
	if name, ok := strings.CutPrefix(s, "@"); ok {
		id, err := b.subjectOf(name)
		return op.Tag{Kind: op.UserTag, Subject: id}, err
	}
	p, err := parsePath(s)
	return op.Tag{Kind: op.PathTag, Path: p}, err
}

func count32(name string, v uint) (uint32, error) {
	if v > math.MaxUint32 {
		return 0, fmt.Errorf("-%s %d: %w", name, v, ErrValue)
	}
	return uint32(v), nil
}

func (b *builder) queue() error {
	q := b.e.queue()
	last := b.lastCounter()
	if !b.o.Kind.IsRevoke() {
		next, err := q.Next(b.o.Author, last)
		if err != nil {
			return err
		}
		b.o.Counter = next
	}
	lim := b.l.State().Params().Limits
	d, err := draft.New(&b.o, b.replaced, &lim)
	if err != nil {
		return err
	}
	name, err := q.Put(d, last)
	if err != nil {
		return err
	}
	fmt.Fprintf(b.e.Out, "queued %s:%s\n", b.e.nameOf(b.o.Author), name)
	fmt.Fprint(b.e.Out, b.e.describe(d))
	if b.notice != nil {
		b.notice()
	}
	b.e.printSlots(d, b.l)
	return nil
}

func (e *Env) printSlots(d *draft.Draft, l *ledger.Ledger) {
	if d.Op.Author.IsRoot() {
		_, threshold := l.State().Root()
		fmt.Fprintf(e.Out, "  root signatures %d of %d\n", len(d.RootSigs()), threshold)
	}
	for i, id := range d.Slots() {
		mark := "missing"
		if d.Signed(i) {
			mark = "signed"
		}
		fmt.Fprintf(e.Out, "  %-16s %s\n", e.nameOf(id), mark)
	}
}

func (b *builder) ref() string {
	return b.e.refString(b.o.Author, b.o.Counter)
}

func (b *builder) grant() (func() error, error) {
	subject := b.fs.String("subject", "", "subject key name")
	label := b.fs.String("label", "", "subject label, for a new subject")
	caps := b.fs.String("caps", "", "capabilities")
	limit := b.fs.Uint("limit", 1, "node and device limit")
	facts := b.fs.Uint("facts", 0, "fact limit (default 10 x limit)")
	term := b.fs.String("term", "", "term")
	guards := b.fs.String("guards", "", "guard key names")
	return func() error {
		pub, err := b.e.public(*subject)
		if err != nil {
			return err
		}
		c, err := parseCaps(*caps)
		if err != nil {
			return err
		}
		t, err := parseTime(*term, b.now())
		if err != nil {
			return err
		}
		g, err := b.subjects(*guards)
		if err != nil {
			return err
		}
		lim, err := count32("limit", *limit)
		if err != nil {
			return err
		}
		fl, err := count32("facts", *facts)
		if err != nil {
			return err
		}
		if fl == 0 {
			if lim > math.MaxUint32/10 {
				return fmt.Errorf("-limit %d: %w", lim, ErrValue)
			}
			fl = 10 * lim
		}
		var lb []byte
		if _, known := b.l.State().KeyByID(pub.ID()); !known {
			if *label == "" {
				return fmt.Errorf("grant: a new subject needs -label")
			}
			lb = []byte(*label)
		}
		b.o.Kind = op.KindGrant
		b.o.Body.Grant = op.Grant{Subject: pub, Label: lb, Caps: c, NodeLimit: lim, DeviceLimit: lim,
			FactLimit: fl, Term: t, Guards: g}
		b.notice = func() { fmt.Fprintf(b.e.Out, "  era %s for %s\n", b.ref(), *subject) }
		return nil
	}, nil
}

func (b *builder) extend() (func() error, error) {
	target := b.fs.String("target", "", "era")
	term := b.fs.String("term", "", "new term")
	return func() error {
		r, err := b.e.eraRef(*target)
		if err != nil {
			return err
		}
		t, err := parseTime(*term, b.now())
		if err != nil {
			return err
		}
		b.o.Kind, b.o.Body.Extend = op.KindExtend, op.Extend{Era: r, Term: t}
		return nil
	}, nil
}

func (b *builder) revokeEra() (func() error, error) {
	target := b.fs.String("target", "", "era")
	return func() error {
		r, err := b.e.eraRef(*target)
		if err != nil {
			return err
		}
		b.o.Kind, b.o.Body.RevokeEra = op.KindRevokeEra, op.RevokeEra{Era: r}
		return nil
	}, nil
}

func (b *builder) revokeSubject() (func() error, error) {
	subject := b.fs.String("subject", "", "subject key name")
	return func() error {
		id, err := b.subjectOf(*subject)
		if err != nil {
			return err
		}
		b.o.Kind, b.o.Body.RevokeSubject = op.KindRevokeSubject, op.RevokeSubject{Subject: id}
		return nil
	}, nil
}

func (b *builder) rotate() (func() error, error) {
	key := b.fs.String("new", "", "new key name")
	return func() error {
		pub, err := b.e.public(*key)
		if err != nil {
			return err
		}
		b.o.Kind, b.o.Body.Rotate = op.KindRotate, op.Rotate{New: pub}
		return nil
	}, nil
}

func parseWireGuard(s string) ([op.WireGuardKeySize]byte, error) {
	var k [op.WireGuardKeySize]byte
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != len(k) {
		return k, fmt.Errorf("WireGuard key %q: want %d hex bytes: %w", s, len(k), ErrValue)
	}
	copy(k[:], raw)
	return k, nil
}

func (b *builder) enrollFlags() (*string, *string, *string) {
	return b.fs.String("node", "", "node key name or ALG:HEX"), b.fs.String("wg", "", "WireGuard public key, hex"),
		b.fs.String("name", "", "node name")
}

func (b *builder) enroll() (func() error, error) {
	node, wg, name := b.enrollFlags()
	area := b.fs.String("area", "", "area of a server node")
	personal := b.fs.Bool("personal", false, "a personal device of the author")
	tags := b.fs.String("tags", "", "tags")
	ipv4 := b.fs.String("ipv4", "", "IPv4 address")
	replace := b.fs.String("replace", "", "node to replace")
	transfer := b.fs.Bool("transfer", false, "transfer the name and address, signed by the old node")
	return func() error {
		pub, err := b.e.nodeKey(*node)
		if err != nil {
			return err
		}
		w, err := parseWireGuard(*wg)
		if err != nil {
			return err
		}
		ts, err := parsePaths(*tags)
		if err != nil {
			return err
		}
		en := op.Enroll{Node: pub, WireGuard: w, Name: []byte(*name), Tags: ts}
		switch {
		case *personal && *area == "":
			en.Owner = op.Owner{Personal: true, Subject: b.subject(b.o.Author)}
		case !*personal && *area != "":
			if en.Owner.Area, err = parsePath(*area); err != nil {
				return err
			}
		default:
			return fmt.Errorf("enroll: give exactly one of -area and -personal")
		}
		if *ipv4 != "" {
			if en.IPv4, err = parseIPv4(*ipv4); err != nil {
				return err
			}
			en.HasIPv4 = true
		}
		if *replace != "" {
			r, err := b.e.factRef(*replace)
			if err != nil {
				return err
			}
			en.HasReplace, en.Replace = true, op.Replace{Node: r, Transfer: *transfer}
			if *transfer {
				s := b.l.State()
				f, ok := s.FactByRef(r)
				if !ok || s.Fact(f).Kind != state.FactNode {
					return fmt.Errorf("enroll: %s is not a node", *replace)
				}
				b.replaced = s.Key(s.Node(f).Key).ID
			}
		}
		b.o.Kind, b.o.Body.Enroll = op.KindEnroll, en
		b.notice = func() { b.factNotice("node "+*name, ts.Len()) }
		return nil
	}, nil
}

func (b *builder) factNotice(what string, tags int) {
	fmt.Fprintf(b.e.Out, "  %s %s.0", what, b.ref())
	if tags > 0 {
		fmt.Fprintf(b.e.Out, ", tags %s.1..%d", b.ref(), tags)
	}
	fmt.Fprintln(b.e.Out)
}

func (b *builder) enrollInvite() (func() error, error) {
	invite := b.fs.String("invite", "", "invite key name")
	node, wg, name := b.enrollFlags()
	return func() error {
		id, err := b.e.id(*invite)
		if err != nil {
			return err
		}
		pub, err := b.e.nodeKey(*node)
		if err != nil {
			return err
		}
		w, err := parseWireGuard(*wg)
		if err != nil {
			return err
		}
		b.o.Author, b.o.Kind = id, op.KindEnroll
		b.o.Body.Enroll = op.Enroll{Node: pub, WireGuard: w, ByInvite: true, Name: []byte(*name)}
		b.notice = func() { b.factNotice("node "+*name, 0) }
		return nil
	}, nil
}

func (b *builder) invite() (func() error, error) {
	key := b.fs.String("key", "", "invite key name")
	owner := b.fs.String("owner", "", "area of the enrolled nodes")
	tags := b.fs.String("tags", "", "tags of the enrolled nodes")
	uses := b.fs.Uint("uses", 1, "enrollments")
	expires := b.fs.String("expires", "1d", "expiry")
	lifetime := b.fs.String("lifetime", "", "node lifetime")
	return func() error {
		pub, err := b.e.public(*key)
		if err != nil {
			return err
		}
		ow, err := parsePath(*owner)
		if err != nil {
			return err
		}
		ts, err := parsePaths(*tags)
		if err != nil {
			return err
		}
		exp, err := parseTime(*expires, b.now())
		if err != nil {
			return err
		}
		var lt uint64
		if *lifetime != "" {
			if lt, err = parseDuration(*lifetime); err != nil {
				return err
			}
		}
		n, err := count32("uses", *uses)
		if err != nil {
			return err
		}
		b.o.Kind = op.KindInvite
		b.o.Body.Invite = op.Invite{Key: pub, Tags: ts, Owner: ow, Enrollments: n, Expiry: exp, NodeLifetime: lt}
		b.notice = func() { b.factNotice("invite", 0) }
		return nil
	}, nil
}

func (b *builder) pool() (func() error, error) {
	key := b.fs.String("key", "", "pool key name")
	owner := b.fs.String("owner", "", "area of the pool")
	tags := b.fs.String("tags", "", "tags of the pool")
	members := b.fs.Uint("members", 1, "member limit")
	return func() error {
		pub, err := b.e.public(*key)
		if err != nil {
			return err
		}
		ow, err := parsePath(*owner)
		if err != nil {
			return err
		}
		ts, err := parsePaths(*tags)
		if err != nil {
			return err
		}
		n, err := count32("members", *members)
		if err != nil {
			return err
		}
		b.o.Kind, b.o.Body.Pool = op.KindPool, op.Pool{Key: pub, Tags: ts, Owner: ow, MemberLimit: n}
		b.notice = func() { b.factNotice("pool", ts.Len()) }
		return nil
	}, nil
}

func (b *builder) assert(f op.Fact) {
	b.o.Kind, b.o.Body.Assert = op.KindAssert, op.Assert{Fact: f}
	b.notice = func() { fmt.Fprintf(b.e.Out, "  fact %s.0\n", b.ref()) }
}

func (b *builder) tag() (func() error, error) {
	node := b.fs.String("node", "", "node")
	tag := b.fs.String("tag", "", "tag")
	return func() error {
		r, err := b.e.factRef(*node)
		if err != nil {
			return err
		}
		p, err := parsePath(*tag)
		if err != nil {
			return err
		}
		b.assert(op.Fact{Kind: op.FactTag, Node: r, Tag: p})
		return nil
	}, nil
}

func (b *builder) allow() (func() error, error) {
	from := b.fs.String("from", "", "source tag")
	to := b.fs.String("to", "", "destination tag")
	ports := b.fs.String("ports", "", "ports")
	prefixes := b.fs.String("prefixes", "", "prefixes behind a gateway")
	return func() error {
		src, err := b.parseTag(*from)
		if err != nil {
			return err
		}
		dst, err := b.parseTag(*to)
		if err != nil {
			return err
		}
		ps, err := parsePorts(*ports)
		if err != nil {
			return err
		}
		px, err := parsePrefixes(*prefixes)
		if err != nil {
			return err
		}
		b.assert(op.Fact{Kind: op.FactAllow, Source: src, Destination: dst, Ports: ps, Prefixes: px})
		return nil
	}, nil
}

func (b *builder) route() (func() error, error) {
	node := b.fs.String("node", "", "gateway node")
	prefixes := b.fs.String("prefixes", "", "routed prefixes")
	return func() error {
		r, err := b.e.factRef(*node)
		if err != nil {
			return err
		}
		px, err := parsePrefixes(*prefixes)
		if err != nil {
			return err
		}
		b.assert(op.Fact{Kind: op.FactRoute, Node: r, Prefixes: px})
		return nil
	}, nil
}

func (b *builder) retract() (func() error, error) {
	facts := b.fs.String("facts", "", "facts")
	return func() error {
		rs, err := b.e.factRefs(*facts)
		if err != nil {
			return err
		}
		b.o.Kind, b.o.Body.Retract = op.KindRetract, op.Retract{Facts: rs}
		return nil
	}, nil
}

func (b *builder) retire() (func() error, error) {
	node := b.fs.String("node", "", "node")
	pool := b.fs.String("pool", "", "pool: its key name, key id or reference")
	return func() error {
		if (*node == "") == (*pool == "") {
			return fmt.Errorf("retire: give exactly one of -node and -pool")
		}
		var r op.FactRef
		var err error
		if *pool != "" {
			r, err = b.poolRef(*pool)
		} else {
			r, err = b.e.factRef(*node)
		}
		if err != nil {
			return err
		}
		b.o.Kind, b.o.Body.Retire = op.KindRetire, op.Retire{Node: r}
		return nil
	}, nil
}

func (b *builder) poolRef(s string) (op.FactRef, error) {
	st := b.l.State()
	if strings.Contains(s, ":") {
		r, err := b.e.factRef(s)
		if err != nil {
			return r, err
		}
		if f, ok := st.FactByRef(r); !ok || st.Fact(f).Kind != state.FactPool {
			return r, fmt.Errorf("retire: %s is not a pool", s)
		}
		return r, nil
	}
	id, err := b.e.id(s)
	if err != nil {
		return op.FactRef{}, err
	}
	k, ok := st.KeyByID(id)
	if !ok || st.Key(k).Role != state.RolePool {
		return op.FactRef{}, fmt.Errorf("retire: %s is not a pool key", s)
	}
	fact := st.Fact(state.FID(st.Key(k).Owner))
	return op.FactRef{Author: b.e.keyID(st, fact.RefAuthor), Counter: fact.RefCounter, Index: fact.RefIndex}, nil
}

func (b *builder) adopt() (func() error, error) {
	eras := b.fs.String("eras", "", "orphan eras")
	facts := b.fs.String("facts", "", "orphan facts")
	return func() error {
		er, err := b.e.eraRefs(*eras)
		if err != nil {
			return err
		}
		fr, err := b.e.factRefs(*facts)
		if err != nil {
			return err
		}
		if err := b.showOrphans(er, fr); err != nil {
			return err
		}
		b.o.Kind, b.o.Body.Adopt = op.KindAdopt, op.Adopt{Eras: er, Facts: fr}
		return nil
	}, nil
}

func (b *builder) showOrphans(eras op.EraRefs, facts op.FactRefs) error {
	revokes, err := b.e.queuedRevokes(b.l)
	if err != nil {
		return err
	}
	orphans := b.l.OrphansAfter(revokes)
	if len(revokes) > 0 {
		fmt.Fprintf(b.e.Out, "orphans as after the %d revokes ready in the queue\n", len(revokes))
	}
	find := func(era bool, author op.KeyID, counter uint64, index uint32) *ledger.Orphan {
		for i := range orphans {
			o := &orphans[i]
			if o.Era == era && o.Author == author && o.Counter == counter && (era || o.Index == index) {
				return o
			}
		}
		return nil
	}
	show := func(what string, o *ledger.Orphan) {
		intro := "unknown"
		if o.Known {
			intro = fmt.Sprintf("%s (block %d)", stamp(o.Introduced.Time), o.Introduced.Height)
		}
		fmt.Fprintf(b.e.Out, "adopt %s by %s (%s): introduced %s, orphan since %s, removed at %s\n",
			what, b.e.refString(o.Author, o.Counter), string(o.Subject), intro, stamp(o.OrphanAt), stamp(o.RemovedAt))
		if b.e.recent(o) {
			fmt.Fprintf(b.e.Out, "  issued less than %s before its author's subject was revoked: check whom and when it was issued\n",
				time.Duration(b.e.Config.RecentIssue)*time.Second)
		}
		if !o.Era && o.Kind == state.FactNode {
			fmt.Fprintf(b.e.Out, "  node key %x: match the node by its key and enrollment time, not by its name\n", o.Node[:8])
		}
	}
	for c := eras.Cursor(); c.Next(); {
		r := c.EraRef()
		o := find(true, r.Author, r.Counter, 0)
		if o == nil {
			return fmt.Errorf("adopt: era %s is not an orphan now", b.e.refString(r.Author, r.Counter))
		}
		show("era", o)
	}
	for c := facts.Cursor(); c.Next(); {
		r := c.FactRef()
		o := find(false, r.Author, r.Counter, r.Index)
		if o == nil {
			return fmt.Errorf("adopt: fact %s.%d is not an orphan now", b.e.refString(r.Author, r.Counter), r.Index)
		}
		show(fmt.Sprintf("%s .%d", kindName(o.Kind), r.Index), o)
	}
	return nil
}

func kindName(k state.FactKind) string {
	switch k {
	case state.FactNode:
		return "node"
	case state.FactTag:
		return "tag"
	case state.FactAllow:
		return "allow"
	case state.FactRoute:
		return "route"
	case state.FactPool:
		return "pool"
	}
	return "invite"
}

func stamp(t uint64) string {
	return fmt.Sprintf("%s (@%d)", time.Unix(int64(t), 0).UTC().Format(time.RFC3339), t)
}

func (b *builder) anchorSet() (func() error, error) {
	add := b.fs.String("add", "", "anchors to add, FRESHNESS-KEY@VALIDATOR-HEX")
	remove := b.fs.String("remove", "", "validator keys to remove, hex")
	return func() error {
		var as []op.Anchor
		for _, item := range split(*add) {
			name, v, ok := strings.Cut(item, "@")
			if !ok {
				return fmt.Errorf("anchor %q: want NAME@VALIDATOR: %w", item, ErrValue)
			}
			p, err := b.e.public(name)
			if err != nil {
				return err
			}
			key, err := validator(v)
			if err != nil {
				return err
			}
			as = append(as, op.Anchor{Validator: key, Freshness: p})
		}
		var vs []op.ValidatorKey
		for _, item := range split(*remove) {
			key, err := validator(item)
			if err != nil {
				return err
			}
			vs = append(vs, key)
		}
		added, err := op.NewAnchors(as...)
		if err != nil {
			return err
		}
		removed, err := op.NewValidators(vs...)
		if err != nil {
			return err
		}
		b.o.Kind, b.o.Body.AnchorSet = op.KindAnchorSet, op.AnchorSet{Remove: removed, Add: added}
		return nil
	}, nil
}

func validator(s string) (op.ValidatorKey, error) {
	var v op.ValidatorKey
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != len(v) {
		return v, fmt.Errorf("validator key %q: want %d hex bytes: %w", s, len(v), ErrValue)
	}
	copy(v[:], raw)
	return v, nil
}

func (b *builder) rootKeys() (func() error, error) {
	keys := b.fs.String("keys", "", "new root key names, in order")
	threshold := b.fs.Uint("threshold", 0, "new threshold")
	return func() error {
		var ks []op.PubKey
		for _, name := range split(*keys) {
			p, err := b.e.public(name)
			if err != nil {
				return err
			}
			ks = append(ks, p)
		}
		if *threshold == 0 || *threshold > 255 {
			return fmt.Errorf("root-keys: threshold %d: %w", *threshold, ErrValue)
		}
		list, err := op.NewPubKeys(ks...)
		if err != nil {
			return err
		}
		b.o.Kind, b.o.Body.RootKeys = op.KindRootKeys, op.RootKeys{Keys: list, Threshold: uint8(*threshold)}
		return nil
	}, nil
}
