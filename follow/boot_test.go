package follow

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/snapshot"
	"github.com/crn4/writ/state"
)

type entrySource []snapshot.Entry

func (e entrySource) Ops(yield func(snapshot.Entry) bool) error {
	for _, x := range e {
		if !yield(x) {
			return nil
		}
	}
	return nil
}

func (c *testChain) snapshotAt(h int64, at uint64) []byte {
	c.t.Helper()
	l := c.ledger()
	l.Implements(fold.Rules + 1)
	var src entrySource
	for i := int64(1); i <= h; i++ {
		t := uint64(c.headers[i].Time.Unix())
		if err := l.ApplyAt(uint64(i), c.txs[i], t); err != nil {
			c.t.Fatal(err)
		}
		for _, tx := range c.txs[i] {
			src = append(src, snapshot.Entry{Height: uint64(i), Time: t, Tx: tx})
		}
	}
	if at == 0 {
		at = l.Time()
	}
	prev, err := snapshot.AnchorsOf(l.State(), c.after[h-1])
	if err != nil {
		c.t.Fatal(err)
	}
	canon, err := genesis.Marshal(&c.g)
	if err != nil {
		c.t.Fatal(err)
	}
	p := snapshot.DefaultParams()
	var b snapshot.Builder
	f, err := b.Build(&snapshot.Input{State: l.State(), Height: uint64(h), Time: at, AnchorsPrev: prev, Genesis: canon, Source: src}, &p)
	if err != nil {
		c.t.Fatal(err)
	}
	return f.Append(nil)
}

func (c *testChain) fork(h int64) *testChain {
	c.t.Helper()
	f := &testChain{t: c.t, root: c.root, g: c.g, privs: c.privs}
	f.ref = f.ledger()
	f.headers, f.commits, f.txs = make([]types.Header, 1), make([]*types.Commit, 1), make([][][]byte, 1)
	f.after = [][]state.Anchor{slices.Clone(f.ref.State().Control().Anchors)}
	for i := int64(1); i <= h; i++ {
		f.counter += uint64(len(c.txs[i]))
		f.nextTime(c.headers[i].Time, c.txs[i]...)
	}
	return f
}

func TestBootFromSnapshot(t *testing.T) {
	c := busyChain(t)
	at := int64(0)
	for h := int64(1); h <= c.top; h++ {
		if len(c.after[h]) != len(c.after[h-1]) {
			at = h
		}
	}
	c.quiet(2)
	s := &snapSource{source: &source{c: c}, file: c.snapshotAt(at, 0), height: uint64(at), piece: 512}
	b, dir := c.boot(t, c.trust(c.top), s)
	s.marker = b.marker()
	h, err := b.Run(ctx)
	if err != nil || h != uint64(at) {
		t.Fatalf("boot: %d %v", h, err)
	}
	if s.pieces < 2 || s.marked != 0 || s.checked == 0 {
		t.Fatalf("%d pieces, %d with the marker; %d header pages with it", s.pieces, s.marked, s.checked)
	}
	l := opened(t, dir)
	c.same(t, l)
	absent(t, b.staging(), b.marker())
	if again, err := b.Run(ctx); !errors.Is(err, ledger.ErrExists) || again != 0 {
		t.Fatalf("a second boot over a ledger: %d %v", again, err)
	}
	c.same(t, opened(t, dir))
}

func TestBootRefuses(t *testing.T) {
	c := busyChain(t)
	at := c.top - 8
	honest := c.snapshotAt(at, 0)
	c.quiet(2)
	root := c.trust(c.top)
	fork := c.fork(at - 3)
	fork.next(fork.grant())
	fork.quiet(int(c.top - fork.top))
	forged := fork.snapshotAt(at, 0)
	early := c.snapshotAt(at, uint64(c.headers[at].Time.Unix())-1)
	for _, tc := range []struct {
		name string
		src  *snapSource
		max  uint64
		want error
	}{
		{"no snapshot", &snapSource{source: &source{c: c}}, 0, ErrNoSnapshot},
		{"only at the trusted block", &snapSource{source: &source{c: c}, file: c.snapshotAt(c.top, 0), height: uint64(c.top), piece: 1 << 20}, 0, ErrNoSnapshot},
		{"another height in a later piece", &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 512, change: func(n int, p *Piece) error {
			if n == 2 {
				p.Height--
			}
			return nil
		}}, 0, ErrSource},
		{"another size in a later piece", &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 512, change: func(n int, p *Piece) error {
			if n == 2 {
				p.Size++
			}
			return nil
		}}, 0, ErrSource},
		{"a piece past the size", &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 512, change: func(n int, p *Piece) error {
			if n == 2 {
				p.Data = append(slices.Clone(p.Data), make([]byte, len(honest))...)
			}
			return nil
		}}, 0, ErrSource},
		{"removed during the download", &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 512, change: func(n int, p *Piece) error {
			if n == 2 {
				return ErrSnapshotGone
			}
			return nil
		}}, 0, ErrSnapshotGone},
		{"a short AppHash after H", &snapSource{source: &source{c: c, edit: func(p *cmtPage) {
			for i := range p.Blocks {
				if p.Blocks[i].Header.Height == at+1 {
					p.Blocks[i].Header.AppHash = p.Blocks[i].Header.AppHash[:16]
				}
			}
		}}, file: honest, height: uint64(at), piece: 1 << 20}, 0, ErrSnapshotHead},
		{"above the size cap", &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}, uint64(len(honest) - 1), ErrLarge},
		{"named as another height", &snapSource{source: &source{c: c}, file: honest, height: uint64(at - 1), piece: 1 << 20}, 0, snapshot.ErrHeader},
		{"another history signed by the anchors", &snapSource{source: &source{c: fork}, file: forged, height: uint64(at), piece: 1 << 20}, 0, ErrRoot},
		{"the honest file from a forked source", &snapSource{source: &source{c: fork}, file: honest, height: uint64(at), piece: 1 << 20}, 0, snapshot.ErrHeader},
		{"a time of H not the header's", &snapSource{source: &source{c: c, edit: func(p *cmtPage) {
			for i := range p.Blocks {
				if p.Blocks[i].Header.Height == at {
					p.Blocks[i].Header.Time = p.Blocks[i].Header.Time.Add(-time.Second)
				}
			}
		}}, file: early, height: uint64(at), piece: 1 << 20}, 0, ErrSnapshotHead},
		{"an unsigned header after H", &snapSource{source: &source{c: c, edit: func(p *cmtPage) {
			for i := range p.Blocks {
				if p.Blocks[i].Header.Height == at+1 {
					p.Blocks[i].Commit = c.commits[at+2]
				}
			}
		}}, file: honest, height: uint64(at), piece: 1 << 20}, 0, ErrSnapshotHead},
		{"a broken source", &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20, err: errors.New("down")}, 0, nil},
	} {
		b, dir := c.boot(t, root, tc.src)
		if tc.max > 0 {
			b.Max = tc.max
		}
		h, err := b.Run(ctx)
		if err == nil || tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%s: %d %v", tc.name, h, err)
		}
		absent(t, dir, b.staging(), b.marker())
	}
}

func TestBootAfterACrashReplays(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	s := &snapSource{source: &source{c: c}, file: c.snapshotAt(at, 0), height: uint64(at), piece: 1 << 20}
	b, dir := c.boot(t, c.trust(c.top), s)
	if err := os.WriteFile(b.marker(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(b.staging(), "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	stopped, stop := context.WithCancel(ctx)
	stop()
	if _, err := b.Run(stopped); !errors.Is(err, context.Canceled) {
		t.Fatalf("a stopped start after a crash: %v", err)
	}
	if _, err := os.Lstat(b.marker()); err != nil {
		t.Fatalf("a stopped start removed the record of a crash: %v", err)
	}
	if _, err := b.Run(ctx); !errors.Is(err, ErrTried) || s.pieces != 0 {
		t.Fatalf("after a crash in a check: %v, %d pieces", err, s.pieces)
	}
	absent(t, dir, b.staging(), b.marker())
	if h, err := b.Run(ctx); err != nil || h != uint64(at) {
		t.Fatalf("the next start: %d %v", h, err)
	}
}

type snapSource struct {
	*source
	file    []byte
	height  uint64
	piece   int
	pieces  int
	err     error
	lie     bool
	marker  string
	marked  int
	panics  bool
	checked int
	taken   string
	pageErr error
	change  func(n int, p *Piece) error
}

func (s *snapSource) Piece(_ context.Context, below, height, off uint64) (Piece, error) {
	s.pieces++
	if _, err := os.Lstat(s.marker); err == nil {
		s.marked++
	}
	if s.err != nil {
		return Piece{}, s.err
	}
	switch {
	case s.file == nil, height == 0 && s.height >= below && !s.lie:
		return Piece{}, ErrNoSnapshot
	case height != 0 && height != s.height:
		return Piece{}, ErrSnapshotGone
	case off >= uint64(len(s.file)):
		return Piece{}, ErrSource
	}
	end := min(off+uint64(s.piece), uint64(len(s.file)))
	p := Piece{Height: s.height, Size: uint64(len(s.file)), Data: s.file[off:end]}
	if s.change != nil {
		if err := s.change(s.pieces, &p); err != nil {
			return Piece{}, err
		}
	}
	return p, nil
}

func (s *snapSource) Through(ctx context.Context, from, to int64) (Page, error) {
	if s.pageErr != nil {
		return Page{}, s.pageErr
	}
	if _, err := os.Lstat(s.marker); err == nil {
		s.checked++
		if s.panics {
			panic("a header that crashes the client")
		}
		if s.taken != "" {
			if err := os.MkdirAll(s.taken, 0o700); err != nil {
				return Page{}, err
			}
		}
	}
	return s.source.Through(ctx, from, to)
}

func (c *testChain) boot(t *testing.T, root Trust, sources ...SnapshotSource) (*Boot, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "ledger")
	return &Boot{Dir: dir, Genesis: &c.g, Root: root, Sources: sources, Now: c.now, Trust: trust, Drift: drift, Max: 64 << 20, Threads: 2, Term: func(int) time.Duration { return time.Hour }}, dir
}

func opened(t *testing.T, dir string) *ledger.Ledger {
	t.Helper()
	l, err := ledger.Open(dir, fold.Ed25519P256{})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func absent(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s is there: %v", p, err)
		}
	}
}

func TestBootRefusesASnapshotAtTheRoot(t *testing.T) {
	c := busyChain(t)
	c.quiet(4)
	root := c.top - 2
	fork := c.fork(root - 4)
	fork.next(fork.grant())
	fork.quiet(int(c.top - fork.top))
	s := &snapSource{source: &source{c: fork}, file: fork.snapshotAt(root, 0), height: uint64(root), piece: 1 << 20, lie: true}
	b, dir := c.boot(t, c.trust(root), s)
	if _, err := b.Run(ctx); !errors.Is(err, ErrSource) {
		t.Fatalf("a snapshot at the trusted block: %v", err)
	}
	absent(t, dir, b.staging(), b.marker())
}

func TestBootAfterAPanicReplays(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	s := &snapSource{source: &source{c: c}, file: c.snapshotAt(at, 0), height: uint64(at), piece: 1 << 20, panics: true}
	b, dir := c.boot(t, c.trust(c.top), s)
	s.marker = b.marker()
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("no panic")
			}
		}()
		b.Run(ctx)
	}()
	if _, err := os.Lstat(b.marker()); err != nil {
		t.Fatalf("the marker did not outlive a panic: %v", err)
	}
	s.panics = false
	if _, err := b.Run(ctx); !errors.Is(err, ErrTried) || s.pieces != 1 {
		t.Fatalf("the start after a panic: %v, %d pieces", err, s.pieces)
	}
	absent(t, dir, b.staging(), b.marker())
}

func pieceBody(h, size uint64, data []byte) []byte {
	b := codec.AppendArray(nil, 3)
	b = codec.AppendUint(codec.AppendUint(b, h), size)
	return codec.AppendBytes(b, data)
}

func TestHTTPPiece(t *testing.T) {
	var status int
	var body []byte
	var asked []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked, _ = io.ReadAll(r.Body)
		if r.URL.Path != "/snapshot" {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		w.WriteHeader(status)
		w.Write(body)
	}))
	defer srv.Close()
	hb, err := NewHTTPBlocks(srv.URL, srv.Client(), time.Second, 64)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		status int
		body   []byte
		want   error
	}{
		{"a piece", http.StatusOK, pieceBody(7, 10, []byte("abc")), nil},
		{"no snapshot", http.StatusNotFound, nil, ErrNoSnapshot},
		{"removed", http.StatusGone, nil, ErrSnapshotGone},
		{"busy", http.StatusTooManyRequests, nil, nil},
		{"too long", http.StatusOK, pieceBody(7, 100, make([]byte, 64)), ErrTooLong},
		{"height 0", http.StatusOK, pieceBody(0, 10, []byte("abc")), ErrAnswer},
		{"size 0", http.StatusOK, pieceBody(7, 0, []byte("abc")), ErrAnswer},
		{"no data", http.StatusOK, pieceBody(7, 10, nil), ErrAnswer},
		{"data past the size", http.StatusOK, pieceBody(7, 2, []byte("abc")), ErrAnswer},
		{"trailing bytes", http.StatusOK, append(pieceBody(7, 10, []byte("abc")), 0), ErrAnswer},
	} {
		status, body = c.status, c.body
		p, err := hb.Piece(ctx, 9, 0, 0)
		switch {
		case c.name == "a piece":
			if err != nil || p.Height != 7 || p.Size != 10 || string(p.Data) != "abc" {
				t.Fatalf("%s: %+v %v", c.name, p, err)
			}
		case c.want == nil:
			if err == nil {
				t.Fatalf("%s: accepted", c.name)
			}
		case !errors.Is(err, c.want):
			t.Fatalf("%s: %v", c.name, err)
		}
	}
	status, body = http.StatusOK, pieceBody(7, 10, []byte("abc"))
	if _, err := hb.Piece(ctx, 9, 7, 3); err != nil {
		t.Fatal(err)
	}
	q := codec.NewDecoder(asked)
	if err := q.ArrayOf(3); err != nil {
		t.Fatal(err)
	}
	var got [3]uint64
	for i := range got {
		got[i], _ = q.Uint()
	}
	if got != [3]uint64{9, 7, 3} || q.Done() != nil {
		t.Fatalf("the query: %v", got)
	}
}

func FuzzDecodePiece(f *testing.F) {
	f.Add(pieceBody(7, 10, []byte("abc")))
	f.Add(pieceBody(1<<62, 1<<62, []byte{1}))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := DecodePiece(b)
		if err != nil {
			return
		}
		if p.Height == 0 || p.Size == 0 || len(p.Data) == 0 || uint64(len(p.Data)) > p.Size || !bytes.Equal(pieceBody(p.Height, p.Size, p.Data), b) {
			t.Fatalf("%x decoded as %d %d %d bytes", b, p.Height, p.Size, len(p.Data))
		}
	})
}

func TestBootTriesTheNextSource(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	afterDown := 0
	for range 64 {
		down := &snapSource{source: &source{c: c}, file: file, height: uint64(at), piece: 1 << 20, err: errors.New("down")}
		up := &snapSource{source: &source{c: c}, file: file, height: uint64(at), piece: 1 << 20}
		b, _ := c.boot(t, c.trust(c.top), down, up)
		b.Dir = filepath.Join(t.TempDir(), "missing", "ledger")
		if h, err := b.Run(ctx); err != nil || h != uint64(at) || down.pieces > 1 || up.pieces != 1 {
			t.Fatalf("boot: %d %v, pieces %d %d", h, err, down.pieces, up.pieces)
		}
		afterDown += down.pieces
		c.same(t, opened(t, b.Dir))
		if afterDown > 0 {
			break
		}
	}
	if afterDown == 0 {
		t.Fatal("the source that is down was never asked first")
	}
}

func TestBootRefusesAnotherNextSet(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	other := set(c.after[0])
	s := &snapSource{source: &source{c: c, edit: func(p *cmtPage) {
		for i := range p.Blocks {
			if h := &p.Blocks[i].Header; h.Height == at+1 {
				h.NextValidatorsHash = other.Hash()
				p.Blocks[i].Commit = c.sign(h, set(c.after[at-1]))
			}
		}
	}}, file: c.snapshotAt(at, 0), height: uint64(at), piece: 1 << 20}
	b, dir := c.boot(t, c.trust(c.top), s)
	if _, err := b.Run(ctx); !errors.Is(err, ErrSnapshotHead) {
		t.Fatalf("a header after H naming another next set: %v", err)
	}
	absent(t, dir, b.staging(), b.marker())
}

type firstAsked struct {
	name  int
	order *[]int
}

var errDown = &url.Error{Op: "Post", URL: "https://127.0.0.1:1/snapshot", Err: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}}

func (f *firstAsked) Through(context.Context, int64, int64) (Page, error) {
	*f.order = append(*f.order, f.name)
	return Page{}, errDown
}

func (f *firstAsked) Piece(context.Context, uint64, uint64, uint64) (Piece, error) {
	*f.order = append(*f.order, f.name)
	return Piece{}, errDown
}

func TestBootShufflesSources(t *testing.T) {
	c := busyChain(t)
	c.quiet(4)
	firsts := [2]int{}
	for range 64 {
		var order []int
		b, _ := c.boot(t, c.trust(c.top-2), &firstAsked{0, &order}, &firstAsked{1, &order})
		if _, err := b.Run(context.Background()); err == nil || len(order) != 2 || order[0] == order[1] {
			t.Fatalf("a boot from sources that are down: %v %v", order, err)
		}
		firsts[order[0]]++
	}
	if firsts[0] == 0 || firsts[1] == 0 {
		t.Fatalf("the first source asked: %v", firsts)
	}
}

func TestClearPartial(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ledger")
	if cleared, err := ClearPartial(dir); cleared || err != nil {
		t.Fatalf("no ledger: %v %v", cleared, err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ledger.GenesisFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if cleared, err := ClearPartial(dir); cleared || err != nil {
		t.Fatalf("a ledger with a genesis: %v %v", cleared, err)
	}
	if err := os.Remove(filepath.Join(dir, ledger.GenesisFile)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{ledger.BlocksFile, ledger.GenesisFile + ".tmp"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if cleared, err := ClearPartial(dir); !cleared || err != nil {
		t.Fatalf("a ledger without a genesis: %v %v", cleared, err)
	}
	absent(t, dir)
	if err := os.WriteFile(dir, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cleared, err := ClearPartial(dir); cleared || err == nil {
		t.Fatalf("a file in place of the ledger: %v %v", cleared, err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatal(err)
	}
}

func TestBootRetries(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	busy := errors.New("snapstart: snapshot: 429 Too Many Requests")
	failing := func(n int, err error) *snapSource {
		return &snapSource{source: &source{c: c}, file: file, height: uint64(at), piece: 1 << 20, change: func(i int, _ *Piece) error {
			if i <= n {
				return err
			}
			return nil
		}}
	}
	for _, tc := range []struct {
		name   string
		src    *snapSource
		pause  time.Duration
		height uint64
		want   error
		pieces int
	}{
		{"busy twice, then served", failing(2, busy), time.Millisecond, uint64(at), nil, 3},
		{"busy without a pause", failing(2, busy), 0, 0, busy, 1},
		{"gone, then served", failing(1, ErrSnapshotGone), time.Millisecond, uint64(at), nil, 2},
		{"no snapshot ends the retries", &snapSource{source: &source{c: c}}, time.Millisecond, 0, ErrNoSnapshot, 1},
		{"too large ends the retries", &snapSource{source: &source{c: c}, file: file, height: uint64(at), piece: 1 << 20, err: nil}, time.Millisecond, 0, ErrLarge, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, dir := c.boot(t, c.trust(c.top), tc.src)
			b.Pause, b.Longest = tc.pause, 4*time.Millisecond
			if tc.want == ErrLarge {
				b.Max = uint64(len(file) - 1)
			}
			bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			h, err := b.Run(bounded)
			if h != tc.height || tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) || tc.src.pieces != tc.pieces {
				t.Fatalf("got %d %v after %d pieces, want %d %v after %d", h, err, tc.src.pieces, tc.height, tc.want, tc.pieces)
			}
			if tc.want == nil {
				c.same(t, opened(t, dir))
			}
			absent(t, b.staging(), b.marker())
		})
	}
}

func TestBootRetryStops(t *testing.T) {
	c := busyChain(t)
	c.quiet(4)
	var order []int
	b, dir := c.boot(t, c.trust(c.top-2), &firstAsked{0, &order}, &firstAsked{1, &order})
	b.Pause, b.Longest = time.Hour, time.Hour
	waiting := make(chan struct{})
	b.Failed = func(int, error) { close(waiting) }
	stop, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		_, err := b.Run(stop)
		done <- err
	}()
	select {
	case <-waiting:
	case err := <-done:
		t.Fatalf("no pause before the end: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("no round failed")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("a retry stopped in its pause: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the pause did not end with the context")
	}
	if len(order) != 2 {
		t.Fatalf("asked %d times", len(order))
	}
	absent(t, dir, b.staging(), b.marker())
}

func TestBootRetryKeepsNoMarkerInItsPause(t *testing.T) {
	c := busyChain(t)
	c.quiet(4)
	var order []int
	b, _ := c.boot(t, c.trust(c.top-2), &firstAsked{0, &order})
	b.Pause, b.Longest = time.Millisecond, time.Millisecond
	rounds := 0
	stop, cancel := context.WithCancel(ctx)
	defer cancel()
	b.Failed = func(int, error) {
		if _, err := os.Lstat(b.marker()); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the record of an attempt is there in a pause: %v", err)
		}
		if rounds++; rounds == 3 {
			cancel()
		}
	}
	if _, err := b.Run(stop); !errors.Is(err, context.Canceled) {
		t.Fatalf("retries: %v", err)
	}
}

func TestBootRetryRound(t *testing.T) {
	c := busyChain(t)
	c.quiet(4)
	slow := &slowSource{}
	b, _ := c.boot(t, c.trust(c.top-2), slow)
	b.Round, b.Pause, b.Longest = 20*time.Millisecond, time.Millisecond, time.Millisecond
	stop, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if _, err := b.Run(stop); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("slow source: %v", err)
	}
	if len(slow.budgets) < 6 {
		t.Fatalf("a round did not end at its time: asked %d times", len(slow.budgets))
	}
	want := []time.Duration{20, 40, 80, 160, 160}
	for i, w := range want {
		w *= time.Millisecond
		if got := slow.budgets[i]; got > w || got < w/2 {
			t.Fatalf("round %d had %v, want about %v: %v", i, got, w, slow.budgets)
		}
	}
}

type slowSource struct{ budgets []time.Duration }

func (s *slowSource) Through(context.Context, int64, int64) (Page, error) {
	return Page{}, errors.New("down")
}

func (s *slowSource) Piece(ctx context.Context, _, _, _ uint64) (Piece, error) {
	d, _ := ctx.Deadline()
	s.budgets = append(s.budgets, time.Until(d))
	<-ctx.Done()
	return Piece{}, ctx.Err()
}

func TestJitter(t *testing.T) {
	for _, c := range []struct {
		pause, longest time.Duration
		n              int
		lo, hi         time.Duration
	}{
		{time.Second, 30 * time.Second, 0, 500 * time.Millisecond, time.Second},
		{time.Second, 30 * time.Second, 3, 4 * time.Second, 8 * time.Second},
		{time.Second, 30 * time.Second, 10, 15 * time.Second, 30 * time.Second},
		{time.Second, 30 * time.Second, 1 << 30, 15 * time.Second, 30 * time.Second},
		{time.Second, 0, 5, 500 * time.Millisecond, time.Second},
	} {
		for range 100 {
			if d := jitter(c.pause, c.longest, c.n); d < c.lo || d > c.hi {
				t.Fatalf("%v %v %d: %v", c.pause, c.longest, c.n, d)
			}
		}
	}
}

func TestBootInstallFailureEndsTheRetries(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	s := &snapSource{source: &source{c: c}, file: file, height: uint64(at), piece: 1 << 20}
	busy := &snapSource{source: &source{c: c}, file: file, height: uint64(at), piece: 1 << 20, err: errors.New("snapstart: snapshot: 429 Too Many Requests")}
	b, dir := c.boot(t, c.trust(c.top), busy, s)
	s.marker, s.taken = b.marker(), dir
	b.Pause, b.Longest = time.Hour, time.Hour
	bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if _, err := b.Run(bounded); !errors.Is(err, ErrInstall) || bounded.Err() != nil {
		t.Fatalf("a ledger put in place by someone else: %v", err)
	}
	absent(t, b.marker())
}

func TestBootRoundVerdict(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	none := func() SnapshotSource { return &snapSource{source: &source{c: c}} }
	failing := func(err error) SnapshotSource {
		return &snapSource{source: &source{c: c}, file: file, height: uint64(at), piece: 1 << 20, err: err}
	}
	down := func() SnapshotSource { return failing(errDown) }
	busy := func() SnapshotSource { return failing(errors.New("snapstart: snapshot: 429 Too Many Requests")) }
	for _, tc := range []struct {
		name    string
		sources []SnapshotSource
		final   bool
	}{
		{"every anchor without a snapshot", []SnapshotSource{none(), none()}, true},
		{"one without a snapshot, one down", []SnapshotSource{none(), down()}, true},
		{"one without a snapshot, one busy", []SnapshotSource{none(), busy()}, false},
		{"every anchor down", []SnapshotSource{down(), down()}, false},
		{"one busy, one down", []SnapshotSource{busy(), down()}, false},
		{"a snapshot that does not check", []SnapshotSource{&snapSource{source: &source{c: c}, file: file, height: uint64(at - 1), piece: 1 << 20}}, true},
		{"one without a snapshot, one cut off", []SnapshotSource{none(), failing(io.ErrUnexpectedEOF)}, false},
		{"one without a snapshot, one busy on its headers", []SnapshotSource{none(), &snapSource{source: &source{c: c}, file: file, height: uint64(at), piece: 1 << 20,
			pageErr: errors.New("snapstart: blocks: 429 Too Many Requests")}}, false},
		{"one without a snapshot, one behind the trusted block", []SnapshotSource{none(), failing(ErrPending)}, false},
		{"one without a snapshot, one at the trusted block", []SnapshotSource{none(), &snapSource{source: &source{c: c}, file: file, height: uint64(c.top), piece: 1 << 20, lie: true}}, true},
		{"one without a snapshot, one too long", []SnapshotSource{none(), failing(ErrTooLong)}, true},
		{"one without a snapshot, one that does not decode", []SnapshotSource{none(), failing(ErrAnswer)}, true},
		{"one without a snapshot, one whose blocks do not verify", []SnapshotSource{none(), failing(errors.Join(ErrPending, ErrSource))}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, dir := c.boot(t, c.trust(c.top), tc.sources...)
			b.Pause, b.Longest = time.Hour, time.Hour
			bounded, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			_, err := b.Run(bounded)
			if final := bounded.Err() == nil; final != tc.final || err == nil {
				t.Fatalf("final %v, want %v: %v", final, tc.final, err)
			}
			absent(t, dir, b.staging(), b.marker())
		})
	}
}

func TestBootLocalFailureEndsTheRetries(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	for _, tc := range []struct {
		name  string
		block func(b *Boot) error
	}{
		{"the record of the attempt", func(b *Boot) error { return os.MkdirAll(filepath.Join(b.marker(), "x"), 0o700) }},
		{"the new ledger", func(b *Boot) error { return os.WriteFile(b.staging(), nil, 0o600) }},
		{"the new ledger, opened", func(*Boot) error {
			openLedger = func(string, fold.Verifier) (*ledger.Ledger, error) { return nil, errors.New("too many open files") }
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() { openLedger = ledger.Open }()
			s := &snapSource{source: &source{c: c}, file: file, height: uint64(at), piece: 1 << 20}
			busy := &snapSource{source: &source{c: c}, file: file, height: uint64(at), piece: 1 << 20, err: errors.New("snapstart: snapshot: 429 Too Many Requests")}
			b, _ := c.boot(t, c.trust(c.top), busy, s)
			s.change = func(int, *Piece) error { return tc.block(b) }
			b.Pause, b.Longest = time.Hour, time.Hour
			bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			if _, err := b.Run(bounded); !errors.Is(err, ErrInstall) || bounded.Err() != nil {
				t.Fatalf("%s cannot be written: %v", tc.name, err)
			}
		})
	}
}
