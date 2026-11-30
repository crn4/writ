package anchor

import (
	"errors"
	"io"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/crn4/writ/op"
)

var (
	ErrIntroduce     = errors.New("anchor: an introduction is an AnchorSet that adds anchors, each with an endpoint")
	ErrIntroductions = errors.New("anchor: too many pending introductions")
)

type introduction struct {
	id    [32]byte
	until uint64
	peers allowlist
}

type introductions struct {
	mu   sync.Mutex
	list atomic.Pointer[[]introduction]
}

func (in *introductions) admits(now time.Time, ok func(*allowlist) bool) bool {
	l := in.list.Load()
	if l == nil {
		return false
	}
	t := now.Unix()
	for i := range *l {
		if t <= int64((*l)[i].until) && ok(&(*l)[i].peers) {
			return true
		}
	}
	return false
}

func (in *introductions) ends(now time.Time) *allowlist {
	l := in.list.Load()
	if l == nil {
		return nil
	}
	t := now.Unix()
	out := &allowlist{}
	for i := range *l {
		if t > int64((*l)[i].until) {
			continue
		}
		for _, e := range (*l)[i].peers.ends {
			if !slices.Contains(out.ends, e) {
				out.ends = append(out.ends, e)
			}
		}
	}
	return out
}

func (in *introductions) add(n introduction, now time.Time, limit int) error {
	in.mu.Lock()
	defer in.mu.Unlock()
	t := now.Unix()
	var next []introduction
	if l := in.list.Load(); l != nil {
		for _, x := range *l {
			if t > int64(x.until) {
				continue
			}
			if x.id == n.id {
				return nil
			}
			next = append(next, x)
		}
	}
	if len(next) >= limit {
		return ErrIntroductions
	}
	next = append(next, n)
	in.list.Store(&next)
	return nil
}

func (a *App) introduction(tx []byte) (introduction, error) {
	var n introduction
	if a.chain == nil {
		return n, ErrNotStarted
	}
	var e op.Envelope
	lim := a.s.Params().Limits
	if err := e.Decode(tx, &lim); err != nil {
		return n, ErrIntroduce
	}
	o := &e.Op
	if o.Kind != op.KindAnchorSet || o.Body.AnchorSet.Add.Len() == 0 {
		return n, ErrIntroduce
	}
	for c := o.Body.AnchorSet.Add.Cursor(); c.Next(); {
		an := c.Anchor()
		if !an.HasEndpoint {
			return n, ErrIntroduce
		}
		if ip := an.Endpoint.Addr.Netip(); !slices.Contains(n.peers.ips, ip) {
			n.peers.ips = append(n.peers.ips, ip)
		}
		n.peers.ids = append(n.peers.ids, an.Endpoint.NodeID)
		n.peers.ends = append(n.peers.ends, an.Endpoint)
	}
	n.id, _ = e.ID(nil)
	n.until = o.NotAfter
	now, err := seconds(a.clock())
	if err != nil {
		return n, err
	}
	if err := a.chain.Try(tx, max(now, a.time)); err != nil {
		return n, err
	}
	return n, nil
}

func (a *App) checkedIntroduction(tx []byte, abci sync.Locker) (introduction, error) {
	abci.Lock()
	defer abci.Unlock()
	return a.introduction(tx)
}

func (a *App) introduce(tx []byte, abci sync.Locker, limit int) error {
	n, err := a.checkedIntroduction(tx, abci)
	if err != nil {
		return err
	}
	return a.intros.add(n, a.clock(), limit)
}

func (n *Node) serveIntroduce(w http.ResponseWriter, req *http.Request) {
	body, err := io.ReadAll(io.LimitReader(req.Body, n.cfg.MaxRPCBody+1))
	if err != nil || int64(len(body)) > n.cfg.MaxRPCBody {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	switch err := n.App.introduce(body, n.abci, n.cfg.MaxIntroductions); {
	case err == nil:
		w.WriteHeader(http.StatusOK)
		select {
		case n.kick <- struct{}{}:
		default:
		}
	case errors.Is(err, ErrIntroduce):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, ErrIntroductions):
		http.Error(w, err.Error(), http.StatusTooManyRequests)
	case errors.Is(err, ErrNotStarted):
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
	default:
		http.Error(w, err.Error(), http.StatusForbidden)
	}
}
