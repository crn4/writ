package anchor

import (
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/cometbft/cometbft/store"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/internal/osfile"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

const maxFreshRequest = 256

var ErrFreshnessKey = errors.New("anchor: freshness key file is damaged")

func LoadFreshness(path string) (sig.PrivateKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return sig.PrivateKey{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return sig.PrivateKey{}, err
	}
	if !info.Mode().IsRegular() {
		return sig.PrivateKey{}, ErrFreshnessKey
	}
	if err := osfile.CheckPrivate(path, info); err != nil {
		return sig.PrivateKey{}, err
	}
	b, err := io.ReadAll(io.LimitReader(f, 256))
	if err != nil {
		return sig.PrivateKey{}, err
	}
	defer clear(b)
	d := codec.NewDecoder(b)
	if d.ArrayOf(2) != nil {
		return sig.PrivateKey{}, ErrFreshnessKey
	}
	alg, err := d.Uint()
	if err != nil || alg > 255 {
		return sig.PrivateKey{}, ErrFreshnessKey
	}
	secret, err := d.Bytes()
	if err != nil || d.Done() != nil {
		return sig.PrivateKey{}, ErrFreshnessKey
	}
	return sig.NewPrivateKey(sig.Alg(alg), secret)
}

type responder struct {
	chainID []byte
	key     sig.PrivateKey
	id      op.KeyID
	blocks  *store.BlockStore
	pulse   *pulser
}

func newResponder(chainID string, key sig.PrivateKey, blocks *store.BlockStore) (*responder, error) {
	p := key.Public()
	pk, err := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	if err != nil {
		return nil, err
	}
	return &responder{chainID: []byte(chainID), key: key, id: pk.ID(), blocks: blocks}, nil
}

func (r *responder) respond(req []byte) ([]byte, error) {
	v, nonce, err := fresh.DecodeAnyRequest(req)
	if err != nil {
		return nil, err
	}
	if v != fresh.HeadVersion {
		if r.pulse == nil {
			return nil, ErrNoPulse
		}
		return r.pulse.answer(&nonce, v == fresh.PeerVersion)
	}
	h := r.blocks.Height()
	meta := r.blocks.LoadBlockMeta(h)
	if h < 1 || meta == nil || len(meta.BlockID.Hash) != 32 {
		return nil, errors.New("anchor: no committed block yet")
	}
	res := fresh.Response{Anchor: r.id, Height: uint64(h)}
	copy(res.HeaderHash[:], meta.BlockID.Hash)
	if res.Sig, err = r.key.Sign(rand.Reader, fresh.AppendMessage(nil, r.chainID, &nonce, &res.HeaderHash)); err != nil {
		return nil, err
	}
	return res.Append(nil), nil
}

func (r *responder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost || req.URL.Path != "/fresh" {
		http.NotFound(w, req)
		return
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, maxFreshRequest+1))
	if err != nil || len(body) > maxFreshRequest {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	res, err := r.respond(body)
	if errors.Is(err, fresh.ErrWire) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/cbor")
	w.Write(res)
}

func listen(addr string) (net.Listener, error) {
	return net.Listen("tcp", strings.TrimPrefix(addr, "tcp://"))
}

func serve(l net.Listener, h http.Handler, timeout time.Duration) *http.Server {
	s := &http.Server{Handler: h, ReadHeaderTimeout: timeout, ReadTimeout: timeout, WriteTimeout: timeout, MaxHeaderBytes: 4 << 10}
	go s.Serve(l)
	return s
}
