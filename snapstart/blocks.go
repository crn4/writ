package snapstart

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/crn4/writ/block"
	"github.com/crn4/writ/codec"
)

var (
	ErrAnswer       = errors.New("snapstart: the anchor's blocks answer does not decode")
	ErrConfig       = errors.New("snapstart: invalid config")
	ErrTooLong      = errors.New("snapstart: the answer is too long")
	ErrSource       = errors.New("snapstart: the source's blocks do not verify")
	ErrNoSnapshot   = errors.New("snapstart: no snapshot below the trusted block")
	ErrSnapshotGone = errors.New("snapstart: the snapshot is no longer served")
	ErrLarge        = errors.New("snapstart: the snapshot is larger than this client takes")
	ErrSnapshotHead = errors.New("snapstart: the snapshot does not match the signed headers")
	ErrBelowBase    = errors.New("snapstart: the anchor no longer holds the blocks above this ledger's height; a newer trusted block is needed")
	ErrIdle         = fmt.Errorf("snapstart: no bytes from the anchor within the timeout: %w", context.DeadlineExceeded)
)

type Delivered = block.Record

type Page struct {
	Last   int64
	Blocks []Delivered
}

type Piece struct {
	Height uint64
	Size   uint64
	Data   []byte
}

type Through interface {
	Through(ctx context.Context, from, to int64) (Page, error)
}

type Source interface {
	Through
	Piece(ctx context.Context, below, height, off uint64) (Piece, error)
}

type HTTPBlocks struct {
	url     string
	snap    string
	client  *http.Client
	timeout time.Duration
	max     int64
}

func NewHTTPBlocks(url string, client *http.Client, timeout time.Duration, maxAnswer int64) (*HTTPBlocks, error) {
	if client == nil || timeout <= 0 || maxAnswer <= 0 {
		return nil, ErrConfig
	}
	return &HTTPBlocks{url: url + "/blocks", snap: url + "/snapshot", client: client, timeout: timeout, max: maxAnswer}, nil
}

func (b *HTTPBlocks) Through(ctx context.Context, from, to int64) (Page, error) {
	p, err := b.fetch(ctx, from, to, true)
	if err != nil {
		return Page{}, err
	}
	if p.Last == to && (len(p.Blocks) == 0 || p.Blocks[len(p.Blocks)-1].Header.Height != to) {
		return Page{}, ErrAnswer
	}
	return p, nil
}

func (b *HTTPBlocks) Piece(ctx context.Context, below, height, off uint64) (Piece, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	idle := time.AfterFunc(b.timeout, func() { cancel(ErrIdle) })
	defer idle.Stop()
	q := codec.AppendArray(nil, 3)
	q = codec.AppendUint(codec.AppendUint(codec.AppendUint(q, below), height), off)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.snap, bytes.NewReader(q))
	if err != nil {
		return Piece{}, err
	}
	req.Header.Set("Content-Type", "application/cbor")
	res, err := b.client.Do(req)
	if err != nil {
		return Piece{}, idled(ctx, err)
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return Piece{}, ErrNoSnapshot
	case http.StatusGone:
		return Piece{}, ErrSnapshotGone
	default:
		return Piece{}, errors.New("snapstart: snapshot: " + res.Status)
	}
	body := &progress{r: res.Body, idle: idle, timeout: b.timeout}
	if res.ContentLength < 0 {
		raw, err := io.ReadAll(io.LimitReader(body, b.max+1))
		if err != nil {
			return Piece{}, idled(ctx, err)
		}
		if int64(len(raw)) > b.max {
			return Piece{}, ErrTooLong
		}
		return DecodePiece(raw)
	}
	if res.ContentLength > b.max {
		return Piece{}, ErrTooLong
	}
	head := make([]byte, min(res.ContentLength, maxPieceHead))
	if _, err := io.ReadFull(body, head); err != nil {
		return Piece{}, idled(ctx, err)
	}
	p, at, n, err := pieceHead(head)
	if err != nil || int64(at)+int64(n) != res.ContentLength {
		return Piece{}, ErrAnswer
	}
	p.Data = make([]byte, n)
	got := copy(p.Data, head[at:])
	for got < len(p.Data) {
		k, err := body.Read(p.Data[got:])
		got += k
		if err != nil && got < len(p.Data) {
			p.Data = p.Data[:got]
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return p, idled(ctx, err)
		}
	}
	return p, nil
}

const maxPieceHead = 1 + 3*9

type progress struct {
	r       io.Reader
	idle    *time.Timer
	timeout time.Duration
}

func (p *progress) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		p.idle.Reset(p.timeout)
	}
	return n, err
}

func idled(ctx context.Context, err error) error {
	if errors.Is(context.Cause(ctx), ErrIdle) {
		return errors.Join(ErrIdle, err)
	}
	return err
}

func pieceHead(b []byte) (Piece, int, uint64, error) {
	d := codec.NewDecoder(b)
	if d.ArrayOf(3) != nil {
		return Piece{}, 0, 0, ErrAnswer
	}
	var p Piece
	var err error
	if p.Height, err = d.Uint(); err != nil || p.Height == 0 || p.Height > 1<<62 {
		return Piece{}, 0, 0, ErrAnswer
	}
	if p.Size, err = d.Uint(); err != nil || p.Size == 0 || p.Size > 1<<62 {
		return Piece{}, 0, 0, ErrAnswer
	}
	at := d.Offset()
	if at >= len(b) || b[at]&0xe0 != 0x40 {
		return Piece{}, 0, 0, ErrAnswer
	}
	var h [9]byte
	k := copy(h[:], b[at:])
	h[0] &^= 0x40
	hd := codec.NewDecoder(h[:k])
	n, err := hd.Uint()
	if err != nil || n == 0 || n > p.Size {
		return Piece{}, 0, 0, ErrAnswer
	}
	return p, at + hd.Offset(), n, nil
}

func DecodePiece(b []byte) (Piece, error) {
	p, at, n, err := pieceHead(b)
	if err != nil || uint64(len(b)-at) != n {
		return Piece{}, ErrAnswer
	}
	p.Data = b[at:]
	return p, nil
}

func (b *HTTPBlocks) fetch(ctx context.Context, from, to int64, withTo bool) (Page, error) {
	if from < 0 || to <= from {
		return Page{}, ErrSource
	}
	ctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	q := codec.AppendArray(nil, 3)
	q = codec.AppendBool(codec.AppendUint(codec.AppendUint(q, uint64(from)), uint64(to)), withTo)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.url, bytes.NewReader(q))
	if err != nil {
		return Page{}, err
	}
	req.Header.Set("Content-Type", "application/cbor")
	res, err := b.client.Do(req)
	if err != nil {
		return Page{}, err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusGone {
		return Page{}, ErrBelowBase
	}
	if res.StatusCode != http.StatusOK {
		return Page{}, errors.New("snapstart: blocks: " + res.Status)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, b.max+1))
	if err != nil {
		return Page{}, err
	}
	if int64(len(body)) > b.max {
		return Page{}, ErrTooLong
	}
	return DecodePage(body)
}

func DecodePage(b []byte) (Page, error) {
	d := codec.NewDecoder(b)
	if d.ArrayOf(2) != nil {
		return Page{}, ErrAnswer
	}
	last, err := d.Uint()
	if err != nil || last > 1<<62 {
		return Page{}, ErrAnswer
	}
	n, err := d.Array()
	if err != nil {
		return Page{}, ErrAnswer
	}
	p := Page{Last: int64(last)}
	budget := decodeBudget(len(b))
	for range n {
		var b Delivered
		if err := block.DecodeRecord(&d, &b, &budget); err != nil {
			return Page{}, ErrAnswer
		}
		p.Blocks = append(p.Blocks, b)
	}
	if d.Done() != nil {
		return Page{}, ErrAnswer
	}
	return p, nil
}

func decodeBudget(size int) int {
	return 2*size + 64*block.RecordCost
}
