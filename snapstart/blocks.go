package snapstart

import (
	"bytes"
	"context"
	"errors"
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
	ctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	q := codec.AppendArray(nil, 3)
	q = codec.AppendUint(codec.AppendUint(codec.AppendUint(q, below), height), off)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.snap, bytes.NewReader(q))
	if err != nil {
		return Piece{}, err
	}
	req.Header.Set("Content-Type", "application/cbor")
	res, err := b.client.Do(req)
	if err != nil {
		return Piece{}, err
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
	body, err := io.ReadAll(io.LimitReader(res.Body, b.max+1))
	if err != nil {
		return Piece{}, err
	}
	if int64(len(body)) > b.max {
		return Piece{}, ErrTooLong
	}
	return DecodePiece(body)
}

func DecodePiece(b []byte) (Piece, error) {
	d := codec.NewDecoder(b)
	if d.ArrayOf(3) != nil {
		return Piece{}, ErrAnswer
	}
	var p Piece
	var err error
	if p.Height, err = d.Uint(); err != nil || p.Height == 0 || p.Height > 1<<62 {
		return Piece{}, ErrAnswer
	}
	if p.Size, err = d.Uint(); err != nil || p.Size == 0 || p.Size > 1<<62 {
		return Piece{}, ErrAnswer
	}
	if p.Data, err = d.Bytes(); err != nil || len(p.Data) == 0 || uint64(len(p.Data)) > p.Size || d.Done() != nil {
		return Piece{}, ErrAnswer
	}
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
