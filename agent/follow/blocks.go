package follow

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
	ErrAnswer  = errors.New("follow: the anchor's blocks answer does not decode")
	ErrConfig  = errors.New("follow: invalid config")
	ErrTooLong = errors.New("follow: the answer is too long")
)

type HTTPBlocks struct {
	url     string
	client  *http.Client
	timeout time.Duration
	max     int64
}

func NewHTTPBlocks(url string, client *http.Client, timeout time.Duration, maxAnswer int64) (*HTTPBlocks, error) {
	if client == nil || timeout <= 0 || maxAnswer <= 0 {
		return nil, ErrConfig
	}
	return &HTTPBlocks{url: url + "/blocks", client: client, timeout: timeout, max: maxAnswer}, nil
}

func (b *HTTPBlocks) Blocks(ctx context.Context, from, to int64) (Page, error) {
	return b.fetch(ctx, from, to, false)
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
	if res.StatusCode != http.StatusOK {
		return Page{}, errors.New("follow: blocks: " + res.Status)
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
