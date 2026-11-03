package follow

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/codec"
)

var ErrAnswer = errors.New("follow: the anchor's blocks answer does not decode")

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
	if from < 0 || to <= from {
		return Page{}, ErrSource
	}
	ctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	q := codec.AppendArray(nil, 2)
	q = codec.AppendUint(codec.AppendUint(q, uint64(from)), uint64(to))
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
	for range n {
		var b Delivered
		if err := decodeDelivered(&d, &b); err != nil {
			return Page{}, ErrAnswer
		}
		p.Blocks = append(p.Blocks, b)
	}
	if d.Done() != nil {
		return Page{}, ErrAnswer
	}
	return p, nil
}

func decodeDelivered(d *codec.Decoder, out *Delivered) error {
	if err := d.ArrayOf(4); err != nil {
		return err
	}
	height, err := d.Uint()
	if err != nil {
		return err
	}
	hb, err := d.Bytes()
	if err != nil {
		return err
	}
	cb, err := d.Bytes()
	if err != nil {
		return err
	}
	var hp cmtproto.Header
	if err := hp.Unmarshal(hb); err != nil {
		return err
	}
	if out.Header, err = types.HeaderFromProto(&hp); err != nil {
		return err
	}
	var cp cmtproto.Commit
	if err := cp.Unmarshal(cb); err != nil {
		return err
	}
	if out.Commit, err = types.CommitFromProto(&cp); err != nil {
		return err
	}
	if out.Header.Height < 0 || uint64(out.Header.Height) != height {
		return ErrAnswer
	}
	n, err := d.Array()
	if err != nil {
		return err
	}
	for range n {
		tx, err := d.Bytes()
		if err != nil {
			return err
		}
		out.Txs = append(out.Txs, tx)
	}
	return nil
}
