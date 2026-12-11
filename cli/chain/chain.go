package chain

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/bundle"
)

var (
	ErrRPC = errors.New("chain: bad RPC response")
	ErrURL = errors.New("chain: the anchor address must be https://host:port")
)

type Client struct {
	base string
	http *http.Client
	max  int64
}

func New(addr string, timeout time.Duration, maxAnswer int64, tc *tls.Config) (*Client, error) {
	if maxAnswer < 1 || tc == nil || !bundle.ValidURL(addr) {
		return nil, ErrURL
	}
	return &Client{base: strings.TrimSuffix(addr, "/"), http: anchortls.NewClient(tc, anchortls.Options{Timeout: timeout}), max: maxAnswer}, nil
}

func NewClient(addr string, hc *http.Client, maxAnswer int64) (*Client, error) {
	if maxAnswer < 1 || hc == nil || !bundle.ValidURL(addr) {
		return nil, ErrURL
	}
	return &Client{base: strings.TrimSuffix(addr, "/"), http: hc, max: maxAnswer}, nil
}

func (c *Client) Timeout() time.Duration { return c.http.Timeout }

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    string `json:"data"`
}

func (c *Client) call(ctx context.Context, method string, q url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/"+method+"?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	return c.do(req, out)
}

type txCall struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id"`
	Method  string `json:"method"`
	Params  struct {
		Tx []byte `json:"tx"`
	} `json:"params"`
}

func (c *Client) broadcast(ctx context.Context, method string, tx []byte, out any) error {
	call := txCall{JSONRPC: "2.0", ID: 1, Method: method}
	call.Params.Tx = tx
	body, err := json.Marshal(&call)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return c.do(req, out)
}

func (c *Client) do(req *http.Request, out any) error {
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, c.max))
	if err != nil {
		return err
	}
	var env struct {
		Result json.RawMessage `json:"result"`
		Error  *rpcError       `json:"error"`
	}
	if err := json.Unmarshal(b, &env); err != nil {
		if res.StatusCode != http.StatusOK {
			return fmt.Errorf("%w: the anchor answered %d %s", ErrRPC, res.StatusCode, http.StatusText(res.StatusCode))
		}
		return fmt.Errorf("%w: %s", ErrRPC, err)
	}
	if env.Error != nil {
		return fmt.Errorf("%w: %s %s", ErrRPC, env.Error.Message, env.Error.Data)
	}
	return json.Unmarshal(env.Result, out)
}

type int64s string

func (s int64s) value() (int64, error) {
	return strconv.ParseInt(string(s), 10, 64)
}

type Block struct {
	Height  int64
	Time    uint64
	AppHash [32]byte
	Txs     [][]byte
}

func (c *Client) Block(ctx context.Context, height int64) (Block, error) {
	var r struct {
		Block struct {
			Header struct {
				Height  int64s    `json:"height"`
				Time    time.Time `json:"time"`
				AppHash string    `json:"app_hash"`
			} `json:"header"`
			Data struct {
				Txs [][]byte `json:"txs"`
			} `json:"data"`
		} `json:"block"`
	}
	b := Block{Height: height}
	if err := c.call(ctx, "block", url.Values{"height": {strconv.FormatInt(height, 10)}}, &r); err != nil {
		return b, err
	}
	h := r.Block.Header
	got, err := h.Height.value()
	if err != nil || got != height || h.Time.Unix() <= 0 {
		return b, ErrRPC
	}
	raw, err := hex.DecodeString(h.AppHash)
	if err != nil || len(raw) != len(b.AppHash) {
		return b, ErrRPC
	}
	copy(b.AppHash[:], raw)
	b.Time, b.Txs = uint64(h.Time.Unix()), r.Block.Data.Txs
	return b, nil
}

type Result struct {
	Height   int64
	CheckLog string
	Log      string
	OK       bool
}

func (c *Client) Send(ctx context.Context, tx []byte) error {
	var r struct {
		Code uint32 `json:"code"`
	}
	return c.broadcast(ctx, "broadcast_tx_sync", tx, &r)
}

func (c *Client) Commit(ctx context.Context, tx []byte) (Result, error) {
	var r struct {
		CheckTx struct {
			Code uint32 `json:"code"`
			Log  string `json:"log"`
		} `json:"check_tx"`
		TxResult struct {
			Code uint32 `json:"code"`
			Log  string `json:"log"`
		} `json:"tx_result"`
		Height int64s `json:"height"`
	}
	if err := c.broadcast(ctx, "broadcast_tx_commit", tx, &r); err != nil {
		return Result{}, err
	}
	res := Result{CheckLog: r.CheckTx.Log, Log: r.TxResult.Log, OK: r.CheckTx.Code == 0 && r.TxResult.Code == 0}
	if r.CheckTx.Code == 0 {
		h, err := r.Height.value()
		if err != nil {
			return res, ErrRPC
		}
		res.Height = h
	}
	return res, nil
}

func AppState(cometGenesis []byte) (chainID string, appState []byte, err error) {
	var doc struct {
		ChainID  string          `json:"chain_id"`
		AppState json.RawMessage `json:"app_state"`
	}
	if err := json.Unmarshal(cometGenesis, &doc); err != nil {
		return "", nil, err
	}
	if doc.ChainID == "" || len(bytes.TrimSpace(doc.AppState)) == 0 {
		return "", nil, ErrRPC
	}
	return doc.ChainID, doc.AppState, nil
}

func (c *Client) Rules(ctx context.Context) (uint64, error) {
	var r struct {
		Response struct {
			Version string `json:"version"`
		} `json:"response"`
	}
	if err := c.call(ctx, "abci_info", url.Values{}, &r); err != nil {
		return 0, err
	}
	_, n, ok := strings.Cut(r.Response.Version, " rules ")
	if !ok {
		return 0, nil
	}
	v, err := strconv.ParseUint(n, 10, 64)
	if err != nil {
		return 0, ErrRPC
	}
	return v, nil
}
