package follow

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"time"
)

var ErrNoHeads = errors.New("follow: no anchor told its head")

type Tip interface {
	Head(ctx context.Context) (int64, error)
}

func Target(ctx context.Context, tips []Tip, timeout time.Duration) (int64, error) {
	n := len(tips)
	if n == 0 || timeout <= 0 {
		return 0, ErrConfig
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	answers := make(chan int64, n)
	for _, t := range tips {
		go func() {
			h, err := t.Head(ctx)
			if err != nil || h < 1 || h > 1<<62 {
				h = 0
			}
			answers <- h
		}()
	}
	need := n - (n-1)/3
	heads := make([]int64, 0, n)
wait:
	for range n {
		select {
		case h := <-answers:
			if h > 0 {
				heads = append(heads, h)
			}
		case <-ctx.Done():
			break wait
		}
		if len(heads) >= need {
			break
		}
	}
	if len(heads) == 0 {
		return 0, ErrNoHeads
	}
	slices.Sort(heads)
	slices.Reverse(heads)
	return heads[min((n-1)/3, len(heads)-1)], nil
}

type HTTPTip struct {
	url    string
	client *http.Client
	max    int64
}

func NewHTTPTip(url string, client *http.Client, maxAnswer int64) (*HTTPTip, error) {
	if client == nil || maxAnswer <= 0 {
		return nil, ErrConfig
	}
	return &HTTPTip{url: url + "/status", client: client, max: maxAnswer}, nil
}

func (t *HTTPTip) Head(ctx context.Context) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.url, nil)
	if err != nil {
		return 0, err
	}
	res, err := t.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return 0, errors.New("follow: status: " + res.Status)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, t.max+1))
	if err != nil {
		return 0, err
	}
	if int64(len(body)) > t.max {
		return 0, ErrTooLong
	}
	return DecodeStatus(body)
}

type status struct {
	Result struct {
		SyncInfo struct {
			Height string `json:"latest_block_height"`
		} `json:"sync_info"`
	} `json:"result"`
}

func DecodeStatus(b []byte) (int64, error) {
	var s status
	if json.Unmarshal(b, &s) != nil {
		return 0, ErrAnswer
	}
	h, err := strconv.ParseInt(s.Result.SyncInfo.Height, 10, 64)
	if err != nil || h < 1 || h > 1<<62 {
		return 0, ErrAnswer
	}
	return h, nil
}
