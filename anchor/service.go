package anchor

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"time"

	rpchttp "github.com/cometbft/cometbft/rpc/client/http"

	"github.com/crn4/writ/anchortls"
)

func rpcProxy(addr string, methods []string, maxBody int64) (http.Handler, error) {
	u, err := url.Parse("http://" + strings.TrimPrefix(addr, "tcp://"))
	if err != nil {
		return nil, err
	}
	p := httputil.NewSingleHostReverseProxy(u)
	p.Transport = &http.Transport{MaxIdleConnsPerHost: 16, IdleConnTimeout: time.Minute}
	allowed := func(m string) bool { return m != "" && slices.Contains(methods, m) }
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Upgrade") != "":
		case r.Method == http.MethodGet && allowed(strings.TrimPrefix(r.URL.Path, "/")):
			p.ServeHTTP(w, r)
			return
		case r.Method == http.MethodPost && r.URL.Path == "/":
			body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
			if err != nil || int64(len(body)) > maxBody || !allowed(callMethod(body)) {
				break
			}
			r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
			p.ServeHTTP(w, r)
			return
		}
		http.Error(w, "not served", http.StatusNotFound)
	}), nil
}

func callMethod(body []byte) string {
	var call map[string]json.RawMessage
	if json.Unmarshal(body, &call) != nil {
		return ""
	}
	var m string
	for k, v := range call {
		if strings.EqualFold(k, "method") && (k != "method" || json.Unmarshal(v, &m) != nil) {
			return ""
		}
	}
	return m
}

func (n *Node) renew(now time.Time) error {
	if c := n.cert.Load(); c != nil && now.Before(c.Leaf.NotAfter.Add(-time.Duration(n.cfg.TLSRenewHours)*time.Hour)) {
		return nil
	}
	c, err := anchortls.New(&n.resp.key, n.resp.id, n.resp.chainID, now, now.Add(time.Duration(n.cfg.TLSLifetimeHours)*time.Hour), rand.Reader)
	if err != nil {
		return err
	}
	n.cert.Store(&c)
	return nil
}

func (n *Node) rotate() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-n.stop:
			return
		case now := <-t.C:
			if err := n.renew(now); err != nil {
				n.log.Error("the service certificate was not renewed", "err", err)
			}
		}
	}
}

func rpcClient(addr string, c *http.Client) (*rpchttp.HTTP, error) {
	return rpchttp.NewWithClient(addr, "/websocket", anchortls.CheckStatus(c))
}
