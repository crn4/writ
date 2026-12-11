package limit

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func BenchmarkWrapSmallBody(b *testing.B) {
	l := NewRequests(16, 16, time.Second, time.Minute)
	h := l.Wrap(maxBody, func(http.ResponseWriter, *http.Request) {})
	body := bytes.Repeat([]byte{1}, maxBody)
	r := httptest.NewRequest(http.MethodPost, "/blocks", nil)
	r.RemoteAddr = "192.0.2.1:1000"
	w := deadlines{httptest.NewRecorder()}
	rd := bytes.NewReader(body)
	b.ReportAllocs()
	for b.Loop() {
		rd.Reset(body)
		r.Body, r.ContentLength = readCloser{rd}, int64(len(body))
		h(w, r)
	}
}

type readCloser struct{ *bytes.Reader }

func (readCloser) Close() error { return nil }
