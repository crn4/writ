package mobile

import (
	"bytes"
	"os"
	"strconv"
	"strings"
	"sync"
)

const (
	maxLine  = 512
	maxLog   = 128 << 10
	LogFile  = "core.log"
	runStart = "--- core started ---"
)

type entry struct {
	line, key, until string
	repeat           int
}

type ring struct {
	mu      sync.Mutex
	entries []entry
	next    int
	full    bool
	path    string
	file    *os.File
	size    int64
}

func newRing(n int) *ring { return &ring{entries: make([]entry, n)} }

func openRing(n int, path string) *ring {
	r := newRing(n)
	r.path = path
	var lines []string
	for _, p := range []string{path + ".1", path} {
		if b, err := os.ReadFile(p); err == nil {
			lines = append(lines, strings.Split(strings.TrimRight(string(b), "\n"), "\n")...)
		}
	}
	for _, l := range lines[max(0, len(lines)-(n-1)):] {
		if l != "" {
			r.add(strings.Clone(l))
		}
	}
	r.reopen()
	r.add(runStart)
	r.persist(runStart)
	return r
}

func (r *ring) reopen() {
	f, err := os.OpenFile(r.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	r.file = f
	if st, err := f.Stat(); err == nil {
		r.size = st.Size()
	}
}

func (r *ring) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.file != nil {
		r.file.Close()
		r.file = nil
	}
}

func (r *ring) persist(line string) {
	if r.file == nil {
		return
	}
	if r.size+int64(len(line))+1 > maxLog {
		r.file.Close()
		r.file = nil
		os.Rename(r.path, r.path+".1")
		r.reopen()
		if r.file == nil {
			return
		}
	}
	n, _ := r.file.WriteString(line + "\n")
	r.size += int64(n)
}

func (r *ring) add(line string) {
	key, _ := untimed(line)
	n := len(r.entries)
	r.entries[r.next] = entry{line: line, key: key, repeat: 1}
	r.next = (r.next + 1) % n
	r.full = r.full || r.next == 0
}

func untimed(line string) (string, string) {
	if rest, ok := strings.CutPrefix(line, "time="); ok {
		if at, msg, ok := strings.Cut(rest, " "); ok {
			return msg, at
		}
	}
	return line, ""
}

func (r *ring) Write(p []byte) (int, error) {
	b := bytes.TrimRight(p, "\n")
	if len(b) > maxLine {
		b = b[:maxLine]
	}
	line := string(b)
	key, at := untimed(line)
	r.mu.Lock()
	defer r.mu.Unlock()
	n := len(r.entries)
	filled := r.next
	if r.full {
		filled = n
	}
	for j := 1; j <= min(filled, n/2); j++ {
		e := &r.entries[(r.next-j+n)%n]
		if e.line == runStart {
			break
		}
		if e.key == key {
			e.repeat++
			e.until = at
			return len(p), nil
		}
	}
	r.entries[r.next] = entry{line: line, key: key, repeat: 1}
	r.next = (r.next + 1) % n
	r.full = r.full || r.next == 0
	r.persist(line)
	return len(p), nil
}

func (e *entry) String() string {
	if e.repeat < 2 {
		return e.line
	}
	s := e.line + " repeated=" + strconv.Itoa(e.repeat)
	if e.until != "" {
		s += " until=" + e.until
	}
	return s
}

func (r *ring) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	add := func(es []entry) {
		for i := range es {
			out = append(out, es[i].String())
		}
	}
	if r.full {
		add(r.entries[r.next:])
	}
	add(r.entries[:r.next])
	return out
}
