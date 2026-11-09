package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/invite"
	"github.com/crn4/writ/op"
)

func TestInviteRefusesBadFlags(t *testing.T) {
	s := newShell(t)
	for _, tc := range []struct {
		args string
		want error
		text string
	}{
		{"", ErrUsage, ""},
		{"-as a -era root:1 -personal", ErrUsage, ""},
		{"-as a -era root:1 -bundle f", ErrUsage, ""},
		{"-as a -era root:1 -bundle f -personal -area t1", ErrUsage, ""},
		{"-era root:1 -bundle f -personal", ErrUsage, ""},
		{"-as a -era root:1 -bundle f -personal", nil, "no chain"},
	} {
		_, err := s.exec("invite " + tc.args)
		if tc.want != nil && !errors.Is(err, tc.want) || tc.text != "" && (err == nil || !strings.Contains(err.Error(), tc.text)) {
			t.Errorf("%q: %v", tc.args, err)
		}
	}
}

func TestDecide(t *testing.T) {
	boom := errors.New("boom")
	for _, tc := range []struct {
		name             string
		commit, sync     error
		anchorOK, inside bool
		want             verdict
	}{
		{"applied", nil, nil, true, true, added},
		{"applied although the anchor refused", nil, nil, false, true, added},
		{"applied with a later sync error", nil, boom, true, true, added},
		{"refused and not applied", nil, nil, false, false, refused},
		{"committed but not verified", nil, nil, true, false, unknown},
		{"no anchor answered", boom, nil, false, false, unknown},
		{"refused but the chain is not reachable", nil, ErrUnreachable, false, false, unknown},
		{"refused but the sync failed", nil, boom, false, false, unknown},
	} {
		if got := decide(tc.commit, tc.sync, tc.anchorOK, tc.inside); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestCodePromptEndsWithTheInvitation(t *testing.T) {
	r, w := io.Pipe()
	defer w.Close()
	e := &Env{Out: io.Discard, In: r}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	ended := make(chan error, 1)
	go func() {
		_, err := e.readCode(ctx, "code: ")
		ended <- err
	}()
	select {
	case err := <-ended:
		if !errors.Is(err, invite.ErrExpired) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the prompt outlives the invitation")
	}
	r2, w2 := io.Pipe()
	defer w2.Close()
	e.In = r2
	go fmt.Fprintln(w2, " 123456 ")
	if got, err := e.readCode(context.Background(), "code: "); err != nil || got != "123456" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestEnrolledChecksTheNode(t *testing.T) {
	s := newShell(t, "a", "srv", "other")
	s.grant("root", "", "a", adminCaps, 2, "6d")
	s.block("dev block")
	s.enroll("a", "root:1", "srv", "t1", "t1")
	s.block("dev block")
	l, err := s.e.ledger()
	if err != nil {
		t.Fatal(err)
	}
	author, _ := s.e.id("a")
	era, _ := s.e.eraRef("root:1")
	area, _ := parsePath("t1")
	draftOf := func(node string, counter uint64) *draft.Draft {
		pub, err := s.e.public(node)
		if err != nil {
			t.Fatal(err)
		}
		o := op.Op{ChainID: l.State().ChainID(), Author: author, HasEra: true, Era: era, Counter: counter, NotAfter: l.Time() + 60, Kind: op.KindEnroll}
		o.Body.Enroll = op.Enroll{Node: pub, Name: []byte("x"), Owner: op.Owner{Area: area}}
		lim := l.State().Params().Limits
		d, err := draft.New(&o, op.KeyID{}, &lim)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	for _, tc := range []struct {
		node    string
		counter uint64
		want    bool
	}{{"srv", 1, true}, {"other", 1, false}, {"srv", 2, false}} {
		if _, ok := enrolled(l, draftOf(tc.node, tc.counter)); ok != tc.want {
			t.Errorf("%s at %d: %v", tc.node, tc.counter, ok)
		}
	}
}
