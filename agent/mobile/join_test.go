package mobile

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/join"
	"github.com/crn4/writ/agent/join/jointest"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/invite"
	"github.com/crn4/writ/op"
)

func phoneKeys(t *testing.T) []byte {
	t.Helper()
	raw, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func flipCode(c string) string {
	if c[0] == '0' {
		return "1" + c[1:]
	}
	return "0" + c[1:]
}

func boxOf(b *jointest.Box) func(invite.Ticket) (join.Box, error) {
	return func(invite.Ticket) (join.Box, error) { return b, nil }
}

func TestJoin(t *testing.T) {
	added := &invite.Notice{Outcome: invite.Added, Height: 9}
	area, err := op.NewPath("t1")
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range []struct {
		name    string
		o       jointest.Owner
		outcome string
		want    error
		kept    bool
		sent    int
	}{
		{"added", jointest.Owner{Notice: added}, "added", nil, true, 1},
		{"refused", jointest.Owner{Notice: &invite.Notice{Outcome: invite.Refused}}, "refused", nil, true, 1},
		{"no notice", jointest.Owner{Gone: true}, "unknown", nil, true, 1},
		{"a garbled notice", jointest.Owner{Garble: true}, "unknown", nil, true, 1},
		{"cancelled", jointest.Owner{Notice: &invite.Notice{Outcome: invite.Cancelled}}, "cancelled", nil, false, 1},
		{"wrong code", jointest.Owner{Confirm: flipCode, Notice: added}, "", invite.ErrCode, false, 0},
		{"not a personal device", jointest.Owner{Enroll: func(o *op.Op) { o.Body.Enroll.Owner = op.Owner{Area: area} }, Notice: added}, "", ErrNotPersonal, false, 0},
	} {
		platform := []invite.Platform{invite.IOS, invite.Android}[i%2]
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			raw := phoneKeys(t)
			var res JoinResult
			var rerr error
			var offered []byte
			r := jointest.Play(t, c.o, func(tk invite.Ticket, b *jointest.Box, in *bufio.Reader, out io.Writer) (uint64, error) {
				j, code, err := joinStart(context.Background(), dir, tk.String(), raw, "phone", platform, boxOf(b))
				if err != nil {
					return 0, err
				}
				fmt.Fprintf(out, "tell the owner this code: %s\n", code)
				line, _ := in.ReadString('\n')
				if c.o.Confirm == nil && strings.TrimSpace(line) != j.HostCode() {
					t.Errorf("the phone shows %q, the owner's computer %q", j.HostCode(), strings.TrimSpace(line))
				}
				res, rerr = j.Confirm(strings.TrimSpace(line))
				if _, again := j.Confirm(code); !errors.Is(again, ErrJoinState) {
					t.Errorf("a second confirm: %v", again)
				}
				offered, _ = os.ReadFile(filepath.Join(dir, PackageFile))
				return res.Height, rerr
			})
			if !errors.Is(rerr, c.want) || c.want == nil && rerr != nil || res.Outcome != c.outcome || r.Sent != c.sent {
				t.Fatalf("%+v %v, %d signatures sent\n%s", res, rerr, r.Sent, r.Out)
			}
			_, err := os.Stat(filepath.Join(dir, PackageFile))
			if (err == nil) != c.kept {
				t.Fatalf("package kept %v: %v", c.kept, err)
			}
			if !c.kept {
				return
			}
			n, err := bundle.Parse(offered)
			if err != nil || !n.HasURL(jointest.AnchorURL) || res.Network != n.Name || res.NotAfter == 0 {
				t.Fatalf("%+v %v", res, err)
			}
			k, _ := keys.Parse(raw)
			if r.Request.Node.ID() != k.NodePublic().ID() || r.Request.WireGuard != k.WireGuardPublic() || r.Request.Platform != platform || string(r.Request.Name) != "phone" {
				t.Fatalf("request %+v", r.Request)
			}
		})
	}
}

func TestJoinRefusals(t *testing.T) {
	raw := phoneKeys(t)
	tk := invite.Ticket{ChainID: []byte(jointest.ChainID), URL: jointest.AnchorURL, Anchor: jointest.Pub(t, jointest.Key(t)), Expires: uint64(time.Now().Add(time.Minute).Unix())}
	never := func(invite.Ticket) (join.Box, error) {
		t.Error("a request was sent")
		return nil, errors.New("no box")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, PackageFile), []byte("{}"), 0o600)
	if _, _, err := joinStart(context.Background(), dir, tk.String(), raw, "phone", invite.IOS, never); !errors.Is(err, ErrSetUp) {
		t.Fatalf("a phone with a package: %v", err)
	}
	far := tk
	far.Expires = uint64(time.Now().Add(time.Hour).Unix())
	if _, _, err := joinStart(context.Background(), t.TempDir(), far.String(), raw, "phone", invite.IOS, never); !errors.Is(err, invite.ErrExpiry) {
		t.Fatalf("an invitation an hour long: %v", err)
	}
	if _, _, err := joinStart(context.Background(), t.TempDir(), "https://example.com/writ1:x", raw, "phone", invite.IOS, never); !errors.Is(err, invite.ErrTicket) {
		t.Fatalf("a URL: %v", err)
	}
	if _, _, err := joinStart(context.Background(), t.TempDir(), tk.String(), []byte("junk"), "phone", invite.IOS, never); err == nil {
		t.Fatal("bad keys accepted")
	}
	for _, p := range []invite.Platform{0, invite.Linux, invite.MacOS, invite.Android + 1} {
		d := t.TempDir()
		if _, _, err := joinStart(context.Background(), d, tk.String(), raw, "phone", p, never); !errors.Is(err, ErrPlatform) {
			t.Fatalf("platform %d: %v", p, err)
		}
		if _, err := os.Stat(filepath.Join(d, invitationsFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("platform %d used the invitation", p)
		}
	}
	for _, name := range []string{"", "My Phone", strings.Repeat("a", 64)} {
		d := t.TempDir()
		if _, _, err := joinStart(context.Background(), d, tk.String(), raw, name, invite.IOS, never); !errors.Is(err, ErrName) {
			t.Fatalf("name %q: %v", name, err)
		}
		if _, err := os.Stat(filepath.Join(d, invitationsFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("name %q used the invitation", name)
		}
	}
}

func TestJoinUsesAnInvitationOnce(t *testing.T) {
	dir := t.TempDir()
	raw := phoneKeys(t)
	var first string
	jointest.Play(t, jointest.Owner{Confirm: flipCode}, func(tk invite.Ticket, b *jointest.Box, in *bufio.Reader, out io.Writer) (uint64, error) {
		first = tk.String()
		j, code, err := joinStart(context.Background(), dir, first, raw, "phone", invite.IOS, boxOf(b))
		if err != nil {
			return 0, err
		}
		fmt.Fprintf(out, "tell the owner this code: %s\n", code)
		line, _ := in.ReadString('\n')
		_, err = j.Confirm(strings.TrimSpace(line))
		return 0, err
	})
	if _, _, err := joinStart(context.Background(), dir, first, raw, "phone", invite.IOS, func(invite.Ticket) (join.Box, error) {
		t.Error("a second request on a used invitation")
		return nil, errors.New("no box")
	}); !errors.Is(err, join.ErrUsed) {
		t.Fatalf("the same invitation again: %v", err)
	}
}

func TestJoinCancelBeforeTheCode(t *testing.T) {
	dir := t.TempDir()
	raw := phoneKeys(t)
	r := jointest.Play(t, jointest.Owner{Silent: true}, func(tk invite.Ticket, b *jointest.Box, in *bufio.Reader, out io.Writer) (uint64, error) {
		j, code, err := joinStart(context.Background(), dir, tk.String(), raw, "phone", invite.IOS, boxOf(b))
		if err != nil {
			return 0, err
		}
		fmt.Fprintf(out, "tell the owner this code: %s\n", code)
		j.Cancel()
		if _, err := j.Confirm(code); !errors.Is(err, ErrJoinState) {
			t.Errorf("confirm after cancel: %v", err)
		}
		return 0, nil
	})
	if r.Sent != 0 {
		t.Fatal("signed after cancel")
	}
	if _, err := os.Stat(filepath.Join(dir, PackageFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("package after cancel: %v", err)
	}
}

func TestJoinNeverWritesOverAPackage(t *testing.T) {
	dir := t.TempDir()
	raw := phoneKeys(t)
	var rerr error
	r := jointest.Play(t, jointest.Owner{Notice: &invite.Notice{Outcome: invite.Added, Height: 9}}, func(tk invite.Ticket, b *jointest.Box, in *bufio.Reader, out io.Writer) (uint64, error) {
		j, code, err := joinStart(context.Background(), dir, tk.String(), raw, "phone", invite.IOS, boxOf(b))
		if err != nil {
			return 0, err
		}
		os.WriteFile(filepath.Join(dir, PackageFile), []byte("{}"), 0o600)
		fmt.Fprintf(out, "tell the owner this code: %s\n", code)
		line, _ := in.ReadString('\n')
		_, rerr = j.Confirm(strings.TrimSpace(line))
		return 0, rerr
	})
	if !errors.Is(rerr, join.ErrStopped) || r.Sent != 0 {
		t.Fatalf("%v, %d signatures sent", rerr, r.Sent)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, PackageFile)); string(b) != "{}" {
		t.Fatalf("the package written meanwhile was changed or removed: %q", b)
	}
}

func TestJoinDiscardsOnlyWhatWasNeverSent(t *testing.T) {
	for _, c := range []struct {
		err   error
		wrote bool
		want  bool
	}{
		{errors.Join(join.ErrStopped, errors.New("x")), true, true},
		{errors.Join(join.ErrStopped, errors.New("x")), false, false},
		{join.ErrCancelled, true, true},
		{join.ErrUnknown, true, false},
		{join.ErrRefused, true, false},
		{nil, true, false},
	} {
		if discard(c.err, c.wrote) != c.want {
			t.Fatalf("%v wrote %v: discard %v", c.err, c.wrote, !c.want)
		}
	}
}
