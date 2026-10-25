package anchor

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	cmtcfg "github.com/cometbft/cometbft/config"

	"github.com/crn4/writ/cli"
	"github.com/crn4/writ/config"
	"github.com/crn4/writ/keyfile"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

const adminCaps = "grant:t1/*,enroll:t1/*,invite:t1/*,rule:t1/*,route:t1/*,enroll-own:t1/*,route-own"

var queued = regexp.MustCompile(`queued (\S+)`)

type operator struct {
	t   *testing.T
	e   *cli.Env
	out bytes.Buffer
	wg  int
}

func newOperator(t *testing.T, keys ...string) *operator {
	c := config.Default(t.TempDir())
	c.KDF = keyfile.KDF{Time: 1, MemoryKiB: 8 << 10, Threads: 1}
	o := &operator{t: t}
	o.e = &cli.Env{Config: c, Out: &o.out, Rand: rand.Reader, Now: func() uint64 { return uint64(time.Now().Unix()) },
		Passphrase: func(string, bool) ([]byte, error) { return []byte("pw"), nil }}
	for _, k := range keys {
		o.run("key new " + k)
	}
	return o
}

func (o *operator) run(cmd string) string {
	o.t.Helper()
	o.out.Reset()
	if err := cli.Run(o.e, strings.Fields(cmd)); err != nil {
		o.t.Fatalf("%s: %v\n%s", cmd, err, o.out.String())
	}
	return o.out.String()
}

func (o *operator) op(cmd string, signers ...string) string {
	o.t.Helper()
	m := queued.FindStringSubmatch(o.run("op " + cmd))
	if m == nil {
		o.t.Fatalf("op %s: nothing queued", cmd)
	}
	for _, k := range signers {
		o.run("sign " + m[1] + " -key " + k)
	}
	return m[1]
}

func (o *operator) submit(want ...string) {
	o.t.Helper()
	out := o.run("chain submit")
	for _, w := range want {
		if !strings.Contains(out, w+" applied") {
			o.t.Fatalf("submit: want %s applied:\n%s", w, out)
		}
	}
}

func (o *operator) wgKey() string {
	o.wg++
	return fmt.Sprintf("%064x", o.wg)
}

func TestOperatorScenarioOnChain(t *testing.T) {
	o := newOperator(t, "root-key", "a", "b", "n1", "c", "d", "honest", "thief", "ci", "ci1", "ci2", "e", "u", "phone")
	fields := strings.Fields(o.run("key show root-key"))
	raw, err := hex.DecodeString(fields[2])
	if err != nil {
		t.Fatal(err)
	}
	p, err := op.NewPubKey(sig.Ed25519, raw)
	if err != nil {
		t.Fatal(err)
	}
	c := newClusterOf(t, 4, 0, 0, p, nil)
	c.waitHeight(0, 2)
	cfg := cmtcfg.DefaultConfig()
	cfg.SetRoot(c.tn.Home(0))
	o.run("chain init -genesis " + cfg.GenesisFile() + " -rpc " + c.tn.RPC(1))
	o.op("grant -as root -subject a -label a -caps "+adminCaps+" -limit 2 -term 6d", "root-key", "a")
	o.op("grant -as root -subject b -label b -caps "+adminCaps+" -limit 2 -term 6d", "root-key", "b")
	o.submit("root:1", "root:2")
	o.op(fmt.Sprintf("enroll -as a -era root:1 -node n1 -wg %s -name n1 -area t1 -tags t1", o.wgKey()), "a", "n1")
	o.submit("a:1")
	o.op("revoke-era -as a -target root:1", "a")
	if out := o.run("op adopt -as b -era root:2 -facts a:1.0,a:1.1"); !strings.Contains(out, "node key") {
		t.Fatalf("adopt display:\n%s", out)
	}
	o.run("sign b:1 -key b")
	o.submit("b:1")
	out := o.run("chain show")
	if !strings.Contains(out, "node a:1.0 n1 in force") {
		t.Fatalf("the adopted node must stay in force:\n%s", out)
	}
	o.op("grant -as root -subject d -label d -caps "+adminCaps+" -limit 2 -term 6d", "root-key", "d")
	o.op("grant -as root -subject c -label c -caps "+adminCaps+" -limit 2 -term 6d -guards d", "root-key", "c")
	o.submit("root:3", "root:4")
	o.op(fmt.Sprintf("enroll -as c -era root:4 -node honest -wg %s -name honest -area t1 -tags t1", o.wgKey()), "c", "honest")
	o.op(fmt.Sprintf("enroll -as c -era root:4 -node thief -wg %s -name thief -area t1 -tags t1", o.wgKey()), "c", "thief")
	o.op("allow -as c -era root:4 -from t1 -to t1 -ports tcp:22", "c")
	o.submit("c:1", "c:2", "c:3")
	o.op("revoke-era -as d -target root:4", "d")
	o.op("revoke-subject -as root -subject c", "root-key")
	o.run("chain submit")
	o.op("adopt -as d -era root:3 -facts c:1.0,c:1.1", "d")
	o.submit("d:1")
	out = o.run("chain show")
	if !strings.Contains(out, "node c:1.0 honest in force") || strings.Contains(out, "node c:2.0 thief in force") ||
		strings.Contains(out, "allow c:3.0 in force") {
		t.Fatalf("guard scenario:\n%s", out)
	}
	o.op("invite -as b -era root:2 -key ci -owner t1 -tags t1 -uses 2", "b", "ci")
	o.submit("b:2")
	o.op(fmt.Sprintf("enroll-invite -invite ci -node ci1 -wg %s -name ci1", o.wgKey()), "ci", "ci1")
	o.submit("ci:1")
	if out := o.run("chain show"); !strings.Contains(out, "node ci:1.0 ci1 in force") {
		t.Fatalf("CI node:\n%s", out)
	}
	o.op("grant -as root -subject e -label e -caps "+adminCaps+" -limit 2 -term 25s", "root-key", "e")
	o.submit("root:5")
	o.op("grant -as e -era root:5 -subject u -label u -caps enroll-own:t1/*,rule:t1/* -limit 1 -term 25s", "e", "u")
	o.submit("e:1")
	o.op(fmt.Sprintf("enroll -as u -era e:1 -node phone -wg %s -name phone -personal -tags t1", o.wgKey()), "u", "phone")
	o.submit("u:1")
	deadline := time.Now().Add(60 * time.Second)
	for strings.Contains(o.run("chain show"), "node u:1.0 phone in force") {
		if time.Now().After(deadline) {
			t.Fatal("the phone must be out of force after the terms")
		}
		time.Sleep(time.Second)
	}
	o.op("grant -as root -subject e -caps "+adminCaps+" -limit 2 -term 9d", "root-key", "e")
	o.submit("root:6")
	o.op("grant -as e -era root:6 -subject u -caps enroll-own:t1/*,rule:t1/* -limit 1 -term 8d", "e", "u")
	o.submit("e:2")
	o.op("adopt -as u -era e:2 -facts u:1.0,u:1.1", "u")
	o.submit("u:2")
	if out := o.run("chain show"); !strings.Contains(out, "node u:1.0 phone in force") {
		t.Fatalf("the adopted phone must be in force:\n%s", out)
	}
	top := c.height(1)
	c.waitHeight(0, top+1)
	o.run("chain sync")
	c.sameHashes(top, 0, 1, 2, 3)
}
