package forwarding

import (
	"bytes"
	"encoding/hex"
	"flag"
	"os"
	"testing"

	"github.com/crn4/writ/params"
)

var update = flag.Bool("update", false, "rewrite the golden ruleset after checking it against the kernel (live test)")

func live() *Config {
	return &Config{Interface: "writ9", Network: params.ULA{0xfd, 1, 2, 3, 4, 5}, MTU: 1280, SNAT: true, Mark: 0x2000}
}

func TestRulesetGolden(t *testing.T) {
	isolated := live()
	isolated.Isolate4, isolated.Isolate6 = true, true
	for file, c := range map[string]*Config{"testdata/gateway.batch": live(), "testdata/gateway-isolated.batch": isolated} {
		got := []byte(hex.Dump(Batch(c, 1).Bytes()))
		if *update {
			if err := os.WriteFile(file, got, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s changed: check it in a container (TestLiveInstall, TestLiveGateway) and run with -update", file)
		}
	}
}

func TestRulesetWithoutSNAT(t *testing.T) {
	c := live()
	with := Batch(c, 1).Bytes()
	c.SNAT = false
	without := Batch(c, 1).Bytes()
	if !bytes.Contains(with, []byte("masq\x00")) || bytes.Contains(without, []byte("masq\x00")) {
		t.Fatal("masquerade does not follow gateway.snat")
	}
	c.MTU = 1400
	if bytes.Equal(Batch(c, 1).Bytes(), without) {
		t.Fatal("the MSS clamp ignores the MTU")
	}
}
