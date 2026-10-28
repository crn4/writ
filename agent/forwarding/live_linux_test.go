//go:build live

package forwarding

import (
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/crn4/writ/params"
)

func TestLiveInstall(t *testing.T) {
	c := &Config{Interface: "writ9", Network: params.ULA{0xfd, 1, 2, 3, 4, 5}, MTU: 1280, SNAT: true, Mark: 0x2000}
	os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("0"), 0)
	os.WriteFile("/proc/sys/net/ipv4/conf/all/accept_redirects", []byte("0"), 0)
	state := t.TempDir() + "/state"
	in, err := Install(c, state, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("nft", "list", "table", "inet", "writ").CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := read("/proc/sys/net/ipv4/ip_forward"); v != "1" {
		t.Fatalf("ip_forward %s", v)
	}
	crashed, err := Install(c, state, 5*time.Second)
	if err != nil {
		t.Fatalf("an install after a crash: %v", err)
	}
	if err := crashed.Remove(); err != nil {
		t.Fatal(err)
	}
	if v, _ := read("/proc/sys/net/ipv4/ip_forward"); v != "0" {
		t.Fatalf("a crash made forwarding the value to restore: %s", v)
	}
	if v, _ := read("/proc/sys/net/ipv4/conf/all/accept_redirects"); v != "0" {
		t.Fatalf("turning forwarding off again left accept_redirects %s", v)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatal("the state file outlived Remove")
	}
	in.set = nil
	if err := in.Remove(); err != nil {
		t.Fatal(err)
	}
	if v, _ := read("/proc/sys/net/ipv4/ip_forward"); v != "0" {
		t.Fatalf("ip_forward not restored: %s", v)
	}
	if out, err := exec.Command("nft", "list", "table", "inet", "writ").CombinedOutput(); err == nil {
		t.Fatalf("the table outlived Remove: %s", out)
	}
}
