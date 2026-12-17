//go:build scale && linux

package scale

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

func selfSigned(t *testing.T) tls.Certificate {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "scale"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func smallReceiveBuffer(_, _ string, c syscall.RawConn) error {
	var err error
	c.Control(func(fd uintptr) { err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1) })
	return err
}

const clientRmem = "client tcp_rmem "

type written struct {
	done    bool
	elapsed time.Duration
	sent    int
	rmem    string
}

func TestHoldClient(t *testing.T) {
	addr := os.Getenv("SCALE_ADDR")
	if addr == "" {
		t.Skip("run by TestWriteBlocksForSlowReader")
	}
	rmem, _ := os.ReadFile("/proc/sys/net/ipv4/tcp_rmem")
	fmt.Printf("%s%s\n", clientRmem, strings.TrimSpace(string(rmem)))
	d := net.Dialer{}
	if os.Getenv("SCALE_RCVBUF") != "" {
		d.Control = smallReceiveBuffer
	}
	c, err := tls.DialWithDialer(&d, "tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(5 * time.Second)
}

func client(addr string) *exec.Cmd {
	args := []string{os.Args[0], "-test.run=^TestHoldClient$"}
	if ns := os.Getenv("SCALE_NETNS"); ns != "" {
		args = append([]string{"ip", "netns", "exec", ns}, args...)
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = append(os.Environ(), "SCALE_ADDR="+addr)
	return cmd
}

func writeTo(t *testing.T, ln net.Listener, size int, limit time.Duration) written {
	cmd := client(ln.Addr().String())
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted <- c
		}
	}()
	var raw net.Conn
	select {
	case raw = <-accepted:
	case err := <-exited:
		t.Fatalf("the client ended before it connected: %v", err)
	case <-time.After(10 * time.Second):
		cmd.Process.Kill()
		t.Fatal("the client did not connect in 10 s")
	}
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			cmd.Process.Kill()
			<-exited
		}
	}
	defer func() {
		stop()
		raw.Close()
	}()
	c := raw.(*tls.Conn)
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, size)
	c.SetWriteDeadline(time.Now().Add(limit))
	start := time.Now()
	n, err := c.Write(body)
	w := written{done: err == nil, elapsed: time.Since(start), sent: n}
	stop()
	for _, l := range strings.Split(out.String(), "\n") {
		if v, ok := strings.CutPrefix(l, clientRmem); ok {
			w.rmem = v
		}
	}
	return w
}

func TestWriteBlocksForSlowReader(t *testing.T) {
	listen := os.Getenv("SCALE_LISTEN")
	if listen == "" {
		listen = "127.0.0.1:0"
	}
	ln, err := tls.Listen("tcp", listen, &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	host, _ := os.Hostname()
	wmem, _ := os.ReadFile("/proc/sys/net/ipv4/tcp_wmem")
	rmem, _ := os.ReadFile("/proc/sys/net/ipv4/tcp_rmem")
	t.Logf("server host %s tcp_wmem %q tcp_rmem %q; client netns %q", host, strings.TrimSpace(string(wmem)), strings.TrimSpace(string(rmem)), os.Getenv("SCALE_NETNS"))
	clientShown := false
	for _, kib := range []int{16, 32, 64, 96, 128, 192, 256, 384, 512, 1024, 4096} {
		var line strings.Builder
		fmt.Fprintf(&line, "%5d KiB:", kib)
		for range 3 {
			r := writeTo(t, ln, kib<<10, 2*time.Second)
			if !clientShown {
				t.Logf("client tcp_rmem %q", r.rmem)
				clientShown = true
			}
			fmt.Fprintf(&line, "  done=%-5v %7.1f ms sent %7d", r.done, float64(r.elapsed.Microseconds())/1000, r.sent)
		}
		t.Log(line.String())
	}
}
