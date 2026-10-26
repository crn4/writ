package netcfg

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestDarwinLayoutsMatchTheSystem(t *testing.T) {
	var h unix.RtMsghdr
	switch {
	case unix.SizeofRtMsghdr != rtMsghdrSize, unix.SizeofSockaddrInet6 != 28, unix.SizeofSockaddrInet4 != 16, unix.SizeofSockaddrDatalink != 20:
		t.Fatal("sizes")
	case unsafe.Offsetof(h.Index) != 4, unsafe.Offsetof(h.Flags) != 8, unsafe.Offsetof(h.Addrs) != 12, unsafe.Offsetof(h.Seq) != 20:
		t.Fatal("rt_msghdr offsets")
	case unix.AF_INET6 != darwinAFInet6, unix.AF_LINK != darwinAFLink, unix.RTM_VERSION != rtmVersion, unix.RTM_ADD != rtmAdd,
		unix.RTF_STATIC != rtfStatic, unix.RTA_NETMASK != rtaNetmask, unix.SIOCAIFADDR != 0x8040691a:
		t.Fatal("constants")
	}
	if err := Add("writ-none0", v6); err == nil {
		t.Fatal("configured an interface that does not exist")
	}
}
