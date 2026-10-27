//go:build live

package netwatch

func liveAddress() ([]string, []string) {
	return []string{"sh", "-c", "ip link add wnw0 type dummy && ip addr add 192.0.2.77/32 dev wnw0 && ip link set wnw0 up"}, []string{"ip", "link", "del", "wnw0"}
}
