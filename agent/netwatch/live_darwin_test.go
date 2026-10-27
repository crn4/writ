//go:build live

package netwatch

func liveAddress() ([]string, []string) {
	return []string{"ifconfig", "lo0", "alias", "127.0.0.77", "up"}, []string{"ifconfig", "lo0", "-alias", "127.0.0.77"}
}
