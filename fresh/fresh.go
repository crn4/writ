package fresh

type BootID [16]byte

type Head struct {
	Height uint64
	Time   uint64
}
