package op

var reserved = [...]Prefix{
	{Addr: [16]byte{127}, Size: 4, Bits: 8},
	{Addr: [16]byte{224}, Size: 4, Bits: 4},
	{Addr: [16]byte{169, 254}, Size: 4, Bits: 16},
	{Addr: [16]byte{100, 64}, Size: 4, Bits: 10},
	{Addr: [16]byte{15: 1}, Size: 16, Bits: 128},
	{Addr: [16]byte{0xff}, Size: 16, Bits: 8},
	{Addr: [16]byte{0xfe, 0x80}, Size: 16, Bits: 10},
}

func Reserved() [len(reserved)]Prefix { return reserved }

var unroutable = [...]Prefix{
	{Addr: [16]byte{0}, Size: 4, Bits: 8},
	{Addr: [16]byte{240}, Size: 4, Bits: 4},
	{Addr: [16]byte{255, 255, 255, 255}, Size: 4, Bits: 32},
	{Size: 16, Bits: 128},
	{Addr: [16]byte{10: 0xff, 11: 0xff}, Size: 16, Bits: 96},
}

func Unroutable() [len(unroutable)]Prefix { return unroutable }
