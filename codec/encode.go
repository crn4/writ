package codec

import "encoding/binary"

const (
	majorUint  byte = 0 << 5
	majorBytes byte = 2 << 5
	majorText  byte = 3 << 5
	majorArray byte = 4 << 5
	majorMask  byte = 7 << 5
	infoMask   byte = 0x1f

	info8  byte = 24
	info16 byte = 25
	info32 byte = 26
	info64 byte = 27

	simpleFalse byte = 0xf4
	simpleTrue  byte = 0xf5
	simpleNull  byte = 0xf6
)

func AppendUint(dst []byte, v uint64) []byte {
	return appendHead(dst, majorUint, v)
}

func AppendBytes(dst, b []byte) []byte {
	return append(AppendBytesHead(dst, uint64(len(b))), b...)
}

func AppendBytesHead(dst []byte, n uint64) []byte {
	return appendHead(dst, majorBytes, n)
}

func AppendLabel(dst, s []byte) []byte {
	return append(appendHead(dst, majorText, uint64(len(s))), s...)
}

func AppendArray(dst []byte, n uint64) []byte {
	return appendHead(dst, majorArray, n)
}

func AppendBool(dst []byte, v bool) []byte {
	if v {
		return append(dst, simpleTrue)
	}
	return append(dst, simpleFalse)
}

func AppendNull(dst []byte) []byte {
	return append(dst, simpleNull)
}

func appendHead(dst []byte, major byte, v uint64) []byte {
	switch {
	case v < uint64(info8):
		return append(dst, major|byte(v))
	case v <= 0xff:
		return append(dst, major|info8, byte(v))
	case v <= 0xffff:
		return binary.BigEndian.AppendUint16(append(dst, major|info16), uint16(v))
	case v <= 0xffffffff:
		return binary.BigEndian.AppendUint32(append(dst, major|info32), uint32(v))
	default:
		return binary.BigEndian.AppendUint64(append(dst, major|info64), v)
	}
}
