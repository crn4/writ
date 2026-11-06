package block

import (
	"crypto/sha256"
	"encoding/binary"
)

const (
	leafPrefix  = 0x00
	innerPrefix = 0x01
	leafBuffer  = 160
	headerLeafs = 14

	wireVarint  = 0
	wireFixed64 = 1
	wireBytes   = 2

	precommit = 2
)

var emptyHash = sha256.Sum256(nil)

func appendVarint(dst []byte, v uint64) []byte {
	return binary.AppendUvarint(dst, v)
}

func appendTag(dst []byte, field, wire byte) []byte {
	return append(dst, field<<3|wire)
}

func appendUintField(dst []byte, field byte, v uint64) []byte {
	if v == 0 {
		return dst
	}
	return appendVarint(appendTag(dst, field, wireVarint), v)
}

func appendBytesField(dst []byte, field byte, b []byte) []byte {
	if len(b) == 0 {
		return dst
	}
	return append(appendVarint(appendTag(dst, field, wireBytes), uint64(len(b))), b...)
}

func appendFixedField(dst []byte, field byte, v uint64) []byte {
	if v == 0 {
		return dst
	}
	return binary.LittleEndian.AppendUint64(appendTag(dst, field, wireFixed64), v)
}

func uvarintSize(v uint64) int {
	n := 1
	for ; v >= 0x80; v >>= 7 {
		n++
	}
	return n
}

func fieldSize(v uint64) int {
	if v == 0 {
		return 0
	}
	return 1 + uvarintSize(v)
}

func bytesFieldSize(b []byte) int {
	if len(b) == 0 {
		return 0
	}
	return 1 + uvarintSize(uint64(len(b))) + len(b)
}

func timeSize(t Time) int {
	return fieldSize(uint64(t.Seconds)) + fieldSize(uint64(t.Nanos))
}

func appendTime(dst []byte, t Time) []byte {
	return appendUintField(appendUintField(dst, 1, uint64(t.Seconds)), 2, uint64(t.Nanos))
}

func appendMessageField(dst []byte, field byte, size int) []byte {
	return appendVarint(appendTag(dst, field, wireBytes), uint64(size))
}

func partsSize(p *PartSet) int {
	return fieldSize(uint64(p.Total)) + bytesFieldSize(p.Hash)
}

func idSize(id *ID) int {
	ps := partsSize(&id.Parts)
	return bytesFieldSize(id.Hash) + 1 + uvarintSize(uint64(ps)) + ps
}

func appendID(dst []byte, id *ID) []byte {
	dst = appendBytesField(dst, 1, id.Hash)
	dst = appendMessageField(dst, 2, partsSize(&id.Parts))
	dst = appendUintField(dst, 1, uint64(id.Parts.Total))
	return appendBytesField(dst, 2, id.Parts.Hash)
}

func leafHash(enc []byte) [HashSize]byte {
	return sha256.Sum256(enc)
}

func innerHash(l, r *[HashSize]byte) [HashSize]byte {
	var b [1 + 2*HashSize]byte
	b[0] = innerPrefix
	copy(b[1:], l[:])
	copy(b[1+HashSize:], r[:])
	return sha256.Sum256(b[:])
}

func merkleRoot(leaves [][HashSize]byte) [HashSize]byte {
	n := len(leaves)
	if n == 0 {
		return emptyHash
	}
	for n > 1 {
		w := 0
		for r := 0; r < n; r += 2 {
			if r+1 < n {
				leaves[w] = innerHash(&leaves[r], &leaves[r+1])
			} else {
				leaves[w] = leaves[r]
			}
			w++
		}
		n = w
	}
	return leaves[0]
}

func leafStart(buf *[leafBuffer]byte) []byte {
	buf[0] = leafPrefix
	return buf[:1:leafBuffer]
}

func (h *Header) Hash() ([HashSize]byte, bool) {
	if len(h.Validators) == 0 || !h.Time.Valid() {
		return [HashSize]byte{}, false
	}
	var leaves [headerLeafs][HashSize]byte
	var buf [leafBuffer]byte
	leaves[0] = leafHash(appendUintField(appendUintField(leafStart(&buf), 1, h.Block), 2, h.App))
	leaves[1] = leafHash(appendBytesField(leafStart(&buf), 1, h.ChainID))
	leaves[2] = leafHash(appendUintField(leafStart(&buf), 1, uint64(h.Height)))
	leaves[3] = leafHash(appendTime(leafStart(&buf), h.Time))
	leaves[4] = leafHash(appendID(leafStart(&buf), &h.LastBlock))
	for i, b := range [...][]byte{h.LastCommit, h.Data, h.Validators, h.NextValidators, h.Consensus, h.AppHash, h.LastResults, h.Evidence, h.Proposer} {
		leaves[5+i] = leafHash(appendBytesField(leafStart(&buf), 1, b))
	}
	return merkleRoot(leaves[:]), true
}

func DataHash(txs [][]byte) [HashSize]byte {
	var small [16][HashSize]byte
	leaves := small[:0]
	if len(txs) > len(small) {
		leaves = make([][HashSize]byte, 0, len(txs))
	}
	var b [1 + HashSize]byte
	b[0] = leafPrefix
	for _, tx := range txs {
		s := sha256.Sum256(tx)
		copy(b[1:], s[:])
		leaves = append(leaves, sha256.Sum256(b[:]))
	}
	return merkleRoot(leaves)
}

func appendValidator(dst []byte, key *[KeySize]byte) []byte {
	dst = appendMessageField(dst, 1, 2+KeySize)
	dst = appendBytesField(dst, 1, key[:])
	return appendUintField(dst, 2, 1)
}

func voteSize(chainID []byte, c *Commit, t Time) int {
	n := 2
	if c.Height != 0 {
		n += 9
	}
	if c.Round != 0 {
		n += 9
	}
	if !c.BlockID.IsZero() {
		s := idSize(&c.BlockID)
		n += 1 + uvarintSize(uint64(s)) + s
	}
	ts := timeSize(t)
	n += 1 + uvarintSize(uint64(ts)) + ts
	return n + bytesFieldSize(chainID)
}

func AppendSignBytes(dst []byte, chainID []byte, c *Commit, t Time) []byte {
	dst = appendVarint(dst, uint64(voteSize(chainID, c, t)))
	dst = appendUintField(dst, 1, precommit)
	dst = appendFixedField(dst, 2, uint64(c.Height))
	dst = appendFixedField(dst, 3, uint64(c.Round))
	if !c.BlockID.IsZero() {
		dst = appendMessageField(dst, 4, idSize(&c.BlockID))
		dst = appendID(dst, &c.BlockID)
	}
	dst = appendMessageField(dst, 5, timeSize(t))
	dst = appendTime(dst, t)
	return appendBytesField(dst, 6, chainID)
}
