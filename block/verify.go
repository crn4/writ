package block

import (
	"bytes"
	"crypto/sha256"
	"slices"

	"github.com/hdevalence/ed25519consensus"
)

const voteBuffer = 256

type Validators struct {
	keys  [][KeySize]byte
	addrs [][AddressSize]byte
	hash  [HashSize]byte
}

func Address(key *[KeySize]byte) [AddressSize]byte {
	s := sha256.Sum256(key[:])
	return [AddressSize]byte(s[:AddressSize])
}

func NewValidators(keys [][KeySize]byte) (*Validators, error) {
	if len(keys) == 0 {
		return nil, ErrSet
	}
	v := &Validators{keys: slices.Clone(keys), addrs: make([][AddressSize]byte, len(keys))}
	order := make([]int, len(keys))
	for i := range keys {
		order[i] = i
	}
	addrs := make([][AddressSize]byte, len(keys))
	for i := range keys {
		addrs[i] = Address(&keys[i])
	}
	slices.SortFunc(order, func(a, b int) int { return bytes.Compare(addrs[a][:], addrs[b][:]) })
	for i, j := range order {
		v.keys[i], v.addrs[i] = keys[j], addrs[j]
		if i > 0 && v.addrs[i] == v.addrs[i-1] {
			return nil, ErrSet
		}
	}
	leaves := make([][HashSize]byte, len(keys))
	var buf [leafBuffer]byte
	for i := range v.keys {
		leaves[i] = leafHash(appendValidator(leafStart(&buf), &v.keys[i]))
	}
	v.hash = merkleRoot(leaves)
	return v, nil
}

func (v *Validators) Len() int { return len(v.keys) }

func (v *Validators) Hash() [HashSize]byte { return v.hash }

func (v *Validators) Names(hash []byte) bool { return bytes.Equal(hash, v.hash[:]) }

func (v *Validators) Verify(chainID []byte, id *ID, height int64, c *Commit) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if height < 1 || height != c.Height || !id.Equal(&c.BlockID) {
		return ErrMismatch
	}
	return v.tally(chainID, c)
}

func (v *Validators) tally(chainID []byte, c *Commit) error {
	if len(c.Sigs) != len(v.keys) || !c.BlockID.valid() {
		return ErrCommit
	}
	needed := int64(len(v.keys)) * 2 / 3
	var tallied int64
	var buf [voteBuffer]byte
	for i := range c.Sigs {
		s := &c.Sigs[i]
		if s.Flag != FlagCommit {
			continue
		}
		if !bytes.Equal(s.Address, v.addrs[i][:]) {
			return ErrAddress
		}
		msg := AppendSignBytes(buf[:0], chainID, c, s.Time)
		if !ed25519consensus.Verify(v.keys[i][:], msg, s.Signature) {
			return ErrSignature
		}
		tallied++
		if tallied > needed {
			return nil
		}
	}
	return ErrQuorum
}
