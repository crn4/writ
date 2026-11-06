package block

import (
	"bytes"
	"errors"
)

const (
	HashSize         = 32
	AddressSize      = 20
	KeySize          = 32
	SignatureSize    = 64
	MaxChainIDSize   = 50
	MaxSignatureSize = 3309
	Protocol         = 11
	MinSeconds       = -62135596800
	MaxSeconds       = 253402300799
	maxInt64         = 1<<63 - 1
	maxInt32         = 1<<31 - 1
	nanosPerSecond   = 1_000_000_000
)

var (
	ErrHeader     = errors.New("block: invalid header")
	ErrCommit     = errors.New("block: invalid commit")
	ErrChain      = errors.New("block: the header belongs to another chain")
	ErrMismatch   = errors.New("block: the commit is not for this header")
	ErrValidators = errors.New("block: the header names another validator set")
	ErrSet        = errors.New("block: invalid validator set")
	ErrAddress    = errors.New("block: a signature is not from the validator at its index")
	ErrSignature  = errors.New("block: a signature does not verify")
	ErrQuorum     = errors.New("block: the commit has no more than two thirds of the voting power")
)

type Flag uint8

const (
	FlagAbsent Flag = 1
	FlagCommit Flag = 2
	FlagNil    Flag = 3
)

type Time struct {
	Seconds int64
	Nanos   uint32
}

func (t Time) Valid() bool {
	return t.Seconds >= MinSeconds && t.Seconds <= MaxSeconds && t.Nanos < nanosPerSecond
}

func (t Time) After(u Time) bool {
	return t.Seconds > u.Seconds || t.Seconds == u.Seconds && t.Nanos > u.Nanos
}

func (t Time) IsZero() bool {
	return t == Time{}
}

type PartSet struct {
	Total uint32
	Hash  []byte
}

type ID struct {
	Hash  []byte
	Parts PartSet
}

func (id *ID) IsZero() bool {
	return len(id.Hash) == 0 && id.Parts.Total == 0 && len(id.Parts.Hash) == 0
}

func (id *ID) Equal(o *ID) bool {
	return bytes.Equal(id.Hash, o.Hash) && id.Parts.Total == o.Parts.Total && bytes.Equal(id.Parts.Hash, o.Parts.Hash)
}

func (id *ID) valid() bool {
	return hashOrEmpty(id.Hash) && hashOrEmpty(id.Parts.Hash)
}

type Header struct {
	Block          uint64
	App            uint64
	ChainID        []byte
	Height         int64
	Time           Time
	LastBlock      ID
	LastCommit     []byte
	Data           []byte
	Validators     []byte
	NextValidators []byte
	Consensus      []byte
	AppHash        []byte
	LastResults    []byte
	Evidence       []byte
	Proposer       []byte
}

func (h *Header) Validate() error {
	if h.Block != Protocol || len(h.ChainID) > MaxChainIDSize || h.Height <= 0 || !h.Time.Valid() || !h.LastBlock.valid() ||
		!hashOrEmpty(h.LastCommit) || !hashOrEmpty(h.Data) || !hashOrEmpty(h.Evidence) || len(h.Proposer) != AddressSize ||
		!hashOrEmpty(h.Validators) || !hashOrEmpty(h.NextValidators) || !hashOrEmpty(h.Consensus) || !hashOrEmpty(h.LastResults) {
		return ErrHeader
	}
	return nil
}

type Sig struct {
	Flag      Flag
	Address   []byte
	Time      Time
	Signature []byte
}

func (s *Sig) Validate() error {
	switch s.Flag {
	case FlagAbsent:
		if len(s.Address) != 0 || !s.Time.IsZero() || len(s.Signature) != 0 {
			return ErrCommit
		}
	case FlagCommit, FlagNil:
		if len(s.Address) != AddressSize || !s.Time.Valid() || len(s.Signature) == 0 || len(s.Signature) > MaxSignatureSize {
			return ErrCommit
		}
	default:
		return ErrCommit
	}
	return nil
}

type Commit struct {
	Height  int64
	Round   int32
	BlockID ID
	Sigs    []Sig
}

func (c *Commit) Validate() error {
	if c.Height < 0 || c.Round < 0 {
		return ErrCommit
	}
	if c.Height == 0 {
		return nil
	}
	if c.BlockID.IsZero() || len(c.Sigs) == 0 {
		return ErrCommit
	}
	for i := range c.Sigs {
		if err := c.Sigs[i].Validate(); err != nil {
			return err
		}
	}
	return nil
}

func hashOrEmpty(b []byte) bool {
	return len(b) == 0 || len(b) == HashSize
}

func CheckSigned(chainID []byte, h *Header, c *Commit) ([HashSize]byte, error) {
	if err := h.Validate(); err != nil {
		return [HashSize]byte{}, err
	}
	if err := c.Validate(); err != nil {
		return [HashSize]byte{}, err
	}
	if !bytes.Equal(h.ChainID, chainID) {
		return [HashSize]byte{}, ErrChain
	}
	hash, ok := h.Hash()
	if c.Height != h.Height || !ok || !bytes.Equal(c.BlockID.Hash, hash[:]) {
		return [HashSize]byte{}, ErrMismatch
	}
	return hash, nil
}

func VerifySigned(chainID []byte, h *Header, c *Commit, v *Validators) ([HashSize]byte, error) {
	hash, err := CheckSigned(chainID, h, c)
	if err != nil {
		return [HashSize]byte{}, err
	}
	if !v.Names(h.Validators) {
		return [HashSize]byte{}, ErrValidators
	}
	return hash, v.tally(chainID, c)
}
