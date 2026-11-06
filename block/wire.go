package block

import (
	"errors"
	"unsafe"

	"github.com/crn4/writ/codec"
)

const (
	headerItems = 16
	idItems     = 3
	commitItems = 4
	sigItems    = 5
	absentItems = 1
	recordItems = 3
)

var ErrWire = errors.New("block: undecodable header or commit")

const (
	RecordCost = int(unsafe.Sizeof(Record{}))
	sigCost    = int(unsafe.Sizeof(Sig{}))
	txCost     = int(unsafe.Sizeof([]byte(nil)))
)

func grow[T any](s []T, n, limit int) []T {
	if n = min(n, limit); cap(s) < n {
		return make([]T, 0, n)
	}
	return s
}

func spend(budget *int, cost int) bool {
	if *budget < cost {
		return false
	}
	*budget -= cost
	return true
}

func AppendID(dst []byte, id *ID) []byte {
	dst = codec.AppendArray(dst, idItems)
	dst = codec.AppendBytes(dst, id.Hash)
	dst = codec.AppendUint(dst, uint64(id.Parts.Total))
	return codec.AppendBytes(dst, id.Parts.Hash)
}

func AppendHeader(dst []byte, h *Header) []byte {
	dst = codec.AppendArray(dst, headerItems)
	dst = codec.AppendUint(dst, h.Block)
	dst = codec.AppendUint(dst, h.App)
	dst = codec.AppendBytes(dst, h.ChainID)
	dst = codec.AppendUint(dst, uint64(h.Height))
	dst = appendTimeWire(dst, h.Time)
	dst = AppendID(dst, &h.LastBlock)
	for _, b := range [...][]byte{h.LastCommit, h.Data, h.Validators, h.NextValidators, h.Consensus, h.AppHash, h.LastResults, h.Evidence, h.Proposer} {
		dst = codec.AppendBytes(dst, b)
	}
	return dst
}

func AppendCommit(dst []byte, c *Commit) []byte {
	dst = codec.AppendArray(dst, commitItems)
	dst = codec.AppendUint(dst, uint64(c.Height))
	dst = codec.AppendUint(dst, uint64(c.Round))
	dst = AppendID(dst, &c.BlockID)
	dst = codec.AppendArray(dst, uint64(len(c.Sigs)))
	for i := range c.Sigs {
		s := &c.Sigs[i]
		if s.Flag == FlagAbsent {
			dst = codec.AppendArray(dst, absentItems)
			dst = codec.AppendUint(dst, uint64(s.Flag))
			continue
		}
		dst = codec.AppendArray(dst, sigItems)
		dst = codec.AppendUint(dst, uint64(s.Flag))
		dst = codec.AppendBytes(dst, s.Address)
		dst = appendTimeWire(dst, s.Time)
		dst = codec.AppendBytes(dst, s.Signature)
	}
	return dst
}

func DecodeID(d *codec.Decoder, id *ID) error {
	if d.ArrayOf(idItems) != nil {
		return ErrWire
	}
	var err error
	if id.Hash, err = d.Bytes(); err != nil {
		return ErrWire
	}
	if id.Parts.Total, err = d.Uint32(); err != nil {
		return ErrWire
	}
	if id.Parts.Hash, err = d.Bytes(); err != nil {
		return ErrWire
	}
	return nil
}

func appendTimeWire(dst []byte, t Time) []byte {
	return codec.AppendUint(codec.AppendUint(dst, uint64(t.Seconds-MinSeconds)), uint64(t.Nanos))
}

func decodeTime(d *codec.Decoder, t *Time) error {
	s, err := d.Uint()
	if err != nil || s > MaxSeconds-MinSeconds {
		return ErrWire
	}
	n, err := d.Uint32()
	if err != nil {
		return ErrWire
	}
	*t = Time{Seconds: int64(s) + MinSeconds, Nanos: n}
	if !t.Valid() {
		return ErrWire
	}
	return nil
}

func decodeInt(d *codec.Decoder, limit uint64) (uint64, error) {
	v, err := d.Uint()
	if err != nil || v > limit {
		return 0, ErrWire
	}
	return v, nil
}

func DecodeHeader(d *codec.Decoder, h *Header) error {
	if d.ArrayOf(headerItems) != nil {
		return ErrWire
	}
	var err error
	if h.Block, err = d.Uint(); err != nil {
		return ErrWire
	}
	if h.App, err = d.Uint(); err != nil {
		return ErrWire
	}
	if h.ChainID, err = d.Bytes(); err != nil {
		return ErrWire
	}
	height, err := decodeInt(d, maxInt64)
	if err != nil {
		return err
	}
	h.Height = int64(height)
	if err := decodeTime(d, &h.Time); err != nil {
		return err
	}
	if err := DecodeID(d, &h.LastBlock); err != nil {
		return err
	}
	for _, f := range [...]*[]byte{&h.LastCommit, &h.Data, &h.Validators, &h.NextValidators, &h.Consensus, &h.AppHash, &h.LastResults, &h.Evidence, &h.Proposer} {
		if *f, err = d.Bytes(); err != nil {
			return ErrWire
		}
	}
	return nil
}

func DecodeCommit(d *codec.Decoder, c *Commit, budget *int) error {
	if d.ArrayOf(commitItems) != nil {
		return ErrWire
	}
	height, err := decodeInt(d, maxInt64)
	if err != nil {
		return err
	}
	round, err := decodeInt(d, maxInt32)
	if err != nil {
		return err
	}
	c.Height, c.Round = int64(height), int32(round)
	if err := DecodeID(d, &c.BlockID); err != nil {
		return err
	}
	n, err := d.Array()
	if err != nil {
		return ErrWire
	}
	c.Sigs = grow(c.Sigs[:0], n, *budget/sigCost)
	for range n {
		var s Sig
		if !spend(budget, sigCost) {
			return ErrWire
		}
		if err := decodeSig(d, &s); err != nil {
			return err
		}
		c.Sigs = append(c.Sigs, s)
	}
	return nil
}

func decodeSig(d *codec.Decoder, s *Sig) error {
	items, err := d.Array()
	if err != nil {
		return ErrWire
	}
	flag, err := d.Uint()
	if err != nil || flag > uint64(FlagNil) {
		return ErrWire
	}
	s.Flag = Flag(flag)
	switch {
	case items == absentItems && s.Flag == FlagAbsent:
		return nil
	case items != sigItems || s.Flag != FlagCommit && s.Flag != FlagNil:
		return ErrWire
	}
	if s.Address, err = d.Bytes(); err != nil {
		return ErrWire
	}
	if err := decodeTime(d, &s.Time); err != nil {
		return err
	}
	if s.Signature, err = d.Bytes(); err != nil {
		return ErrWire
	}
	return nil
}

type Record struct {
	Header Header
	Commit Commit
	Txs    [][]byte
}

func AppendRecord(dst []byte, h *Header, c *Commit, txs [][]byte) []byte {
	dst = codec.AppendArray(dst, recordItems)
	dst = AppendHeader(dst, h)
	dst = AppendCommit(dst, c)
	dst = codec.AppendArray(dst, uint64(len(txs)))
	for _, tx := range txs {
		dst = codec.AppendBytes(dst, tx)
	}
	return dst
}

func DecodeRecord(d *codec.Decoder, r *Record, budget *int) error {
	if !spend(budget, RecordCost) || d.ArrayOf(recordItems) != nil {
		return ErrWire
	}
	if err := DecodeHeader(d, &r.Header); err != nil {
		return err
	}
	if err := DecodeCommit(d, &r.Commit, budget); err != nil {
		return err
	}
	n, err := d.Array()
	if err != nil {
		return ErrWire
	}
	r.Txs = grow(r.Txs[:0], n, *budget/txCost)
	for range n {
		if !spend(budget, txCost) {
			return ErrWire
		}
		tx, err := d.Bytes()
		if err != nil {
			return ErrWire
		}
		r.Txs = append(r.Txs, tx)
	}
	return nil
}
