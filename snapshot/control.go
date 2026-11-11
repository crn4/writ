package snapshot

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/regen"
)

const controlFields = 4

var (
	ErrControl      = errors.New("snapshot: malformed control part")
	ErrGenesis      = errors.New("snapshot: genesis document does not match its hash")
	ErrNotCanonical = errors.New("snapshot: the genesis document is not in its canonical form")
)

type RegenEntry struct {
	Height uint64
	Record *regen.Record
}

type Control struct {
	GenesisHash [sha256.Size]byte
	Genesis     []byte
	Regenesis   []RegenEntry
	Ops         []Entry
}

func (c *Control) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, controlFields)
	dst = codec.AppendBytes(dst, c.GenesisHash[:])
	dst = codec.AppendBytes(dst, c.Genesis)
	dst = codec.AppendArray(dst, uint64(len(c.Regenesis)))
	for i := range c.Regenesis {
		dst = codec.AppendArray(dst, 2)
		dst = codec.AppendUint(dst, c.Regenesis[i].Height)
		dst = codec.AppendBytes(dst, c.Regenesis[i].Record.Append(nil))
	}
	dst = codec.AppendArray(dst, uint64(len(c.Ops)))
	for i := range c.Ops {
		dst = appendEntry(dst, &c.Ops[i])
	}
	return dst
}

func (c *Control) Origin() (genesis.Genesis, []byte, error) {
	g, err := genesis.Parse(c.Genesis)
	if err != nil {
		return genesis.Genesis{}, nil, err
	}
	canon, err := genesis.Marshal(&g)
	if err != nil {
		return genesis.Genesis{}, nil, err
	}
	if sha256.Sum256(canon) != c.GenesisHash {
		return genesis.Genesis{}, nil, ErrNotCanonical
	}
	return g, canon, nil
}

func DecodeControl(b []byte, p *Params, bounds Bounds) (Control, error) {
	var c Control
	if len(b) > p.MaxControlBytes {
		return c, ErrLimit
	}
	if err := c.decode(b, p, bounds); err != nil {
		if errors.Is(err, ErrLimit) || errors.Is(err, ErrGenesis) || errors.Is(err, ErrSequence) {
			return Control{}, err
		}
		return Control{}, fmt.Errorf("%w: %w", ErrControl, err)
	}
	return c, nil
}

func (c *Control) decode(b []byte, p *Params, bounds Bounds) error {
	d := codec.NewDecoder(b)
	if err := d.ArrayOf(controlFields); err != nil {
		return err
	}
	if err := d.FixedBytes(c.GenesisHash[:]); err != nil {
		return err
	}
	var err error
	if c.Genesis, err = d.Bytes(); err != nil {
		return err
	}
	if len(c.Genesis) == 0 {
		return codec.ErrLength
	}
	if sha256.Sum256(c.Genesis) != c.GenesisHash {
		return ErrGenesis
	}
	if err := c.decodeRegenesis(&d, p, bounds); err != nil {
		return err
	}
	n, err := d.Array()
	if err != nil {
		return err
	}
	if n > p.MaxControlOps {
		return ErrLimit
	}
	if n > len(b)/minEntryBytes {
		return codec.ErrLength
	}
	c.Ops = make([]Entry, n)
	seq := sequence{bounds: bounds}
	for i := range c.Ops {
		if err := decodeEntry(&d, &c.Ops[i]); err != nil {
			return err
		}
		if !seq.next(c.Ops[i].Height, c.Ops[i].Time) {
			return ErrSequence
		}
	}
	return d.Done()
}

func (c *Control) decodeRegenesis(d *codec.Decoder, p *Params, bounds Bounds) error {
	n, err := d.Array()
	if err != nil {
		return err
	}
	if n > p.MaxRegenesis {
		return ErrLimit
	}
	lim := anchorLimits(p)
	c.Regenesis = make([]RegenEntry, n)
	prev := uint64(0)
	for i := range c.Regenesis {
		e := &c.Regenesis[i]
		if err := d.ArrayOf(2); err != nil {
			return err
		}
		if e.Height, err = d.Uint(); err != nil {
			return err
		}
		raw, err := d.Bytes()
		if err != nil {
			return err
		}
		if e.Record, err = regen.Decode(raw, &lim); err != nil {
			return err
		}
		if e.Height <= prev || e.Height >= bounds.Height || e.Record.Height != e.Height || e.Record.Number != uint64(i)+1 {
			return ErrSequence
		}
		prev = e.Height
	}
	return nil
}
