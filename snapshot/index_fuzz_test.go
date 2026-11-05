package snapshot

import (
	"errors"
	"slices"
	"testing"

	"github.com/crn4/writ/internal/opgen"
)

var indexErrors = []error{ErrOpDecode, ErrOpChain, ErrOpNotAfter, ErrOpKind, ErrOpAuthor, ErrOpCounter, ErrOpDuplicate, ErrOpRef,
	ErrOpKey, ErrTimeline, ErrControlEnd, ErrGenesisDoc, ErrSequence, ErrPage, ErrLimit}

func mutateInput(in *snapInput, b []byte) {
	for len(b) >= 3 && len(in.entries) > 0 {
		i := int(b[1]) % len(in.entries)
		v := int(b[2])
		switch b[0] % 6 {
		case 0:
			in.entries = slices.Delete(in.entries, i, i+1)
		case 1:
			in.entries = slices.Insert(in.entries, i, in.entries[i])
		case 2:
			tx := slices.Clone(in.entries[i].Tx)
			tx[v%len(tx)] ^= byte(1 << (v % 8))
			in.entries[i].Tx = tx
		case 3:
			if n := v % len(in.entries[i].Tx); n > 0 {
				in.entries[i].Tx = in.entries[i].Tx[:n]
			}
		case 4:
			if i+1 < len(in.entries) {
				in.entries[i].Tx, in.entries[i+1].Tx = in.entries[i+1].Tx, in.entries[i].Tx
			}
		case 5:
			in.control = append(in.control, in.entries[i])
			slices.SortStableFunc(in.control, func(a, b Entry) int { return int(a.Height) - int(b.Height) })
			in.entries = slices.Delete(in.entries, i, i+1)
		}
		b = b[3:]
	}
}

func FuzzIndex(f *testing.F) {
	ls := loadInput(f, opgen.Churn, 50, 300)
	f.Add([]byte{})
	f.Add([]byte{0, 5, 0})
	f.Add([]byte{1, 7, 0, 2, 9, 40})
	f.Add([]byte{4, 3, 0, 5, 11, 0, 3, 20, 17})
	p := DefaultParams()
	var ix Index
	f.Fuzz(func(t *testing.T, b []byte) {
		in := ls.in.clone()
		mutateInput(in, b)
		file, err := in.file(t, ls.st, &p)
		if err != nil {
			return
		}
		err = ix.Build(ls.st, &file, &p)
		if len(b) < 3 && err != nil {
			t.Fatalf("the honest history is refused: %v", err)
		}
		if err == nil {
			if ix.Len() != len(in.entries)+len(in.control) {
				t.Fatalf("%d ops indexed of %d", ix.Len(), len(in.entries)+len(in.control))
			}
			return
		}
		for _, want := range indexErrors {
			if errors.Is(err, want) {
				return
			}
		}
		t.Fatalf("untyped error: %v", err)
	})
}
