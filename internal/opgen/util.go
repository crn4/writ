package opgen

import "github.com/crn4/writ/op"

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func Path(labels ...string) op.Path {
	return must(op.NewPath(labels...))
}

var acts = map[string]op.Action{"grant": op.ActGrant, "enroll": op.ActEnroll, "own": op.ActEnrollOwn, "invite": op.ActInvite,
	"rule": op.ActRule, "route": op.ActRoute, "pool": op.ActPool}

func Caps(cs []Cap) op.Caps {
	byAct := map[op.Action][]op.AreaItem{}
	var order []op.Action
	for _, c := range cs {
		a := acts[c.Act]
		if _, ok := byAct[a]; !ok {
			order = append(order, a)
		}
		byAct[a] = append(byAct[a], op.AreaItem{Path: Path(c.Area), Subtree: true})
	}
	out := make([]op.Cap, 0, len(order))
	for _, a := range order {
		out = append(out, op.Cap{Action: a, Area: must(op.NewArea(byAct[a]...))})
	}
	return must(op.NewCaps(out...))
}
