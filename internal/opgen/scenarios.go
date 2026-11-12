package opgen

import "github.com/crn4/writ/fold"

var (
	enr = []Cap{{"enroll", "t1"}, {"rule", "t1"}}
	own = []Cap{{"own", "t1"}, {"rule", "t1"}}
)

func withD(p P, d int) P {
	p.D = d
	return p
}

func withArea(p P, area string) P {
	p.Area = area
	return p
}

func withK(p P, k string) P {
	p.K = k
	return p
}

func pRevokeSubj(s string) P {
	p := PK("revokeSubj")
	p.Subj = s
	return p
}

func both(a, b []Cap) []Cap {
	return append(append([]Cap(nil), a...), b...)
}

func sNet(n *Net) {
	n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 8))
	n.Hon("A", PGrant(0, "U", enr, 2, 6))
	n.Hon("U", PEnroll(1, "", "n1"))
	n.Hon("U", PEnroll(1, "", "n2"))
	n.Hon("U", PAllow(1, "t1", "t1"))
}

func sAdoptPre(n *Net) {
	n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 10))
	n.Hon(Root, PGrant(NoEra, "B", Admin("t1"), 2, 6))
	n.Hon("A", PGrant(0, "U", enr, 1, 8))
	n.Hon(Root, PX("revokeEra", NoEra, 0))
}

func sPool(n *Net) {
	n.Hon(Root, PGrant(NoEra, "A", both(Admin("t1"), Admin("t2")), 3, 6))
	n.Hon("A", withK(PEnroll(0, "", "n1"), "pool"))
	n.Hon("A", withArea(PEnroll(0, "", "n2"), "t2"))
	n.Hon("A", PAllow(0, "t1", "t2"))
}

func ticks(n *Net, k int) {
	for range k {
		n.Tick()
	}
}

type Scenario struct {
	Name    string
	Run     func(*Net)
	Signed  int
	Applied int
}

var Scenarios = []Scenario{
	{"sNet", sNet, 5, 5},
	{"sRevoked", func(n *Net) { sNet(n); n.Hon("A", PX("revokeEra", 0, 1)) }, 6, 6},
	{"sRetired", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 1, 6))
		n.Hon("A", PEnroll(0, "", "n1"))
		n.Hon("A", PX("retire", 0, 1))
		n.Hon("A", PEnroll(0, "", "n2"))
	}, 4, 4},
	{"sAdopt", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 6))
		n.Hon(Root, PGrant(NoEra, "B", Admin("t1"), 2, 6))
		n.Hon("A", PGrant(0, "U", enr, 1, 6))
		n.Hon(Root, PX("revokeEra", NoEra, 0))
		n.Hon("B", PX("adoptEra", 1, 2))
	}, 5, 5},
	{"sRootRotated", func(n *Net) {
		n.Hon(Root, PK("rootKeys"))
		n.Thief(Root, 1, "T1", PGrant(NoEra, "B", Admin("t2"), 2, 4))
	}, 2, 1},
	{"sOldChain", func(n *Net) {
		n.Hon(Root, PK("regen"))
		n.Thief(Root, 1, "T1", PGrant(NoEra, "B", Admin("t2"), 2, 4))
	}, 2, 1},
	{"sPersonal", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 6))
		n.Hon("A", PGrant(0, "U", own, 2, 6))
		n.Hon("A", PEnroll(0, "", "n1"))
		n.Hon("U", PEnroll(1, "U", "n2"))
		n.Thief("A", 1, "", PAllow(0, "t1", "U"))
	}, 5, 4},
	{"sExtended", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 8))
		n.Hon("A", PGrant(0, "U", enr, 1, 2))
		n.Hon("A", withD(PX("extend", 0, 1), 5))
	}, 3, 3},
	{"sCosig", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 6))
		n.Thief("A", 1, "n1", PEnroll(0, "", "n1"))
	}, 2, 1},
	{"sWide", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Without(Admin("t1"), Cap{"pool", "t1"}), 2, 6))
		n.Thief("A", 1, "T1", PGrant(0, "U", []Cap{{"pool", "t1"}}, 1, 4))
	}, 2, 1},
	{"sDead", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 6))
		n.Hon(Root, PX("revokeEra", NoEra, 0))
		n.Thief("A", 1, "n3", PEnroll(0, "", "n3"))
	}, 3, 2},
	{"sTermNow", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 2))
		n.Tick()
		n.Thief("A", 1, "n3", PEnroll(0, "", "n3"))
		n.Thief(Root, 1, "", withD(PX("extend", NoEra, 0), 4))
	}, 3, 1},
	{"sChain", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 10))
		n.Hon(Root, PGrant(NoEra, "B", Admin("t1"), 2, 10))
		n.Thief("A", 1, "T1", PGrant(0, "U", enr, 1, 8))
		n.Hon(Root, PX("revokeEra", NoEra, 0))
		n.Tick()
		n.Thief("U", 1, "n3", PEnroll(2, "", "n3"))
		n.Hon("B", PX("adoptEra", 1, 2))
	}, 6, 5},
	{"sDeadExtend", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 10))
		n.Hon(Root, PGrant(NoEra, "B", Admin("t1"), 2, 10))
		n.Hon("A", PGrant(0, "U", enr, 1, 5))
		n.Hon(Root, PX("revokeEra", NoEra, 0))
		n.Tick()
		n.Thief("A", 1, "", withD(PX("extend", 0, 2), 4))
		n.Hon("B", PX("adoptEra", 1, 2))
	}, 6, 5},
	{"sExtendOther", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 6))
		n.Hon(Root, PGrant(NoEra, "B", Admin("t1"), 2, 2))
		n.Thief("A", 1, "", withD(PX("extend", 0, 1), 6))
	}, 3, 2},
	{"sForeign", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 6))
		n.Hon(Root, PGrant(NoEra, "B", Admin("t1"), 2, 6))
		n.Thief("A", 1, "n3", PEnroll(1, "", "n3"))
	}, 3, 2},
	{"sArea", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 6))
		n.Thief("A", 1, "n3", withArea(PEnroll(0, "", "n3"), "t2"))
	}, 2, 1},
	{"sDupKey", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 6))
		n.Thief("A", 1, "n3", PEnroll(0, "", "n3"))
		n.Thief("A", 1, "n3", PEnroll(0, "", "n3"))
	}, 3, 2},
	{"sDupKeyGone", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 6))
		n.Thief("A", 1, "n3", PEnroll(0, "", "n3"))
		n.Thief("A", 1, "", PX("retire", 0, 1))
		n.Thief("A", 1, "n3", PGrant(0, "U", enr, 1, 4))
	}, 4, 3},
	{"sDeadOld", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 10))
		n.Hon("A", PGrant(0, "U", enr, 2, 9))
		n.Hon("U", PEnroll(1, "", "n1"))
		n.Hon("A", PX("revokeEra", 0, 1))
		ticks(n, 4)
	}, 4, 4},
	{"sAdoptPre", sAdoptPre, 4, 4},
	{"sAdoptLate", func(n *Net) {
		sAdoptPre(n)
		ticks(n, 4)
		n.Thief(Root, 1, "", PX("adoptEra", NoEra, 2))
	}, 5, 4},
	{"sPool", sPool, 4, 4},
	{"sPoolRetracted", func(n *Net) { sPool(n); n.Hon("A", PX("retract", 0, 3)) }, 5, 5},
	{"sFiat", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 10))
		n.Hon(Root, PGrant(NoEra, "B", Admin("t1"), 2, 10))
		n.Hon("B", PGrant(1, "U", enr, 1, 8))
		n.Thief("A", 1, "", PX("adoptEra", 0, 2))
	}, 4, 3},
	{"sFiatChain", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 10))
		n.Hon(Root, PGrant(NoEra, "B", Admin("t1"), 2, 10))
		n.Hon("B", PGrant(1, "U", enr, 1, 9))
		n.Hon("U", PEnroll(2, "", "n1"))
		n.Thief("A", 1, "", PX("adoptFact", 0, 3))
	}, 5, 4},
	{"sFiat2", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 10))
		n.Hon(Root, PGrant(NoEra, "B", Admin("t1"), 2, 10))
		n.Hon(Root, PGrant(NoEra, "B", Admin("t1"), 2, 10))
		n.Hon("B", PGrant(1, "U", enr, 1, 9))
		n.Thief("A", 1, "", PX("adoptEra", 0, 3))
	}, 5, 4},
	{"sThiefRevoke", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 10))
		n.Hon(Root, PGrant(NoEra, "B", Admin("t1"), 2, 10))
		n.Hon("B", PGrant(1, "U", enr, 1, 9))
		n.Thief("A", 1, "", PX("revokeEra", 0, 1))
		n.Thief("A", 1, "", PX("adoptEra", 0, 2))
	}, 5, 3},
	{"sAdoptLateSubj", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 10))
		n.Hon(Root, PGrant(NoEra, "B", Admin("t1"), 2, 6))
		n.Hon("A", PGrant(0, "U", enr, 1, 8))
		n.Hon(Root, pRevokeSubj("A"))
		ticks(n, 4)
		n.Thief(Root, 1, "", PX("adoptEra", NoEra, 2))
	}, 5, 4},
	{"sPrevExtended", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 2))
		n.Hon(Root, withD(PX("extend", NoEra, 0), 5))
		n.Hon(Root, PGrant(NoEra, "B", Admin("t1"), 2, 10))
		n.Hon("A", PGrant(0, "U", enr, 1, 8))
		n.Hon(Root, PX("revokeEra", NoEra, 0))
		n.Tick()
		n.Hon("B", PX("adoptEra", 2, 3))
	}, 6, 6},
	{"sAdoptSubj", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 10))
		n.Hon(Root, PGrant(NoEra, "B", Admin("t1"), 2, 10))
		n.Hon("A", PGrant(0, "U", enr, 1, 8))
		n.Hon(Root, pRevokeSubj("A"))
		n.Hon("B", PX("adoptEra", 1, 2))
	}, 5, 5},
	{"sEarlyRevoke", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 10))
		n.Thief(Root, 1, "", PX("revokeEra", NoEra, 2))
		n.Hon("A", PGrant(0, "U", enr, 1, 8))
		n.Hon("U", PEnroll(2, "", "n1"))
		n.Thief("A", 1, "", PX("adoptFact", 0, 3))
	}, 5, 3},
	{"sDoubleAdopt", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 10))
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 10))
		n.Hon(Root, PGrant(NoEra, "B", Admin("t1"), 2, 10))
		n.Hon("B", PGrant(2, "U", enr, 1, 9))
		n.Thief("A", 1, "", PX("adoptEra", 0, 3))
		n.Thief(Root, 1, "", PX("adoptEra", NoEra, 3))
	}, 6, 4},
	{"sMidAdopt", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 10))
		n.Hon(Root, PGrant(NoEra, "B", Admin("t1"), 2, 10))
		n.Hon("B", PGrant(1, "U", enr, 1, 9))
		n.Thief("A", 1, "", PX("adoptEra", 0, 2))
		n.Hon(Root, PX("revokeEra", NoEra, 0))
		n.Thief(Root, 1, "", PX("adoptEra", NoEra, 2))
	}, 6, 4},
	{"sTwoAdopts", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 10))
		n.Hon(Root, PGrant(NoEra, "B", Admin("t1"), 2, 4))
		n.Hon("A", PGrant(0, "U", enr, 1, 8))
		n.Hon(Root, PX("revokeEra", NoEra, 0))
		n.Hon("B", PX("adoptEra", 1, 2))
		n.Hon(Root, PX("adoptEra", NoEra, 2))
	}, 6, 6},
	{"sInvalidCreate", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 10))
		n.Hon(Root, PX("revokeEra", NoEra, 0))
		n.Thief("A", 1, "T1", PGrant(0, "U", enr, 1, 6))
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 10))
		n.Thief("A", 1, "", PX("adoptEra", 3, 2))
	}, 5, 3},
	{"sPrevWide", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Without(Admin("t1"), Cap{"pool", "t1"}), 3, 12))
		n.Thief("A", 1, "T1", PGrant(0, "U", enr, 1, 4))
		n.Thief("A", 1, "T1", PGrant(0, "U", []Cap{{"pool", "t1"}, {"rule", "t1"}}, 1, 4))
		n.Thief("U", 1, "n3", withK(PEnroll(2, "", "n3"), "pool"))
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 12))
		n.Tick()
		n.Thief("A", 1, "", PX("adoptFact", 4, 3))
	}, 6, 3},
	{"sDeadKey", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 9))
		n.Hon(Root, PK("rootKeys"))
		n.Thief("A", 1, "r1", PEnroll(0, "", "r1"))
	}, 3, 2},
	{"sLiveKey", func(n *Net) {
		n.Seed(SeedAdopt)
		n.Thief("A", 1, "r1", PEnroll(0, "", "r1"))
		n.Hon(Root, PK("rootKeys"))
	}, 5, 4},
	{"sShortExtend", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 8))
		n.Thief(Root, 1, "", withD(PX("extend", NoEra, 0), 4))
	}, 2, 1},
	{"sMissing", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Without(Admin("t1"), Cap{"pool", "t1"}), 2, 6))
		n.Thief("A", 1, "T1", PGrant(0, "U", []Cap{{"pool", "t1"}}, 1, 4))
		n.Thief(Root, 1, "", PX("revokeEra", NoEra, 1))
		n.Thief(Root, 1, "", withD(PX("extend", NoEra, 1), 5))
	}, 4, 1},
	{"sGhostEra", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 10))
		n.Hon("A", PGrant(0, "U", enr, 1, 8))
		n.Hon("A", PGrant(0, "U", enr, 1, 8))
		n.Hon("A", PX("revokeEra", 0, 2))
		ticks(n, 3)
		n.Thief("A", 1, "", withD(PX("extend", 4, 2), 4))
	}, 5, 4},
	{"sEraRevokeSubj", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 8))
		n.Hon("A", PEnroll(0, "", "n1"))
		p := pRevokeSubj("A")
		p.Era = 0
		n.Thief("A", 1, "", p)
	}, 3, 2},
	{"sSubjExpired", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 2, 2))
		ticks(n, 2)
		n.Hon(Root, pRevokeSubj("A"))
	}, 2, 2},
	{"sRevokeReorder", func(n *Net) {
		n.Hon(Root, PGrant(NoEra, "A", Admin("t1"), 3, 10))
		n.Hon("A", PGrant(0, "U", enr, 1, 9))
		n.Hon("U", PEnroll(1, "", "n1"))
		n.Hon("A", PX("revokeEra", 0, 1))
		n.Hon("A", PEnroll(0, "", "n2"))
	}, 5, 5},
	{"seedNet", func(n *Net) { n.Seed(SeedNet) }, 4, 4},
	{"seedAdopt", func(n *Net) { n.Seed(SeedAdopt) }, 3, 3},
	{"seedAdopt2", func(n *Net) { n.Seed(SeedAdopt2) }, 5, 5},
	{"seedFiat", func(n *Net) { n.Seed(SeedFiat) }, 4, 3},
	{"seedFiatChain", func(n *Net) { n.Seed(SeedFiatChain) }, 5, 4},
	{"seedCreate", func(n *Net) { n.Seed(SeedCreate) }, 5, 3},
	{"seedMid", func(n *Net) { n.Seed(SeedMid) }, 6, 4},
	{"seedWide", func(n *Net) { n.Seed(SeedWide) }, 6, 3},
	{"seedPool", func(n *Net) { n.Seed(SeedPool) }, 4, 4},
}

func Run(s Scenario) *Net {
	n := newNet(nil)
	s.Run(n)
	if !n.unresolved {
		return n
	}
	again := newNet(n.Ops)
	s.Run(again)
	return again
}

func ByName(name string) (Scenario, bool) {
	for _, s := range Scenarios {
		if s.Name == name {
			return s, true
		}
	}
	return Scenario{}, false
}

func sop(id int, k, by string, era int, key, co string, x int, subj string, caps []Cap, lim uint32, term int, area, dst string) SOp {
	return SOp{K: k, By: by, Era: era, Key: key, Co: co, X: x, Subj: subj, Caps: caps, Lim: lim, Term: term, Area: area, Dst: dst, At: id, Ch: 1}
}

func at(o SOp, t int) SOp {
	o.At = t
	return o
}

var (
	SeedNet = []SOp{
		sop(0, "grant", Root, NoEra, "r1", "A1", -1, "A", Admin("t1"), 2, 8, "", ""),
		sop(1, "grant", "A", 0, "A1", "U1", -1, "U", enr, 2, 7, "", ""),
		sop(2, "enroll", "U", 1, "U1", "n1", -1, "", nil, 0, 0, "t1", ""),
		sop(3, "allow", "U", 1, "U1", "", -1, "", nil, 0, 0, "t1", "t1"),
	}
	SeedAdopt = []SOp{
		sop(0, "grant", Root, NoEra, "r1", "A1", -1, "A", Admin("t1"), 2, 9, "", ""),
		sop(1, "grant", Root, NoEra, "r1", "B1", -1, "B", Admin("t1"), 2, 9, "", ""),
		sop(2, "grant", "B", 1, "B1", "U1", -1, "U", enr, 1, 9, "", ""),
	}
	SeedAdopt2 = []SOp{
		sop(0, "grant", Root, NoEra, "r1", "A1", -1, "A", Admin("t1"), 2, 9, "", ""),
		sop(1, "grant", Root, NoEra, "r1", "B1", -1, "B", Admin("t1"), 2, 9, "", ""),
		sop(2, "grant", "A", 0, "A1", "U1", -1, "U", enr, 1, 9, "", ""),
		sop(3, "revokeEra", Root, NoEra, "r1", "", 0, "", nil, 0, 0, "", ""),
		sop(4, "grant", Root, NoEra, "r1", "A1", -1, "A", Admin("t1"), 2, 9, "", ""),
	}
	SeedFiat = []SOp{
		sop(0, "grant", Root, NoEra, "r1", "A1", -1, "A", Admin("t1"), 2, 10, "", ""),
		sop(1, "grant", Root, NoEra, "r1", "B1", -1, "B", Admin("t1"), 2, 11, "", ""),
		sop(2, "grant", "B", 1, "B1", "U1", -1, "U", enr, 1, 10, "", ""),
		sop(3, "adoptEra", "A", 0, "A1", "", 2, "", nil, 0, 0, "", ""),
	}
	SeedFiatChain = []SOp{
		sop(0, "grant", Root, NoEra, "r1", "A1", -1, "A", Admin("t1"), 2, 10, "", ""),
		sop(1, "grant", Root, NoEra, "r1", "B1", -1, "B", Admin("t1"), 2, 11, "", ""),
		sop(2, "grant", "B", 1, "B1", "U1", -1, "U", enr, 1, 11, "", ""),
		sop(3, "enroll", "U", 2, "U1", "n1", -1, "", nil, 0, 0, "t1", ""),
		sop(4, "adoptFact", "A", 0, "A1", "", 3, "", nil, 0, 0, "", ""),
	}
	SeedCreate = []SOp{
		sop(0, "grant", Root, NoEra, "r1", "A1", -1, "A", Admin("t1"), 2, 10, "", ""),
		sop(1, "revokeEra", Root, NoEra, "r1", "", 0, "", nil, 0, 0, "", ""),
		sop(2, "grant", "A", 0, "A1", "T1", -1, "U", enr, 1, 8, "", ""),
		sop(3, "grant", Root, NoEra, "r1", "A1", -1, "A", Admin("t1"), 2, 13, "", ""),
		sop(4, "adoptEra", "A", 3, "A1", "", 2, "", nil, 0, 0, "", ""),
	}
	SeedMid = []SOp{
		sop(0, "grant", Root, NoEra, "r1", "A1", -1, "A", Admin("t1"), 2, 10, "", ""),
		sop(1, "grant", Root, NoEra, "r1", "B1", -1, "B", Admin("t1"), 2, 11, "", ""),
		sop(2, "grant", "B", 1, "B1", "U1", -1, "U", enr, 1, 11, "", ""),
		sop(3, "adoptEra", "A", 0, "A1", "", 2, "", nil, 0, 0, "", ""),
		sop(4, "revokeEra", Root, NoEra, "r1", "", 0, "", nil, 0, 0, "", ""),
		sop(5, "adoptEra", Root, NoEra, "r1", "", 2, "", nil, 0, 0, "", ""),
	}
	SeedWide = []SOp{
		sop(0, "grant", Root, NoEra, "r1", "A1", -1, "A", Without(Admin("t1"), Cap{"pool", "t1"}), 3, 12, "", ""),
		sop(1, "grant", "A", 0, "A1", "T1", -1, "U", enr, 1, 5, "", ""),
		sop(2, "grant", "A", 0, "A1", "T1", -1, "U", []Cap{{"pool", "t1"}, {"rule", "t1"}}, 1, 6, "", ""),
		sop(3, "pool", "U", 2, "T1", "n3", -1, "", nil, 0, 0, "t1", ""),
		sop(4, "grant", Root, NoEra, "r1", "A1", -1, "A", Admin("t1"), 2, 16, "", ""),
		at(sop(5, "adoptFact", "A", 4, "A1", "", 3, "", nil, 0, 0, "", ""), 6),
	}
	SeedPool = []SOp{
		sop(0, "grant", Root, NoEra, "r1", "A1", -1, "A", both(Admin("t1"), Admin("t2")), 3, 9, "", ""),
		sop(1, "pool", "A", 0, "A1", "n1", -1, "", nil, 0, 0, "t1", ""),
		sop(2, "enroll", "A", 0, "A1", "n2", -1, "", nil, 0, 0, "t2", ""),
		sop(3, "allow", "A", 0, "A1", "", -1, "", nil, 0, 0, "t1", "t2"),
	}
)

var Refusals = map[string]map[int]error{
	"sRootRotated":   {1: fold.ErrSignature},
	"sOldChain":      {1: fold.ErrChain},
	"sPersonal":      {4: fold.ErrRight},
	"sCosig":         {1: fold.ErrSignature},
	"sWide":          {1: fold.ErrRight},
	"sDead":          {2: fold.ErrAuthor},
	"sTermNow":       {1: fold.ErrAuthor, 2: fold.ErrState},
	"sChain":         {4: fold.ErrAuthor},
	"sDeadExtend":    {4: fold.ErrAuthor},
	"sExtendOther":   {2: fold.ErrRight},
	"sForeign":       {2: fold.ErrAuthor},
	"sArea":          {1: fold.ErrRight},
	"sDupKey":        {2: fold.ErrTaken},
	"sDupKeyGone":    {3: fold.ErrState},
	"sAdoptLate":     {4: fold.ErrState},
	"sFiat":          {3: fold.ErrState},
	"sFiatChain":     {4: fold.ErrState},
	"sFiat2":         {4: fold.ErrState},
	"sThiefRevoke":   {3: fold.ErrRight, 4: fold.ErrState},
	"sAdoptLateSubj": {4: fold.ErrState},
	"sEarlyRevoke":   {1: fold.ErrRef, 4: fold.ErrState},
	"sDoubleAdopt":   {4: fold.ErrState, 5: fold.ErrState},
	"sMidAdopt":      {3: fold.ErrState, 5: fold.ErrState},
	"sInvalidCreate": {2: fold.ErrAuthor, 4: fold.ErrRef},
	"sPrevWide":      {2: fold.ErrRight, 3: fold.ErrRef, 5: fold.ErrRef},
	"sDeadKey":       {2: fold.ErrTaken},
	"sLiveKey":       {3: fold.ErrTaken},
	"sShortExtend":   {1: fold.ErrState},
	"sMissing":       {1: fold.ErrRight, 2: fold.ErrRef, 3: fold.ErrRef},
	"sGhostEra":      {4: fold.ErrRef},
	"sEraRevokeSubj": {2: fold.ErrRight},
	"seedFiat":       {3: fold.ErrState},
	"seedFiatChain":  {4: fold.ErrState},
	"seedCreate":     {2: fold.ErrAuthor, 4: fold.ErrRef},
	"seedMid":        {3: fold.ErrState, 5: fold.ErrState},
	"seedWide":       {2: fold.ErrRight, 3: fold.ErrRef, 5: fold.ErrRef},
}
