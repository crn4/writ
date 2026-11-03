import sys

SEEDS = '  // ---------- seed networks ----------\n  pure def mkEra(subj: str, iss: int, by: str, caps: Set[Cap], lim: int, term: int, g: Set[str]): Era =\n    { subj: subj, issuer: iss, author: by, caps: caps, lim: lim, term: term, closedAt: -1, guards: g }\n  pure def mkNode(b: int, by: str, id: int, owner: str, area: str): Fact =\n    { ...NOFACT, kind: "node", basis: b, author: by, node: id, owner: owner, area: area, holder: by }\n  pure def mkTag(b: int, by: str, n: int, tag: str): Fact = { ...NOFACT, kind: "tag", basis: b, author: by, node: n, tag: tag, holder: by }\n  pure def mkAllow(b: int, by: str, src: str, dst: str): Fact = { ...NOFACT, kind: "allow", basis: b, author: by, src: src, dst: dst, holder: by }\n  pure val S_ENR_T1 = Set(cap("enroll", Set("t1")), cap("rule", Set("t1")))\n  pure val S_OWN_T1 = Set(cap("enrollOwn", Set("t1")), cap("rule", Set("t1")))\n  pure val SEED_GUARD: (int -> Era, int -> Fact, int) = (\n    Map(0 -> mkEra("A", NOERA, ROOT, adminCaps("t1"), 2, 3, Set("B")),\n        1 -> mkEra("B", NOERA, ROOT, adminCaps("t1"), 2, 3, Set()),\n        2 -> mkEra("U", 0, "A", S_OWN_T1, 2, 3, Set())),\n    Map(3 -> mkNode(2, "U", 3, "U", ""),\n        4 -> mkNode(0, "A", 4, "", "t1"),\n        5 -> mkTag(0, "A", 4, "t1"),\n        6 -> mkAllow(0, "A", "U", "t1"),\n        7 -> mkAllow(2, "U", "t1", "U")),\n    8)\n  pure val SEED_CHAIN: (int -> Era, int -> Fact, int) = (\n    Map(0 -> mkEra("A", NOERA, ROOT, adminCaps("t1"), 2, 3, Set("B")),\n        1 -> mkEra("U", 0, "A", S_ENR_T1, 2, 3, Set()),\n        7 -> mkEra("B", NOERA, ROOT, adminCaps("t1"), 2, 3, Set())),\n    Map(2 -> mkNode(1, "U", 2, "", "t1"),\n        3 -> mkTag(1, "U", 2, "t1"),\n        4 -> mkNode(1, "U", 4, "", "t1"),\n        5 -> mkTag(1, "U", 4, "t1"),\n        6 -> mkAllow(1, "U", "t1", "t1")),\n    8)\n  pure val SEED_INVITE: (int -> Era, int -> Fact, int) = (\n    Map(0 -> mkEra("A", NOERA, ROOT, adminCaps("t1"), 2, 3, Set()),\n        1 -> mkEra("B", NOERA, ROOT, adminCaps("t1"), 2, 3, Set())),\n    Map(2 -> { ...NOFACT, kind: "invite", basis: 0, author: "A", area: "t1", tag: "t1", uses: 1, holder: "A", until: 2 },\n        3 -> { ...mkNode(0, "A", 3, "", "t1"), via: true },\n        4 -> { ...mkTag(0, "A", 3, "t1"), via: true },\n        5 -> mkAllow(1, "B", "t1", "t1"),\n        6 -> mkNode(1, "B", 6, "", "t1"),\n        7 -> mkTag(1, "B", 6, "t1")),\n    8)\n  action initS = {\n    nondet sd = oneOf(Set(SEED_GUARD, SEED_CHAIN, SEED_INVITE))\n    all {\n      eras\' = sd._1, facts\' = sd._2, nextId\' = sd._3, t\' = 0, revoked\' = Set(),\n      deadSelf\' = Set(), deadInv\' = Set(), prevFlows\' = Set(), narrowing\' = false, lastOp\' = "",\n    }\n  }\n  val seededFlows: bool = flows.size() > 0\n\n'

STEP = '  def erasOf(s: str): Set[int] = if (s == ROOT) Set(NOERA) else eras.keys().filter(x => era(x).subj == s)\n  def factIds: Set[int] = facts.keys()\n\n  action stepOp = any {\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s).union(Set(NOERA)))\n    nondet r = oneOf(SUBJS)\n    nondet caps = oneOf(if (s == ROOT) ROOTMENU else SUBMENU)\n    nondet lim = oneOf(LIMS)\n    nondet term = oneOf(TERMS.map(d => t + d))\n    nondet g = oneOf(if (s == ROOT) Set(Set(), Set("B")) else Set(Set()))\n    grantP(s, e, r, caps, lim, term, g),\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s).union(Set(NOERA)))\n    nondet x = oneOf(eras.keys())\n    nondet term = oneOf(TERMS.map(d => t + d))\n    extendP(s, e, x, term),\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s).union(Set(NOERA)))\n    nondet x = oneOf(eras.keys())\n    revokeEraP(s, e, x),\n    nondet s = oneOf(ACTORS)\n    nondet r = oneOf(SUBJS)\n    revokeSubjP(s, r),\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s))\n    nondet own = oneOf(Set("", s))\n    nondet area = oneOf(AREAS)\n    nondet tag = oneOf(AREAS.union(Set("")))\n    enrollP(s, e, own, area, tag),\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s))\n    nondet area = oneOf(AREAS)\n    nondet tag = oneOf(AREAS.union(Set(\"\")))\n    enrollPoolP(s, e, area, tag),\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s))\n    nondet area = oneOf(AREAS)\n    nondet tag = oneOf(AREAS.union(Set("")))\n    inviteP(s, e, area, tag, 2),\n    nondet i = oneOf(factIds)\n    enrollByInviteP(i),\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s))\n    nondet i = oneOf(factIds)\n    nondet tag = oneOf(AREAS)\n    assertTagP(s, e, i, tag),\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s))\n    nondet src = oneOf(AREAS.union(SUBJS))\n    nondet dst = oneOf(AREAS.union(SUBJS))\n    assertAllowP(s, e, src, dst),\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s))\n    nondet i = oneOf(factIds)\n    assertRouteP(s, e, i),\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s).union(Set(NOERA)))\n    nondet i = oneOf(factIds)\n    retractP(s, e, i),\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s).union(Set(NOERA)))\n    nondet i = oneOf(factIds)\n    retireP(s, e, i),\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s))\n    nondet i = oneOf(factIds)\n    adoptFactP(s, e, i),\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s).union(Set(NOERA)))\n    nondet x = oneOf(eras.keys())\n    adoptEraP(s, e, x),\n    tick,\n  }\n'


def build(s):
    s = s[:s.index("  // ---------- scenarios ----------")]

    def r(a, b):
        nonlocal s
        assert s.count(a) == 1, a
        s = s.replace(a, b)

    r("module fold {", "module foldv {")
    r('pure val SUBJS = Set("A", "B", "U", "V")', 'pure val SUBJS = Set("A", "B", "U")')
    r("pure val TERMS = Set(3, 6)", "pure val TERMS = Set(1, 3)")
    r('  def era(x: int): Era = eras.get(x)\n',
      '  pure val NOREC: Era = { subj: "", issuer: NOERA, author: "", caps: Set(), lim: 0, term: 0, closedAt: 0, guards: Set() }\n'
      '  def era(x: int): Era = if (isEra(x)) eras.get(x) else NOREC\n')
    r('  def fact(i: int): Fact = facts.get(i)\n', '  def fact(i: int): Fact = if (isFact(i)) facts.get(i) else NOFACT\n')
    r('  pure val ROOTMENU = Set(adminCaps("t1"), adminCaps("t2"))\n',
      '  pure val ROOTMENU = Set(adminCaps("t1"), adminCaps("t2"))\n'
      '  pure def subMenu(a: str): Set[Set[Cap]] =\n'
      '    Set(Set(cap("enroll", Set(a)), cap("rule", Set(a))), Set(cap("enrollOwn", Set(a)), cap("rule", Set(a))), Set(cap("route", Set(a))), Set(cap("invite", Set(a))), Set(cap("pool", Set(a))), adminCaps(a))\n'
      '  pure val SUBMENU = subMenu("t1").union(subMenu("t2"))\n')
    r("    prevFlows' = if (narrow) flows else prevFlows, narrowing' = narrow, lastOp' = op,\n",
      "    narrowing' = narrow, lastOp' = \"\",\n")
    r("  val allInv: bool = invPools and invRetired and invInviteGone and invRevoke and invAntitone and",
      "  val antitoneStep: bool = flows.subseteq(prevFlows)\n  val allInvS: bool = invPools and invRetired and invInviteGone and invRevoke and")
    r('  action tick: bool = all { t < MAXT, finish(eras, facts, nextId, t + 1, revoked, "tick", true) }',
      '  action tick: bool = all { t < MAXT, nondet d = oneOf(Set(1, 2)) finish(eras, facts, nextId, imin(t + d, MAXT), revoked, "tick", true) }')
    i = s.index("  // ---------- nondeterministic step ----------")
    return (s[:i] + SEEDS + "  // ---------- nondeterministic step ----------\n"
            "  action step = all { prevFlows' = Set(), stepOp }\n" + STEP + "}\n")


if __name__ == "__main__":
    out = build(open("fold.qnt").read())
    if sys.argv[1:] == ["--check"]:
        sys.exit(0 if out == open("foldv.qnt").read() else 1)
    open("foldv.qnt", "w").write(out)
