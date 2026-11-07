import sys

SEEDS = """  // ---------- seed networks ----------
  pure def mkEra(subj: str, iss: int, by: str, caps: Set[Cap], lim: int, term: int): Era =
    { subj: subj, issuer: iss, author: by, caps: caps, lim: lim, term: term, closedAt: -1 }
  pure def mkNode(b: int, by: str, id: int, owner: str, area: str): Fact =
    { ...NOFACT, kind: "node", basis: b, author: by, node: id, owner: owner, area: area }
  pure def mkPool(b: int, by: str, id: int, area: str): Fact = { ...NOFACT, kind: "pool", basis: b, author: by, node: id, area: area }
  pure def mkTag(b: int, by: str, n: int, tag: str): Fact = { ...NOFACT, kind: "tag", basis: b, author: by, node: n, tag: tag }
  pure def mkAllow(b: int, by: str, src: str, dst: str): Fact = { ...NOFACT, kind: "allow", basis: b, author: by, src: src, dst: dst }
  pure def mkRoute(b: int, by: str, n: int): Fact = { ...NOFACT, kind: "route", basis: b, author: by, node: n }
  pure val S_ENR_T1 = Set(cap("enroll", Set("t1")), cap("rule", Set("t1")))
  pure val S_OWN_T1 = Set(cap("enrollOwn", Set("t1")), cap("rule", Set("t1")))
  pure val SEED_OWNER: (int -> Era, int -> Fact, int) = (
    Map(0 -> mkEra("A", NOERA, ROOT, adminCaps("t1"), 2, 3),
        1 -> mkEra("B", NOERA, ROOT, adminCaps("t1"), 2, 3),
        2 -> mkEra("U", 0, "A", S_OWN_T1, 2, 3)),
    Map(3 -> mkNode(2, "U", 3, "U", ""),
        4 -> mkNode(0, "A", 4, "", "t1"),
        5 -> mkTag(0, "A", 4, "t1"),
        6 -> mkAllow(0, "A", "U", "t1"),
        7 -> mkAllow(2, "U", "t1", "U")),
    8)
  pure val SEED_CHAIN: (int -> Era, int -> Fact, int) = (
    Map(0 -> mkEra("A", NOERA, ROOT, adminCaps("t1"), 2, 3),
        1 -> mkEra("U", 0, "A", S_ENR_T1, 2, 3),
        7 -> mkEra("B", NOERA, ROOT, adminCaps("t1"), 2, 3)),
    Map(2 -> mkNode(1, "U", 2, "", "t1"),
        3 -> mkTag(1, "U", 2, "t1"),
        4 -> mkNode(1, "U", 4, "", "t1"),
        5 -> mkTag(1, "U", 4, "t1"),
        6 -> mkAllow(1, "U", "t1", "t1")),
    8)
  pure val SEED_POOL: (int -> Era, int -> Fact, int) = (
    Map(0 -> mkEra("A", NOERA, ROOT, adminCaps("t1"), 2, 3),
        1 -> mkEra("B", NOERA, ROOT, adminCaps("t1"), 2, 3)),
    Map(2 -> mkPool(0, "A", 2, "t1"),
        3 -> mkTag(0, "A", 2, "t1"),
        4 -> mkAllow(1, "B", "t1", "t1"),
        5 -> mkNode(1, "B", 5, "", "t1"),
        6 -> mkTag(1, "B", 5, "t1")),
    8)
  pure val SEED_GW: (int -> Era, int -> Fact, int) = (
    Map(0 -> mkEra("A", NOERA, ROOT, adminCaps("t1"), 3, 3),
        1 -> mkEra("U", 0, "A", S_OWN_T1.union(Set(cap("routeOwn", Set()))), 2, 3)),
    Map(2 -> mkNode(1, "U", 2, "U", ""),
        3 -> mkRoute(1, "U", 2),
        4 -> mkNode(0, "A", 4, "", "t1"),
        5 -> mkTag(0, "A", 4, "t1"),
        6 -> mkNode(0, "A", 6, "A", ""),
        7 -> mkTag(0, "A", 6, "t1"),
        8 -> mkRoute(0, "A", 6)),
    9)
  action initS = {
    nondet sd = oneOf(Set(SEED_OWNER, SEED_CHAIN, SEED_POOL, SEED_GW))
    all {
      eras' = sd._1, facts' = sd._2, nextId' = sd._3, t' = 0, revoked' = Set(),
      deadSelf' = Set(), prevFlows' = Set(), narrowing' = false, lastOp' = "",
    }
  }
  val seededFlows: bool = flows.size() > 0

"""

STEP = '  def erasOf(s: str): Set[int] = if (s == ROOT) Set(NOERA) else eras.keys().filter(x => era(x).subj == s)\n  def factIds: Set[int] = facts.keys()\n\n  action stepOp = any {\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s).union(Set(NOERA)))\n    nondet r = oneOf(SUBJS)\n    nondet caps = oneOf(if (s == ROOT) ROOTMENU else SUBMENU)\n    nondet lim = oneOf(LIMS)\n    nondet term = oneOf(TERMS.map(d => t + d))\n    grantP(s, e, r, caps, lim, term),\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s).union(Set(NOERA)))\n    nondet x = oneOf(eras.keys())\n    nondet term = oneOf(TERMS.map(d => t + d))\n    extendP(s, e, x, term),\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s).union(Set(NOERA)))\n    nondet x = oneOf(eras.keys())\n    revokeEraP(s, e, x),\n    nondet s = oneOf(ACTORS)\n    nondet r = oneOf(SUBJS)\n    revokeSubjP(s, r),\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s))\n    nondet own = oneOf(Set("", s))\n    nondet area = oneOf(AREAS)\n    nondet tag = oneOf(AREAS.union(Set("")))\n    enrollP(s, e, own, area, tag),\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s))\n    nondet area = oneOf(AREAS)\n    nondet tag = oneOf(AREAS.union(Set(\"\")))\n    enrollPoolP(s, e, area, tag),\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s))\n    nondet i = oneOf(factIds)\n    nondet tag = oneOf(AREAS)\n    assertTagP(s, e, i, tag),\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s))\n    nondet src = oneOf(AREAS.union(SUBJS))\n    nondet dst = oneOf(AREAS.union(SUBJS))\n    assertAllowP(s, e, src, dst),\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s))\n    nondet src = oneOf(AREAS.union(SUBJS))\n    nondet dst = oneOf(AREAS.union(SUBJS))\n    assertGwAllowP(s, e, src, dst),\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s))\n    nondet i = oneOf(factIds)\n    nondet dns = oneOf(DNSKINDS)\n    assertRouteDnsP(s, e, i, dns),\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s).union(Set(NOERA)))\n    nondet i = oneOf(factIds)\n    retractP(s, e, i),\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s).union(Set(NOERA)))\n    nondet i = oneOf(factIds)\n    retireP(s, e, i),\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s))\n    nondet i = oneOf(factIds)\n    adoptFactP(s, e, i),\n    nondet s = oneOf(ACTORS)\n    nondet e = oneOf(erasOf(s).union(Set(NOERA)))\n    nondet x = oneOf(eras.keys())\n    adoptEraP(s, e, x),\n    tick,\n  }\n'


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
      '  pure val NOREC: Era = { subj: "", issuer: NOERA, author: "", caps: Set(), lim: 0, term: 0, closedAt: 0 }\n'
      '  def era(x: int): Era = if (isEra(x)) eras.get(x) else NOREC\n')
    r('  def fact(i: int): Fact = facts.get(i)\n', '  def fact(i: int): Fact = if (isFact(i)) facts.get(i) else NOFACT\n')
    r('  pure val ROOTMENU = Set(adminCaps("t1"), adminCaps("t2"))\n',
      '  pure val ROOTMENU = Set(adminCaps("t1"), adminCaps("t2"))\n'
      '  pure def subMenu(a: str): Set[Set[Cap]] =\n'
      '    Set(Set(cap("enroll", Set(a)), cap("rule", Set(a))), Set(cap("enrollOwn", Set(a)), cap("rule", Set(a))), Set(cap("route", Set(a))), Set(cap("pool", Set(a))), adminCaps(a))\n'
      '  pure val SUBMENU = subMenu("t1").union(subMenu("t2"))\n')
    r("    prevFlows' = if (narrow) flows else prevFlows, narrowing' = narrow, lastOp' = op,\n",
      "    narrowing' = narrow, lastOp' = \"\",\n")
    r("  val allInv: bool = invRouteDns and invPools and invRetired and invRevoke and invAntitone and",
      "  val antitoneStep: bool = flows.subseteq(prevFlows)\n  val allInvS: bool = invRouteDns and invPools and invRetired and invRevoke and")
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
