// Fold model: eras, facts with a basis, revocation, orphans, Adopt.
// Out of scope: CometBFT, freshness, Regenesis, names and quarantine; pool members themselves (pool.qnt): a pool
// stands for its members on the source side of a flow, with a member limit of one node.
module foldv {
  const MUTANTS: Set[str]
  def mut(x: str): bool = MUTANTS.contains(x)

  pure val ROOT = "root"
  pure val SUBJS = Set("A", "B", "U")
  pure val ACTORS = SUBJS.union(Set(ROOT))
  pure val AREAS = Set("t1", "t2")
  pure val NOERA = -1
  pure val INF = 1000
  pure val ORPH = 2
  pure val MAXT = 8
  pure val TERMS = Set(1, 3)
  pure val LIMS = Set(1, 2)
  // DNS servers a Route names: none, inside its own prefixes, outside them, or inside them in reserved addresses.
  pure val DNSKINDS = Set("none", "inside", "outside", "reserved")

  type Cap = { act: str, area: Set[str] }
  type Era = { subj: str, issuer: int, author: str, caps: Set[Cap], lim: int, term: int, closedAt: int }
  type Fact = { kind: str, basis: int, author: str, node: int, owner: str, area: str, tag: str, src: str, dst: str, gw: bool, dns: str, gone: bool }

  pure def cap(a: str, ar: Set[str]): Cap = { act: a, area: ar }
  pure def adminCaps(a: str): Set[Cap] =
    Set(cap("grant", Set(a)), cap("enroll", Set(a)), cap("pool", Set(a)), cap("rule", Set(a)), cap("route", Set(a)), cap("enrollOwn", Set(a)), cap("routeOwn", Set()))
  pure val ROOTMENU = Set(adminCaps("t1"), adminCaps("t2"))
  pure def subMenu(a: str): Set[Set[Cap]] =
    Set(Set(cap("enroll", Set(a)), cap("rule", Set(a))), Set(cap("enrollOwn", Set(a)), cap("rule", Set(a))), Set(cap("route", Set(a))), Set(cap("pool", Set(a))), adminCaps(a))
  pure val SUBMENU = subMenu("t1").union(subMenu("t2"))
  pure def imin(a: int, b: int): int = if (a < b) a else b
  pure val NOFACT: Fact = { kind: "", basis: NOERA, author: "", node: -1, owner: "", area: "", tag: "", src: "", dst: "", gw: false, dns: "none", gone: false }

  var eras: int -> Era
  var facts: int -> Fact
  var nextId: int
  var t: int
  var revoked: Set[str]
  var deadSelf: Set[int]
  var prevFlows: Set[(int, int)]
  var narrowing: bool
  var lastOp: str

  // ---------- eras ----------
  def isEra(x: int): bool = eras.keys().contains(x)
  pure val NOREC: Era = { subj: "", issuer: NOERA, author: "", caps: Set(), lim: 0, term: 0, closedAt: 0 }
  def era(x: int): Era = if (isEra(x)) eras.get(x) else NOREC
  def ownAlive(x: int): bool = x == NOERA or (isEra(x) and era(x).closedAt < 0 and t < era(x).term)
  def alive(x: int): bool =
    x == NOERA or (isEra(x) and ownAlive(x) and (mut("noCascade") or ownAlive(era(x).issuer)))
  def ownDeath(x: int): int =
    if (x == NOERA) INF else imin(if (era(x).closedAt >= 0) era(x).closedAt else INF, era(x).term)
  def death(x: int): int =
    if (x == NOERA) INF else if (era(x).issuer == NOERA) ownDeath(x) else imin(ownDeath(x), ownDeath(era(x).issuer))
  def eraOrphan(x: int): bool =
    isEra(x) and ownAlive(x) and not(alive(x)) and t < death(x) + ORPH
  def covers(x: int, a: str, tags: Set[str]): bool =
    isEra(x) and era(x).caps.exists(c => c.act == a and tags.subseteq(c.area))
  def hasAct(x: int, a: str): bool = isEra(x) and era(x).caps.exists(c => c.act == a)
  def capsSub(c1: Set[Cap], c2: Set[Cap]): bool =
    c1.forall(c => c2.exists(d => d.act == c.act and c.area.subseteq(d.area)))
  // A subject exists once it has been granted an era.
  def known(s: str): bool = eras.keys().exists(x => era(x).subj == s)
  def canUse(s: str, e: int): bool =
    not(revoked.contains(s)) and (if (s == ROOT) e == NOERA else (e != NOERA and isEra(e) and era(e).subj == s and alive(e)))
  def chain(e: int): Set[int] =
    if (e == NOERA) Set() else if (era(e).issuer == NOERA) Set(e) else Set(e, era(e).issuer)

  // ---------- facts ----------
  def isFact(i: int): bool = facts.keys().contains(i)
  def fact(i: int): Fact = if (isFact(i)) facts.get(i) else NOFACT
  def nodeIds: Set[int] = facts.keys().filter(i => fact(i).kind == "node")
  def factLive(i: int): bool = not(fact(i).gone) and alive(fact(i).basis)
  def nodeActive(n: int): bool = isFact(n) and fact(n).kind == "node" and factLive(n)
  def isHolder(n: int): bool = isFact(n) and fact(n).kind.in(Set("node", "pool"))
  def holderActive(n: int): bool = isHolder(n) and factLive(n)
  def factActive(i: int): bool =
    factLive(i) and (if (fact(i).kind == "tag") (mut("orphanNodeFacts") or holderActive(fact(i).node))
                     else if (fact(i).kind == "route") (mut("orphanNodeFacts") or nodeActive(fact(i).node)) else true)
  def factOrphan(i: int): bool =
    isFact(i) and not(fact(i).gone) and not(alive(fact(i).basis)) and t < death(fact(i).basis) + ORPH
  def nodeTagSet(n: int): Set[str] =
    facts.keys().filter(i => fact(i).kind == "tag" and fact(i).node == n and factActive(i)).map(i => fact(i).tag)
      .union(if (fact(n).owner != "") Set(fact(n).owner) else Set())
  def holderIds: Set[int] = facts.keys().filter(i => isHolder(i))
  def activeNodesUnder(x: int): int =
    holderIds.filter(n => holderActive(n) and (fact(n).basis == x or (isEra(fact(n).basis) and era(fact(n).basis).issuer == x))).size()
  def limitOk(e: int, extra: int): bool = chain(e).forall(x => activeNodesUnder(x) + extra <= era(x).lim)

  // right of s to introduce fact f under era e (also used by Adopt and the authority invariant)
  def authorized(e: int, s: str, f: Fact): bool =
    isEra(e) and era(e).subj == s and (
      if (f.kind == "node")
        (if (f.owner == "") covers(e, "enroll", Set(f.area))
         else (s == f.owner and hasAct(e, "enrollOwn")))
      else if (f.kind == "pool")
        f.owner == "" and covers(e, "pool", Set(f.area))
      else if (f.kind == "tag")
        f.tag.in(AREAS) and (
          if (fact(f.node).kind == "pool") covers(e, "pool", Set(fact(f.node).area, f.tag))
          else if (fact(f.node).owner == "") covers(e, "enroll", Set(fact(f.node).area, f.tag))
          else (s == fact(f.node).owner and covers(e, "enrollOwn", Set(f.tag))))
      else if (f.kind == "allow")
        (f.dst.in(AREAS) and covers(e, "rule", Set(f.dst)) and (not(f.gw) or covers(e, "route", Set(f.dst))))
        or (f.dst == s and hasAct(e, "enrollOwn") and (not(f.gw) or (hasAct(e, "routeOwn") and f.src == s)))
      else if (f.kind == "route")
        (if (fact(f.node).owner == "") covers(e, "route", Set(fact(f.node).area))
         else (s == fact(f.node).owner and hasAct(e, "routeOwn")))
      else false)

  // ---------- access ----------
  def personalOk(b: int, al: int): bool =
    fact(b).owner == "" or mut("personalAnyAuthor") or fact(al).author == fact(b).owner
  // An Allow with prefixes (gw) reaches a node only through a Route in force on it; on a personal device, only from the
  // owner's own devices.
  def routed(n: int): bool = facts.keys().exists(i => fact(i).kind == "route" and fact(i).node == n and factActive(i))
  def gwOk(n: int, al: int): bool =
    not(fact(al).gw) or (routed(n) and (fact(n).owner == "" or mut("gwAnySource") or fact(al).src == fact(n).owner))
  def nodeUsable(n: int): bool = holderActive(n) or (mut("orphanNodeFacts") and isHolder(n) and not(fact(n).gone))
  def receives(src: int, dst: int): bool =
    (mut("poolAsPeer") or fact(dst).kind == "node") and (mut("poolToPersonal") or not(fact(src).kind == "pool" and fact(dst).owner != ""))
  def witnesses: Set[(int, int, int)] = {
    val tm = holderIds.filter(n => nodeUsable(n)).mapBy(n => nodeTagSet(n))
    val als = facts.keys().filter(i => fact(i).kind == "allow" and factActive(i))
    als.fold(Set(), (acc, al) => {
      val srcs = tm.keys().filter(n => tm.get(n).contains(fact(al).src))
      val dsts = tm.keys().filter(n => tm.get(n).contains(fact(al).dst) and personalOk(n, al) and gwOk(n, al))
      acc.union(tuples(srcs, dsts, Set(al)).filter(w => w._1 != w._2 and receives(w._1, w._2)))
    })
  }

  def flows: Set[(int, int)] = witnesses.map(w => (w._1, w._2))

  // ---------- signature contribution (revocation spec, not implementation) ----------
  def eraContrib(x: int): Set[str] =
    if (x == NOERA or not(isEra(x))) Set()
    else Set(era(x).author, era(x).subj).union(
      if (era(x).issuer == NOERA) Set() else Set(era(era(x).issuer).author, era(era(x).issuer).subj))
  def contrib(i: int): Set[str] = Set(fact(i).author).union(eraContrib(fact(i).basis))
  def clean(i: int): bool = contrib(i).forall(s => not(revoked.contains(s)))
  def tagClean(n: int, tag: str): bool =
    (fact(n).owner == tag and clean(n))
    or facts.keys().exists(i => fact(i).kind == "tag" and fact(i).node == n and fact(i).tag == tag and factActive(i) and clean(i))

  // ---------- invariants ----------
  // 3. Revocation: no signature of a revoked subject holds a permitted flow.
  val invRevoke: bool = witnesses.forall(w =>
    clean(w._1) and clean(w._2) and clean(w._3) and tagClean(w._1, fact(w._3).src) and tagClean(w._2, fact(w._3).dst))
  // 4. Antitonicity: narrowings never add flows.
  val invAntitone: bool = narrowing implies flows.subseteq(prevFlows)
  // 5. Irreversibility: an era closed by Revoke or term never comes back.
  val invIrreversible: bool = deadSelf.forall(x => not(ownAlive(x)))
  // A revoked subject holds no live eras.
  val invRevokedNoEras: bool = revoked.forall(s => eras.keys().forall(x => era(x).subj == s implies not(ownAlive(x))))
  // 7. Personal device: owner only.
  val invPersonal: bool =
    nodeIds.forall(n => (nodeActive(n) and fact(n).owner != "") implies era(fact(n).basis).subj == fact(n).owner)
    and facts.keys().forall(i => (factActive(i) and (fact(i).kind == "tag" or fact(i).kind == "route") and fact(fact(i).node).owner != "")
                                   implies fact(i).author == fact(fact(i).node).owner)
    and witnesses.forall(w => fact(w._2).owner != "" implies fact(w._3).author == fact(w._2).owner)
    and witnesses.forall(w => (fact(w._3).gw and fact(w._2).owner != "") implies fact(w._3).src == fact(w._2).owner)
  // Authority: a live era is no wider than its issuer; a fact in force is permitted by its basis era.
  val invAuthority: bool =
    eras.keys().forall(x => (alive(x) and era(x).issuer != NOERA) implies
      (capsSub(era(x).caps, era(era(x).issuer).caps) and era(x).lim <= era(era(x).issuer).lim))
    and facts.keys().forall(i => factActive(i) implies authorized(fact(i).basis, fact(i).author, fact(i)))
  // Delegation depth: root -> admin -> member.
  val invDepth: bool = eras.keys().forall(x => era(x).issuer == NOERA or era(era(x).issuer).issuer == NOERA)
  // 9. Node limits are exact.
  val invLimits: bool = eras.keys().forall(x => alive(x) implies activeNodesUnder(x) <= era(x).lim)

  // Retire takes down a node's tags and Routes with it.
  val invRetired: bool = facts.keys().forall(i =>
    (fact(i).kind.in(Set("tag", "route")) and isFact(fact(i).node) and fact(fact(i).node).gone) implies fact(i).gone)

  // A Route names DNS servers only inside its own prefixes and outside reserved addresses.
  val invRouteDns: bool = facts.keys().forall(i => fact(i).kind == "route" implies (fact(i).dns == "none" or fact(i).dns == "inside"))

  // A pool is never a receiver, and a pool's members never reach a personal device. Stated apart from `receives`, whose
  // mutant hooks it must keep seeing.
  val invPools: bool = witnesses.forall(w => fact(w._2).kind == "node" and not(fact(w._1).kind == "pool" and fact(w._2).owner != ""))

  val antitoneStep: bool = flows.subseteq(prevFlows)
  val allInvS: bool = invRouteDns and invPools and invRetired and invRevoke and invIrreversible and invRevokedNoEras and invPersonal and invAuthority and invDepth and invLimits

  // ---------- actions ----------
  action finish(e2: int -> Era, f2: int -> Fact, n2: int, t2: int, rv2: Set[str], op: str, narrow: bool): bool = all {
    eras' = e2,
    facts' = f2,
    nextId' = n2, t' = t2, revoked' = rv2,
    deadSelf' = deadSelf.union(e2.keys().filter(x => e2.get(x).closedAt >= 0 or t2 >= e2.get(x).term)),
    narrowing' = narrow, lastOp' = "",
  }

  action init = all {
    eras' = Map(), facts' = Map(), nextId' = 0, t' = 0, revoked' = Set(),
    deadSelf' = Set(), prevFlows' = Set(), narrowing' = false, lastOp' = "init",
  }

  action grantP(s: str, e: int, r: str, caps: Set[Cap], lim: int, term: int): bool = all {
    canUse(s, e), s != r, not(revoked.contains(r)),
    s == ROOT or (era(e).issuer == NOERA and hasAct(e, "grant") and capsSub(caps, era(e).caps) and lim <= era(e).lim),
    finish(eras.put(nextId, { subj: r, issuer: e, author: s, caps: caps, lim: lim, term: term, closedAt: -1 }),
           facts, nextId + 1, t, revoked, "grant", false),
  }

  action extendP(s: str, e: int, x: int, term: int): bool = all {
    canUse(s, e), isEra(x), era(x).issuer == e,
    if (mut("extendExpired")) era(x).closedAt < 0 else alive(x),
    term > era(x).term,
    finish(eras.set(x, { ...era(x), term: term }), facts, nextId, t, revoked, "extend", false),
  }

  action revokeEraP(s: str, e: int, x: int): bool = all {
    isEra(x), ownAlive(x), not(revoked.contains(s)),
    (s == ROOT and e == NOERA) or (e == NOERA and era(x).subj == s) or (canUse(s, e) and era(x).issuer == e),
    finish(eras.set(x, { ...era(x), closedAt: t }), facts, nextId, t, revoked, "revokeEra", true),
  }

  action revokeSubjP(s: str, target: str): bool = all {
    s == ROOT or s == target, known(target), not(revoked.contains(s)), not(revoked.contains(target)), target != ROOT,
    finish(eras.keys().mapBy(x =>
             if (era(x).subj == target and era(x).closedAt < 0 and (not(mut("adoptRevokedEra")) or alive(x))) { ...era(x), closedAt: t }
             else era(x)),
           facts, nextId, t, revoked.union(Set(target)), "revokeSubj", true),
  }

  action enrollP(s: str, e: int, owner: str, area: str, tag: str): bool = {
    val node = { ...NOFACT, kind: "node", basis: e, author: s, node: nextId, owner: owner, area: if (owner == "") area else "" }
    val withNode = facts.put(nextId, node)
    val tagF = { ...NOFACT, kind: "tag", basis: e, author: s, node: nextId, tag: tag }
    all {
      canUse(s, e), owner == "" or owner == s, limitOk(e, 1),
      authorized(e, s, node),
      tag == "" or (if (owner == "") covers(e, "enroll", Set(area, tag)) else covers(e, "enrollOwn", Set(tag))),
      finish(eras, if (tag == "") withNode else withNode.put(nextId + 1, tagF), nextId + 2, t, revoked, "enroll", false),
    }
  }

  action enrollPoolP(s: str, e: int, area: str, tag: str): bool = {
    val pool = { ...NOFACT, kind: "pool", basis: e, author: s, node: nextId, area: area }
    val withPool = facts.put(nextId, pool)
    val tagF = { ...NOFACT, kind: "tag", basis: e, author: s, node: nextId, tag: tag }
    all {
      canUse(s, e), mut("poolNoLimit") or limitOk(e, 1),
      authorized(e, s, pool) or (mut("poolNoRight") and covers(e, "enroll", Set(area))),
      tag == "" or covers(e, "pool", Set(area, tag)) or (mut("poolNoRight") and covers(e, "enroll", Set(area, tag))),
      finish(eras, if (tag == "") withPool else withPool.put(nextId + 1, tagF), nextId + 2, t, revoked, "enrollPool", false),
    }
  }

  def dnsAdmissible(f: Fact): bool =
    f.kind != "route" or f.dns.in(Set("none", "inside")) or (mut("dnsOutside") and f.dns == "outside") or (mut("dnsReserved") and f.dns == "reserved")
  action assertP(s: str, e: int, f: Fact): bool = all {
    canUse(s, e), f.kind.in(Set("tag", "allow", "route")), dnsAdmissible(f),
    f.kind == "allow" or (if (f.kind == "tag") holderActive(f.node) else nodeActive(f.node)),
    authorized(e, s, f)
      or (mut("enrollOwnRoute") and f.kind == "route" and fact(f.node).owner == s and hasAct(e, "enrollOwn"))
      or (mut("gwOwnAnySource") and f.kind == "allow" and f.gw and f.dst == s and hasAct(e, "enrollOwn") and hasAct(e, "routeOwn")),
    finish(eras, facts.put(nextId, f), nextId + 1, t, revoked, "assert", false),
  }
  action assertTagP(s: str, e: int, n: int, tag: str): bool =
    assertP(s, e, { ...NOFACT, kind: "tag", basis: e, author: s, node: n, tag: tag })
  action assertAllowP(s: str, e: int, src: str, dst: str): bool = all {
    src.in(AREAS) or known(src),
    assertAllowFact(s, e, src, dst),
  }
  action assertAllowFact(s: str, e: int, src: str, dst: str): bool =
    assertP(s, e, { ...NOFACT, kind: "allow", basis: e, author: s, src: src, dst: dst })
  // An Allow to prefixes behind a gateway.
  action assertGwAllowP(s: str, e: int, src: str, dst: str): bool = all {
    src.in(AREAS) or known(src),
    assertP(s, e, { ...NOFACT, kind: "allow", basis: e, author: s, src: src, dst: dst, gw: true }),
  }
  action assertRouteP(s: str, e: int, n: int): bool = assertRouteDnsP(s, e, n, "none")
  // A Route with DNS servers: they never make a flow.
  action assertRouteDnsP(s: str, e: int, n: int, dns: str): bool =
    assertP(s, e, { ...NOFACT, kind: "route", basis: e, author: s, node: n, dns: dns })

  def entitledOver(s: str, e: int, basis: int): bool =
    (s == ROOT and not(revoked.contains(s)))
    or (canUse(s, e) and (basis == e or (isEra(basis) and era(basis).issuer == e)))
    or (mut("retractByAuthorNoEra") and not(revoked.contains(s)) and isEra(basis) and era(basis).subj == s)

  action retractP(s: str, e: int, i: int): bool = all {
    isFact(i), fact(i).kind.in(Set("tag", "allow", "route")), not(fact(i).gone),
    entitledOver(s, e, fact(i).basis),
    finish(eras, facts.set(i, { ...fact(i), gone: true }), nextId, t, revoked, "retract", true),
  }

  // Retire takes down the node together with its tags and Routes.
  def retireNode(n: int): int -> Fact =
    if (mut("retireKeepsFacts")) facts.set(n, { ...fact(n), gone: true })
    else facts.keys().mapBy(i =>
      if (i == n or (fact(i).kind.in(Set("tag", "route")) and fact(i).node == n)) { ...fact(i), gone: true } else fact(i))
  action retireP(s: str, e: int, n: int): bool = all {
    isHolder(n), not(fact(n).gone),
    entitledOver(s, e, fact(n).basis)
      or ((e == NOERA or (mut("ownerRetireAnyEra") and canUse(s, e))) and fact(n).owner == s and not(revoked.contains(s))),
    finish(eras, retireNode(n), nextId, t, revoked, "retire", true),
  }

  action adoptFactP(s: str, e: int, i: int): bool = {
    val f2 = { ...fact(i), basis: e, author: s }
    all {
      canUse(s, e), isFact(i),
      if (mut("adoptLive")) not(fact(i).gone) else factOrphan(i),
      not(isHolder(i)) or limitOk(e, 1),
      mut("adoptNoRight") or authorized(e, s, f2)
        or (mut("adoptPersonalByOther") and fact(i).kind == "node" and hasAct(e, "enrollOwn")),
      finish(eras, facts.set(i, if (mut("adoptPersonalByOther")) { ...f2, author: if (fact(i).owner != "") fact(i).owner else s } else f2),
             nextId, t, revoked, "adoptFact", false),
    }
  }

  action adoptEraP(s: str, e: int, x: int): bool = all {
    canUse(s, e), isEra(x), eraOrphan(x), era(x).subj != s,
    s == ROOT or (era(e).issuer == NOERA and hasAct(e, "grant") and capsSub(era(x).caps, era(e).caps) and era(x).lim <= era(e).lim),
    mut("adoptEraNoLimit") or limitOk(e, holderIds.filter(n => fact(n).basis == x and not(fact(n).gone)).size()),
    mut("adoptRevokedEra") or not(revoked.contains(era(x).subj)),
    finish(eras.set(x, { ...era(x), issuer: e, author: s }), facts, nextId, t, revoked, "adoptEra", false),
  }

  action tick: bool = all { t < MAXT, nondet d = oneOf(Set(1, 2)) finish(eras, facts, nextId, imin(t + d, MAXT), revoked, "tick", true) }

  // ---------- seed networks ----------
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

  // ---------- nondeterministic step ----------
  action step = all { prevFlows' = Set(), stepOp }
  def erasOf(s: str): Set[int] = if (s == ROOT) Set(NOERA) else eras.keys().filter(x => era(x).subj == s)
  def factIds: Set[int] = facts.keys()

  action stepOp = any {
    nondet s = oneOf(ACTORS)
    nondet e = oneOf(erasOf(s).union(Set(NOERA)))
    nondet r = oneOf(SUBJS)
    nondet caps = oneOf(if (s == ROOT) ROOTMENU else SUBMENU)
    nondet lim = oneOf(LIMS)
    nondet term = oneOf(TERMS.map(d => t + d))
    grantP(s, e, r, caps, lim, term),
    nondet s = oneOf(ACTORS)
    nondet e = oneOf(erasOf(s).union(Set(NOERA)))
    nondet x = oneOf(eras.keys())
    nondet term = oneOf(TERMS.map(d => t + d))
    extendP(s, e, x, term),
    nondet s = oneOf(ACTORS)
    nondet e = oneOf(erasOf(s).union(Set(NOERA)))
    nondet x = oneOf(eras.keys())
    revokeEraP(s, e, x),
    nondet s = oneOf(ACTORS)
    nondet r = oneOf(SUBJS)
    revokeSubjP(s, r),
    nondet s = oneOf(ACTORS)
    nondet e = oneOf(erasOf(s))
    nondet own = oneOf(Set("", s))
    nondet area = oneOf(AREAS)
    nondet tag = oneOf(AREAS.union(Set("")))
    enrollP(s, e, own, area, tag),
    nondet s = oneOf(ACTORS)
    nondet e = oneOf(erasOf(s))
    nondet area = oneOf(AREAS)
    nondet tag = oneOf(AREAS.union(Set("")))
    enrollPoolP(s, e, area, tag),
    nondet s = oneOf(ACTORS)
    nondet e = oneOf(erasOf(s))
    nondet i = oneOf(factIds)
    nondet tag = oneOf(AREAS)
    assertTagP(s, e, i, tag),
    nondet s = oneOf(ACTORS)
    nondet e = oneOf(erasOf(s))
    nondet src = oneOf(AREAS.union(SUBJS))
    nondet dst = oneOf(AREAS.union(SUBJS))
    assertAllowP(s, e, src, dst),
    nondet s = oneOf(ACTORS)
    nondet e = oneOf(erasOf(s))
    nondet src = oneOf(AREAS.union(SUBJS))
    nondet dst = oneOf(AREAS.union(SUBJS))
    assertGwAllowP(s, e, src, dst),
    nondet s = oneOf(ACTORS)
    nondet e = oneOf(erasOf(s))
    nondet i = oneOf(factIds)
    nondet dns = oneOf(DNSKINDS)
    assertRouteDnsP(s, e, i, dns),
    nondet s = oneOf(ACTORS)
    nondet e = oneOf(erasOf(s).union(Set(NOERA)))
    nondet i = oneOf(factIds)
    retractP(s, e, i),
    nondet s = oneOf(ACTORS)
    nondet e = oneOf(erasOf(s).union(Set(NOERA)))
    nondet i = oneOf(factIds)
    retireP(s, e, i),
    nondet s = oneOf(ACTORS)
    nondet e = oneOf(erasOf(s))
    nondet i = oneOf(factIds)
    adoptFactP(s, e, i),
    nondet s = oneOf(ACTORS)
    nondet e = oneOf(erasOf(s).union(Set(NOERA)))
    nondet x = oneOf(eras.keys())
    adoptEraP(s, e, x),
    tick,
  }
}
