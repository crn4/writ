// Fold model: eras, facts with a basis, revocation, orphans, Adopt.
// Out of scope: CometBFT, freshness, Regenesis, names and quarantine; pool members themselves (pool.qnt): a pool
// stands for its members on the source side of a flow, with a member limit of one node.
module fold {
  const MUTANTS: Set[str]
  def mut(x: str): bool = MUTANTS.contains(x)

  pure val ROOT = "root"
  pure val SUBJS = Set("A", "B", "U", "V")
  pure val ACTORS = SUBJS.union(Set(ROOT))
  pure val AREAS = Set("t1", "t2")
  pure val NOERA = -1
  pure val INF = 1000
  pure val ORPH = 2
  pure val MAXT = 8
  pure val TERMS = Set(3, 6)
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
  def era(x: int): Era = eras.get(x)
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
  def fact(i: int): Fact = facts.get(i)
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

  val allInv: bool = invRouteDns and invPools and invRetired and invRevoke and invAntitone and invIrreversible and invRevokedNoEras and invPersonal and invAuthority and invDepth and invLimits

  // ---------- actions ----------
  action finish(e2: int -> Era, f2: int -> Fact, n2: int, t2: int, rv2: Set[str], op: str, narrow: bool): bool = all {
    eras' = e2,
    facts' = f2,
    nextId' = n2, t' = t2, revoked' = rv2,
    deadSelf' = deadSelf.union(e2.keys().filter(x => e2.get(x).closedAt >= 0 or t2 >= e2.get(x).term)),
    prevFlows' = if (narrow) flows else prevFlows, narrowing' = narrow, lastOp' = op,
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

  action tick: bool = all { t < MAXT, finish(eras, facts, nextId, t + 1, revoked, "tick", true) }

  // ---------- nondeterministic step ----------
  def eraChoices: Set[int] = eras.keys().union(Set(NOERA))
  def factChoices: Set[int] = facts.keys().union(Set(-2))

  action step = {
    nondet s = oneOf(ACTORS)
    nondet e = oneOf(eraChoices)
    nondet x = oneOf(eraChoices)
    nondet i = oneOf(factChoices)
    nondet r = oneOf(SUBJS)
    nondet area = oneOf(AREAS)
    nondet tag = oneOf(AREAS.union(Set("")))
    nondet src = oneOf(AREAS.union(SUBJS))
    nondet dst = oneOf(AREAS.union(SUBJS))
    nondet term = oneOf(TERMS.map(d => t + d))
    nondet lim = oneOf(LIMS)
    nondet menu = oneOf(ROOTMENU)
    nondet sub = oneOf(if (e == NOERA or not(isEra(e))) Set(Set()) else era(e).caps.powerset())
    nondet own = oneOf(Set("", s))
    nondet dns = oneOf(DNSKINDS)
    any {
      grantP(s, e, r, if (s == ROOT) menu else sub, lim, term),
      extendP(s, e, x, term),
      revokeEraP(s, e, x),
      revokeSubjP(s, r),
      enrollP(s, e, own, area, tag),
      enrollPoolP(s, e, area, tag),
      assertTagP(s, e, i, if (tag == "") "t1" else tag),
      assertAllowP(s, e, src, dst),
      assertGwAllowP(s, e, src, dst),
      assertRouteDnsP(s, e, i, dns),
      retractP(s, e, i),
      retireP(s, e, i),
      adoptFactP(s, e, i),
      adoptEraP(s, e, x),
      tick,
    }
  }

  // ---------- scenarios ----------
  pure val ENR_T1 = Set(cap("enroll", Set("t1")), cap("rule", Set("t1")))
  pure val OWN_T1 = Set(cap("enrollOwn", Set("t1")), cap("rule", Set("t1")))

  // An honest admin tags the thief's node, then the thief is revoked.
  run sOrphanTag =
    init
    .then(grantP(ROOT, NOERA, "A", adminCaps("t1"), 2, 6))            // era 0
    .then(grantP(ROOT, NOERA, "B", adminCaps("t1"), 2, 6))            // era 1
    .then(enrollP("A", 0, "", "t1", ""))                              // node 2
    .then(assertTagP("B", 1, 2, "t1"))                                // tag 3
    .then(enrollP("B", 1, "", "t1", "t1"))                            // node 4, tag 5
    .then(assertAllowP("B", 1, "t1", "t1"))                           // allow 6
    .then(revokeSubjP(ROOT, "A"))

  // Puppet era created by a thief.
  run sPuppet =
    init
    .then(grantP(ROOT, NOERA, "V", adminCaps("t1"), 2, 6))            // era 0
    .then(grantP("V", 0, "U", ENR_T1, 1, 5))                          // era 1
    .then(enrollP("U", 1, "", "t1", "t1"))                            // node 2, tag 3
    .then(assertAllowP("U", 1, "t1", "t1"))                           // allow 4
    .then(grantP(ROOT, NOERA, "B", adminCaps("t1"), 2, 6))            // era 5
    .then(enrollP("B", 5, "", "t1", "t1"))                            // node 6, tag 7
    .then(revokeSubjP(ROOT, "V"))

  // Adopting an orphan era of a revoked subject.
  run sRevokedEraPrefix =
    init
    .then(grantP(ROOT, NOERA, "A", adminCaps("t1"), 2, 6))            // era 0
    .then(grantP(ROOT, NOERA, "B", adminCaps("t1"), 2, 6))            // era 1
    .then(grantP("A", 0, "U", ENR_T1, 1, 5))                          // era 2
    .then(enrollP("U", 2, "", "t1", "t1"))                            // node 3, tag 4
    .then(assertAllowP("U", 2, "t1", "t1"))                           // allow 5
    .then(enrollP("B", 1, "", "t1", "t1"))                            // node 6, tag 7
    .then(revokeSubjP(ROOT, "A"))
    .then(revokeSubjP(ROOT, "U"))

  // Extending an expired era.
  run sExpiredPrefix =
    init
    .then(grantP(ROOT, NOERA, "A", adminCaps("t1"), 2, 3))            // era 0, term 3
    .then(tick).then(tick).then(tick)

  // A member turns a personal device into a gateway.
  run sOwnRoutePrefix =
    init
    .then(grantP(ROOT, NOERA, "A", adminCaps("t1"), 2, 6))            // era 0
    .then(grantP("A", 0, "U", OWN_T1, 1, 5))                          // era 1
    .then(enrollP("U", 1, "U", "t1", ""))                             // personal 2

  // An admin's Allow to a personal device.
  run sPersonal =
    init
    .then(grantP(ROOT, NOERA, "A", adminCaps("t1"), 2, 6))            // era 0
    .then(grantP("A", 0, "U", OWN_T1, 1, 5))                          // era 1
    .then(enrollP("U", 1, "U", "t1", "t1"))                           // personal 2, tag 3
    .then(enrollP("A", 0, "", "t1", "t1"))                            // node 4, tag 5
    .then(assertAllowP("A", 0, "t1", "t1"))                           // allow 6

  // A pool next to a node: its members reach the node, the node never reaches the pool.
  run sPool =
    init
    .then(grantP(ROOT, NOERA, "A", adminCaps("t1"), 2, 6))            // era 0
    .then(enrollP("A", 0, "", "t1", "t1"))                            // node 1, tag 2
    .then(enrollPoolP("A", 0, "t1", "t1"))                            // pool 3, tag 4
    .then(assertAllowP("A", 0, "t1", "t1"))                           // allow 5

  // A member's Allow into its personal device, before a pool gets the source tag.
  run sPoolPersonal =
    init
    .then(grantP(ROOT, NOERA, "A", adminCaps("t1"), 2, 6))            // era 0
    .then(grantP("A", 0, "U", OWN_T1, 1, 5))                          // era 1
    .then(enrollP("U", 1, "U", "t1", "t1"))                           // personal 2, tag 3
    .then(assertAllowP("U", 1, "t1", "U"))                            // allow 4
    .then(enrollPoolP("A", 0, "t1", "t1"))                            // pool 5, tag 6

  // A member without the pool right.
  run sPoolMember =
    init
    .then(grantP(ROOT, NOERA, "A", adminCaps("t1"), 2, 6))            // era 0
    .then(grantP("A", 0, "U", ENR_T1, 1, 5))                          // era 1

  // Adopt without the right to enroll.
  run sAdoptRightPrefix =
    init
    .then(grantP(ROOT, NOERA, "A", adminCaps("t1"), 2, 6))            // era 0
    .then(grantP(ROOT, NOERA, "B", adminCaps("t2"), 2, 6))            // era 1
    .then(enrollP("A", 0, "", "t1", "t1"))                            // node 2, tag 3
    .then(revokeSubjP(ROOT, "A"))

  // Adopt of someone else's personal device.
  run sAdoptPersonalPrefix =
    init
    .then(grantP(ROOT, NOERA, "A", adminCaps("t1"), 2, 6))            // era 0
    .then(grantP(ROOT, NOERA, "B", adminCaps("t1"), 2, 6))            // era 1
    .then(grantP("A", 0, "U", OWN_T1, 1, 5))                          // era 2
    .then(enrollP("U", 2, "U", "t1", ""))                             // personal 3
    .then(revokeEraP(ROOT, NOERA, 0))

  // A key without a live era retires an adopted node.
  run sNoEraRetirePrefix =
    init
    .then(grantP(ROOT, NOERA, "A", adminCaps("t1"), 2, 6))            // era 0
    .then(grantP(ROOT, NOERA, "B", adminCaps("t1"), 2, 6))            // era 1
    .then(enrollP("A", 0, "", "t1", ""))                              // node 2
    .then(revokeEraP(ROOT, NOERA, 0))
    .then(adoptFactP("B", 1, 2))

  // The owner retires a personal device under an era that is not its basis.
  run sOwnerRetirePrefix =
    init
    .then(grantP(ROOT, NOERA, "A", adminCaps("t1"), 2, 6))            // era 0
    .then(grantP(ROOT, NOERA, "B", adminCaps("t1"), 2, 6))            // era 1
    .then(grantP("A", 0, "U", OWN_T1, 1, 5))                          // era 2
    .then(grantP("B", 1, "U", OWN_T1, 1, 5))                          // era 3
    .then(enrollP("U", 2, "U", "t1", ""))                             // personal 4

  // An admin adopts an orphaned era whose nodes exceed the admin's remaining node limit.
  run sAdoptEraLimitPrefix =
    init
    .then(grantP(ROOT, NOERA, "A", adminCaps("t1"), 2, 6))            // era 0
    .then(grantP(ROOT, NOERA, "B", adminCaps("t1"), 2, 6))            // era 1
    .then(grantP("A", 0, "U", Set(cap("enroll", Set("t1"))), 2, 5))  // era 2
    .then(enrollP("B", 1, "", "t1", ""))                              // node 3
    .then(enrollP("U", 2, "", "t1", ""))                              // node 4
    .then(enrollP("U", 2, "", "t1", ""))                              // node 5
    .then(revokeEraP(ROOT, NOERA, 0))

  // A member with route-own: an Allow to prefixes behind its personal device from someone else's nodes.
  run sGwPersonalPrefix =
    init
    .then(grantP(ROOT, NOERA, "A", adminCaps("t1"), 3, 6))            // era 0
    .then(grantP("A", 0, "U", OWN_T1.union(Set(cap("routeOwn", Set()))), 2, 5)) // era 1
    .then(enrollP("U", 1, "U", "t1", ""))                             // personal 2
    .then(assertRouteP("U", 1, 2))                                    // route 4
    .then(enrollP("A", 0, "", "t1", "t1"))                            // node 5, tag 6

  // An admin's personal device carries an area tag: an Allow to prefixes behind it names the tag, not the owner.
  run sGwTagPrefix =
    init
    .then(grantP(ROOT, NOERA, "A", adminCaps("t1"), 3, 6))            // era 0
    .then(enrollP("A", 0, "A", "t1", "t1"))                           // personal 1, tag 2
    .then(assertRouteP("A", 0, 1))                                    // route 3
    .then(enrollP("A", 0, "", "t1", "t1"))                            // node 4, tag 5
    .then(assertGwAllowP("A", 0, "t1", "t1"))                         // allow 6

  // ---------- operator scenarios ----------
  // Planned admin handover: Revoke then Adopt, flows are preserved.
  run sHandover =
    init
    .then(grantP(ROOT, NOERA, "A", adminCaps("t1"), 2, 6))            // era 0
    .then(grantP(ROOT, NOERA, "B", adminCaps("t1"), 2, 6))            // era 1
    .then(enrollP("A", 0, "", "t1", "t1"))                            // node 2, tag 3
    .then(enrollP("A", 0, "", "t1", "t1"))                            // node 4, tag 5
    .then(assertAllowP("A", 0, "t1", "t1"))                           // allow 6
    .then(revokeEraP("A", NOERA, 0))
    .then(adoptFactP("B", 1, 2)).then(adoptFactP("B", 1, 3))
    .then(adoptFactP("B", 1, 4)).then(adoptFactP("B", 1, 5))
    .then(adoptFactP("B", 1, 6))

  // Admin key theft: the root revokes the era and the subject, a second admin adopts the honest part.
  run sTheft =
    init
    .then(grantP(ROOT, NOERA, "B", adminCaps("t1"), 2, 6))            // era 0
    .then(grantP(ROOT, NOERA, "A", adminCaps("t1"), 2, 6))            // era 1
    .then(enrollP("A", 1, "", "t1", "t1"))                            // node 2, tag 3 (honest)
    .then(enrollP("A", 1, "", "t1", "t1"))                            // node 4, tag 5 (thief)
    .then(assertAllowP("A", 1, "t1", "t1"))                           // allow 6 (thief)
    .then(revokeEraP(ROOT, NOERA, 1))
    .then(revokeSubjP(ROOT, "A"))
    .then(adoptFactP("B", 0, 2)).then(adoptFactP("B", 0, 3))

  // Forgotten renewal: eras expired, new Grant to the same subjects and Adopt.
  run sForgotten =
    init
    .then(grantP(ROOT, NOERA, "A", adminCaps("t1"), 2, 3))            // era 0, term 3
    .then(grantP("A", 0, "U", OWN_T1, 1, 3))                          // era 1, term 3
    .then(enrollP("U", 1, "U", "t1", "t1"))                           // personal 2, tag 3
    .then(tick).then(tick).then(tick)
    .then(grantP(ROOT, NOERA, "A", adminCaps("t1"), 2, 9))            // era 4
    .then(grantP("A", 4, "U", OWN_T1, 1, 8))                          // era 5
    .then(adoptFactP("U", 5, 2)).then(adoptFactP("U", 5, 3))

  // Forgotten admin renewal: member eras become orphans and are adopted by the successor.
  run sForgottenAdminPrefix =
    init
    .then(grantP(ROOT, NOERA, "A", adminCaps("t1"), 2, 3))            // era 0, term 3
    .then(grantP("A", 0, "U", OWN_T1, 1, 6))                          // era 1, term longer than issuer's
    .then(enrollP("U", 1, "U", "t1", "t1"))                           // personal 2, tag 3
    .then(enrollP("A", 0, "", "t1", "t1"))                            // server 4, tag 5
    .then(assertAllowP("U", 1, "t1", "U"))                            // allow 6
    .then(tick).then(tick).then(tick)
    .then(grantP(ROOT, NOERA, "A", adminCaps("t1"), 2, 9))            // era 7

  // Retire takes down the node's tags: retracting one afterwards is inadmissible.
  run sRetireTagsPrefix =
    init
    .then(grantP(ROOT, NOERA, "A", adminCaps("t1"), 2, 6))            // era 0
    .then(enrollP("A", 0, "", "t1", "t1"))                            // node 1, tag 2
    .then(retireP("A", 0, 1))
}

module clean {
  import fold(MUTANTS = Set()).*

  run orphanTagTest = sOrphanTag.expect(allInv and not(flows.contains((2, 4))))
  run puppetTest = sPuppet.expect(allInv and flows == Set())
  run revokedEraTest = sRevokedEraPrefix.then(adoptEraP("B", 1, 2).fail())
  run expiredTest = sExpiredPrefix.then(extendP(ROOT, NOERA, 0, 6).fail())
  run ownRouteTest = sOwnRoutePrefix.then(assertRouteP("U", 1, 2).fail())
  run routeOwnTest = init
    .then(grantP(ROOT, NOERA, "A", adminCaps("t1"), 2, 6))
    .then(grantP("A", 0, "U", OWN_T1.union(Set(cap("routeOwn", Set()))), 1, 5))
    .then(enrollP("U", 1, "U", "t1", ""))
    .then(assertRouteP("U", 1, 2))
    .expect(allInv)
  run personalTest = sPersonal.expect(allInv and not(flows.contains((4, 2))) and flows.contains((2, 4)))
  run adoptRightTest = sAdoptRightPrefix.then(adoptFactP("B", 1, 2).fail())
  run adoptPersonalTest = sAdoptPersonalPrefix.then(adoptFactP("B", 1, 3).fail())
  run noEraRetireTest = sNoEraRetirePrefix.then(retireP("A", 0, 2).fail())
  run adoptEraLimitTest = sAdoptEraLimitPrefix.then(adoptEraP("B", 1, 2).fail())
  run ownerRetireEraTest = sOwnerRetirePrefix.then(retireP("U", 3, 4).fail())
  run ownerRetireTest = sOwnerRetirePrefix.then(retireP("U", NOERA, 4)).expect(allInv and fact(4).gone)
  run handoverTest = sHandover.expect(allInv and flows == Set((2, 4), (4, 2)))
  run theftTest = sTheft.expect(allInv and flows == Set() and nodeActive(2) and not(nodeActive(4)))
  run forgottenTest = sForgotten.expect(allInv and nodeActive(2) and nodeTagSet(2) == Set("U", "t1"))
  run forgottenAdminTest = sForgottenAdminPrefix.then(adoptEraP("A", 7, 1)).then(adoptFactP("A", 7, 4)).then(adoptFactP("A", 7, 5))
    .expect(allInv and nodeActive(2) and flows == Set((4, 2)))
  run retireTagsTest = sRetireTagsPrefix.expect(allInv and fact(2).gone).then(retractP("A", 0, 2).fail())
  run rootAdoptEraTest = sPuppet.then(adoptEraP(ROOT, NOERA, 1)).expect(allInv and era(1).issuer == NOERA and nodeActive(2))
  run poolTest = sPool.expect(allInv and flows == Set((3, 1)))
  run poolLimitTest = sPool.then(enrollPoolP("A", 0, "t1", "").fail())
  run poolRightTest = sPoolMember.then(enrollPoolP("U", 1, "t1", "").fail())
  run retirePoolTest = sPool.then(retireP("A", 0, 3)).expect(allInv and flows == Set() and fact(4).gone)
  run poolPersonalTest = sPoolPersonal.expect(allInv and flows == Set())
  run poolAllowLaterTest = sPoolPersonal.then(assertAllowP("U", 1, "t1", "U")).expect(allInv and flows == Set())
  run gwPersonalTest = sGwPersonalPrefix.then(assertGwAllowP("U", 1, "t1", "U").fail())
  run gwPersonalOtherUserTest = sGwPersonalPrefix.then(assertGwAllowP("U", 1, "A", "U").fail())
  run gwPersonalOwnTest = sGwPersonalPrefix
    .then(enrollP("U", 1, "U", "t1", ""))                             // personal 7
    .then(assertGwAllowP("U", 1, "U", "U"))                           // allow 9
    .expect(allInv and flows == Set((7, 2)))
  run gwPersonalNodeOnlyTest = sGwPersonalPrefix.then(assertAllowP("U", 1, "t1", "U")).expect(allInv and flows == Set((5, 2)))
  run gwTagTest = sGwTagPrefix.expect(allInv and flows == Set())
  run gwTagOwnTest = sGwTagPrefix
    .then(enrollP("A", 0, "A", "t1", ""))                             // personal 7
    .then(assertGwAllowP("A", 0, "A", "t1"))                          // allow 9
    .expect(allInv and flows == Set((7, 1)))
  run gwDnsInsideTest = sGwTagPrefix
    .then(enrollP("A", 0, "A", "t1", ""))                             // personal 7
    .then(assertGwAllowP("A", 0, "A", "t1"))                          // allow 9
    .then(retractP("A", 0, 3))
    .then(assertRouteDnsP("A", 0, 1, "inside"))                       // route 10
    .expect(allInv and fact(10).dns == "inside" and flows == Set((7, 1)))
  run gwDnsNoFlowTest = sGwTagPrefix
    .then(enrollP("A", 0, "A", "t1", ""))                             // personal 7
    .then(retractP("A", 0, 3))
    .then(assertRouteDnsP("A", 0, 1, "inside"))                       // route 9
    .expect(allInv and flows == Set())
  run gwDnsOutsideTest = sGwTagPrefix.then(assertRouteDnsP("A", 0, 1, "outside").fail())
  run gwDnsReservedTest = sGwTagPrefix.then(assertRouteDnsP("A", 0, 1, "reserved").fail())
  run gwNoRouteTest = sGwPersonalPrefix
    .then(enrollP("U", 1, "U", "t1", ""))                             // personal 7
    .then(assertGwAllowP("U", 1, "U", "U"))                           // allow 9
    .then(retractP("U", 1, 4))
    .expect(allInv and flows == Set())
  run selfAdoptEraTest = sPuppet.then(grantP(ROOT, NOERA, "U", adminCaps("t1"), 2, 6)).then(adoptEraP("U", 8, 1).fail())
}

module mOrphanNodeFacts {
  import fold(MUTANTS = Set("orphanNodeFacts")).*
  run caughtTest = sOrphanTag.expect(not(allInv))
}
module mNoCascade {
  import fold(MUTANTS = Set("noCascade")).*
  run caughtTest = sPuppet.expect(not(allInv))
}
module mAdoptRevokedEra {
  import fold(MUTANTS = Set("adoptRevokedEra")).*
  run caughtTest = sRevokedEraPrefix.then(adoptEraP("B", 1, 2)).expect(not(allInv))
}
module mExtendExpired {
  import fold(MUTANTS = Set("extendExpired")).*
  run caughtTest = sExpiredPrefix.then(extendP(ROOT, NOERA, 0, 6)).expect(not(allInv))
}
module mEnrollOwnRoute {
  import fold(MUTANTS = Set("enrollOwnRoute")).*
  run caughtTest = sOwnRoutePrefix.then(assertRouteP("U", 1, 2)).expect(not(allInv))
}
module mPersonalAnyAuthor {
  import fold(MUTANTS = Set("personalAnyAuthor")).*
  run caughtTest = sPersonal.expect(not(allInv))
}
module mAdoptNoRight {
  import fold(MUTANTS = Set("adoptNoRight")).*
  run caughtTest = sAdoptRightPrefix.then(adoptFactP("B", 1, 2)).expect(not(allInv))
}
module mAdoptPersonalByOther {
  import fold(MUTANTS = Set("adoptPersonalByOther")).*
  run caughtTest = sAdoptPersonalPrefix.then(adoptFactP("B", 1, 3)).expect(not(allInv))
}

module mOwnerRetireAnyEra {
  import fold(MUTANTS = Set("ownerRetireAnyEra")).*
  run caughtTest = sOwnerRetirePrefix.then(retireP("U", 3, 4))
}

module mRetireKeepsFacts {
  import fold(MUTANTS = Set("retireKeepsFacts")).*
  run caughtTest = sRetireTagsPrefix.expect(not(allInv))
}

module mAdoptEraNoLimit {
  import fold(MUTANTS = Set("adoptEraNoLimit")).*
  run caughtTest = sAdoptEraLimitPrefix.then(adoptEraP("B", 1, 2)).expect(not(allInv))
}

module mGwAnySource {
  import fold(MUTANTS = Set("gwAnySource")).*
  run caughtTest = sGwTagPrefix.expect(not(allInv))
}
module mGwOwnAnySource {
  import fold(MUTANTS = Set("gwOwnAnySource")).*
  run caughtTest = sGwPersonalPrefix.then(assertGwAllowP("U", 1, "t1", "U")).expect(not(allInv))
}

module mDnsOutside {
  import fold(MUTANTS = Set("dnsOutside")).*
  run caughtTest = sGwTagPrefix.then(assertRouteDnsP("A", 0, 1, "outside")).expect(not(allInv))
}
module mDnsReserved {
  import fold(MUTANTS = Set("dnsReserved")).*
  run caughtTest = sGwTagPrefix.then(assertRouteDnsP("A", 0, 1, "reserved")).expect(not(allInv))
}

module mPoolNoRight {
  import fold(MUTANTS = Set("poolNoRight")).*
  run caughtTest = sPoolMember.then(enrollPoolP("U", 1, "t1", "")).expect(not(allInv))
}
module mPoolNoLimit {
  import fold(MUTANTS = Set("poolNoLimit")).*
  run caughtTest = sPool.then(enrollPoolP("A", 0, "t1", "")).expect(not(allInv))
}
module mPoolAsPeer {
  import fold(MUTANTS = Set("poolAsPeer")).*
  run caughtTest = sPool.expect(not(allInv))
}
module mPoolToPersonal {
  import fold(MUTANTS = Set("poolToPersonal")).*
  run caughtTest = sPoolPersonal.expect(not(allInv))
}
