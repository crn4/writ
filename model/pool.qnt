// Pool members model: ephemeral members join enrolled nodes
// through a pool's delegation, presented to each node over its WireGuard port with a cookie, never via the ledger.
// Assumptions: every receiver holds the chain state (pools in force, links by rules, personal devices, block time,
// ChainID) and checks everything itself; the network adversary replays any packet from any source, gets any node's
// cookie for any source (source ownership only limits denial of service, endpoints are out of scope), and forges
// introductions with keys it holds (stolen pools and nodes, its own member keys); an honest member's key is never
// the adversary's.
// Abstractions: one shared block time; a link is a rule between a group (pool or node) and a node; the cookie is
// MAC(node secret, source, member key) inside the member-signed introduction; WireGuard keys and handshakes are out of
// scope (a member key stands for both); a member's peers are the nodes holding it.
// Out of scope (fold and data plane, checked there): PoolLimit within the era's node limit, a pool only a flow source
// and never towards a personal device, Retire rights, a pool never a peer; endpoints; freshness of members (full agents).
module pool {
  const MUTANTS: Set[str]
  def mut(x: str): bool = MUTANTS.contains(x)

  pure val NODES = Set("s1", "s2", "lap")
  pure val PERSONAL = Set("lap")
  pure val POOLS = Set("p1", "p2")
  pure val STOLEN = Set("p2", "s2")
  pure val MEMBERS = Set("m1", "m2", "m3")
  pure val ADVKEYS = Set("m3")
  pure val SOURCES = Set("a", "b")
  pure val MAXT = 40
  pure val CAP = 24
  pure val MAXMEMBERS = 2

  type Deleg = { pool: str, key: str, notAfter: int, chain: int }
  type Intro = { d: Deleg, cookie: (str, str, str), signer: str }
  type Member = { d: Deleg, at: int, via: str, intro: Intro }

  var t: int
  var chain: int
  var live: Set[str]
  var links: Set[(str, str)]
  var issued: Set[Deleg]
  var cookies: Set[(str, str, str)]
  var wire: Set[Intro]
  var members: str -> Set[Member]

  def adv(signer: str): bool = signer == "x"
  def holds(signer: str, key: str): bool = signer == key and not(key.in(ADVKEYS)) or adv(signer) and (key.in(STOLEN) or key.in(ADVKEYS))
  def signedByPool(d: Deleg): bool = issued.contains(d)
  val receivers: Set[str] = if (mut("memberAccepts")) NODES.union(MEMBERS) else NODES
  def group(n: str): str = if (n == "m2") "p2" else if (n.in(MEMBERS)) "p1" else n
  def keep(n: str, m: Member, now: int): bool = all {
    mut("noExpiry") or now < m.d.notAfter,
    mut("keepOnRetire") or live.contains(m.d.pool) or not(m.d.pool.in(POOLS)),
    mut("keepUnlinked") or links.contains((m.d.pool, group(n))),
    mut("anyChain") or m.d.chain == chain,
  }
  def rebuild(ms: str -> Set[Member], now: int): str -> Set[Member] = ms.keys().mapBy(n => ms.get(n).filter(m => keep(n, m, now)))
  def peersOf(m: str): Set[str] = members.keys().filter(n => members.get(n).exists(x => x.d.key == m))

  action init = all {
    t' = 1, chain' = 1, live' = POOLS,
    links' = Set(("p1", "s1"), ("p1", "s2"), ("p2", "s1"), ("p1", "lap"), ("s2", "s1"), ("p1", "p2")),
    issued' = Set(), cookies' = Set(), wire' = Set(), members' = NODES.union(MEMBERS).mapBy(_ => Set()),
  }

  action sameChain = all { chain' = chain, live' = live, links' = links }

  action issue(p: str, key: str, notAfter: int): bool = all {
    p.in(POOLS) or p.in(STOLEN), live.contains(p) or not(p.in(POOLS)), t < notAfter, notAfter <= MAXT,
    if (p.in(STOLEN)) key.in(ADVKEYS.union(STOLEN).union(NODES))
    else all { key.in(MEMBERS), not(key.in(ADVKEYS)), notAfter <= t + CAP,
      not(issued.exists(d => d.key == key and d.chain == chain and t < d.notAfter)) },
    issued' = issued.union(Set({ pool: p, key: key, notAfter: notAfter, chain: chain })),
    t' = t, sameChain, cookies' = cookies, wire' = wire, members' = members,
  }

  action hello(n: str, src: str, key: str): bool = all {
    cookies' = cookies.union(Set((n, src, key))),
    t' = t, sameChain, issued' = issued, wire' = wire, members' = members,
  }

  action send(d: Deleg, dst: str, src: str, signer: str): bool = all {
    signedByPool(d), holds(signer, d.key), cookies.contains((dst, src, d.key)),
    wire' = wire.union(Set({ d: d, cookie: (dst, src, d.key), signer: signer })),
    t' = t, sameChain, issued' = issued, cookies' = cookies, members' = members,
  }

  action forge(d: Deleg, dst: str, cookie: (str, str, str)): bool = all {
    wire' = wire.union(Set({ d: d, cookie: cookie, signer: "x" })),
    t' = t, sameChain, issued' = issued, cookies' = cookies, members' = members,
  }

  def accepts(n: str, i: Intro, src: str): bool = all {
    mut("noCookie") or cookies.contains(i.cookie),
    mut("cookieAnySource") or i.cookie == (n, src, i.d.key),
    mut("noMemberSig") or holds(i.signer, i.d.key),
    mut("noPoolSig") or signedByPool(i.d),
    mut("noPoolKind") or i.d.pool.in(POOLS),
    mut("acceptRetired") or live.contains(i.d.pool) or not(i.d.pool.in(POOLS)),
    mut("trustLink") or links.contains((i.d.pool, group(n))),
    mut("personalAccepts") or not(n.in(PERSONAL)),
    mut("anyChain") or i.d.chain == chain,
    mut("acceptExpired") or t < i.d.notAfter,
    mut("noCap") or i.d.notAfter <= t + CAP,
    mut("noUnique") or all { not(i.d.key.in(NODES.union(POOLS))), members.get(n).forall(m => m.d.key != i.d.key) },
    mut("noLimit") or members.get(n).size() < MAXMEMBERS,
  }

  action introduce(n: str, i: Intro, src: str): bool = all {
    n.in(receivers), wire.contains(i), accepts(n, i, src),
    members' = members.put(n, members.get(n).union(Set({ d: i.d, at: t, via: src, intro: i }))),
    t' = t, sameChain, issued' = issued, cookies' = cookies, wire' = wire,
  }

  action tick: bool = all {
    t < MAXT, t' = t + 1, members' = rebuild(members, t + 1),
    sameChain, issued' = issued, cookies' = cookies, wire' = wire,
  }

  action retire(p: str): bool = all {
    live.contains(p), live' = live.exclude(Set(p)),
    members' = members.keys().mapBy(n => members.get(n).filter(m => mut("keepOnRetire") or m.d.pool != p)),
    t' = t, chain' = chain, links' = links, issued' = issued, cookies' = cookies, wire' = wire,
  }

  action unlink(p: str, n: str): bool = all {
    links.contains((p, n)), links' = links.exclude(Set((p, n))),
    members' = members.keys().mapBy(r => members.get(r).filter(m => mut("keepUnlinked") or not(m.d.pool == p and group(r) == n))),
    t' = t, chain' = chain, live' = live, issued' = issued, cookies' = cookies, wire' = wire,
  }

  action regenesis: bool = all {
    chain < 2, chain' = chain + 1,
    members' = members.keys().mapBy(n => members.get(n).filter(m => mut("anyChain") or m.d.chain == chain + 1)),
    t' = t, live' = live, links' = links, issued' = issued, cookies' = cookies, wire' = wire,
  }

  val allKeys: Set[str] = MEMBERS.union(NODES).union(POOLS)
  val anyDeleg: Set[Deleg] = issued.union(Set({ pool: "p1", key: "m3", notAfter: 10, chain: 1 }, { pool: "p1", key: "s1", notAfter: 10, chain: 1 }))

  action step = any {
    nondet p = POOLS.union(STOLEN).oneOf() nondet k = allKeys.oneOf() nondet na = 2.to(MAXT).oneOf() issue(p, k, na),
    nondet n = NODES.union(MEMBERS).oneOf() nondet s = SOURCES.oneOf() nondet k = allKeys.oneOf() hello(n, s, k),
    nondet d = anyDeleg.oneOf() nondet dst = NODES.union(MEMBERS).oneOf() nondet s = SOURCES.oneOf() nondet g = allKeys.union(Set("x")).oneOf()
      send(d, dst, s, g),
    nondet d = anyDeleg.oneOf() nondet dst = NODES.union(MEMBERS).oneOf() nondet s = SOURCES.oneOf() forge(d, dst, (dst, s, d.key)),
    nondet n = NODES.union(MEMBERS).oneOf() nondet i = wire.union(Set({ d: { pool: "p1", key: "m1", notAfter: 2, chain: 1 }, cookie: ("s1", "a", "m1"), signer: "m1" })).oneOf()
      nondet s = SOURCES.oneOf() introduce(n, i, s),
    tick,
    nondet p = POOLS.oneOf() retire(p),
    nondet p = POOLS.oneOf() nondet n = NODES.oneOf() unlink(p, n),
    regenesis,
  }

  def all_members: Set[(str, Member)] = members.keys().map(n => members.get(n).map(m => (n, m))).flatten()

  val invRights: bool = all_members.forall(x => x._2.d.pool.in(POOLS) and live.contains(x._2.d.pool) and links.contains((x._2.d.pool, group(x._1))))
  val invExpired: bool = all_members.forall(x => t < x._2.d.notAfter)
  val invUnique: bool = all_members.forall(x => not(x._2.d.key.in(NODES.union(POOLS))))
    and members.keys().forall(n => members.get(n).forall(a => members.get(n).forall(b => a == b or a.d.key != b.d.key)))
  val invCap: bool = all_members.forall(x => x._2.d.notAfter <= x._2.at + CAP)
  val invMemberSide: bool = MEMBERS.forall(m => members.get(m) == Set() and peersOf(m).subseteq(NODES.exclude(PERSONAL)))
  val invPersonal: bool = PERSONAL.forall(n => members.get(n) == Set())
  val invLimit: bool = members.keys().forall(n => members.get(n).size() <= MAXMEMBERS)
  val invChain: bool = all_members.forall(x => x._2.d.chain == chain)
  val invIntro: bool = all_members.forall(x => x._2.intro.cookie == (x._1, x._2.via, x._2.d.key) and cookies.contains(x._2.intro.cookie))
  val invSigned: bool = all_members.forall(x => holds(x._2.intro.signer, x._2.d.key) and signedByPool(x._2.d))
  val inv: bool = invRights and invExpired and invUnique and invCap and invMemberSide and invPersonal and invLimit and invChain and invIntro and invSigned

  pure val d1: Deleg = { pool: "p1", key: "m1", notAfter: 10, chain: 1 }
  def intro(d: Deleg, dst: str, src: str, signer: str): Intro = { d: d, cookie: (dst, src, d.key), signer: signer }
  val i1: Intro = intro(d1, "s1", "a", "m1")
  run pIssued = init.then(issue("p1", "m1", 10)).then(hello("s1", "a", "m1")).then(send(d1, "s1", "a", "m1"))
  run pJoined = pIssued.then(introduce("s1", i1, "a"))
  run pToS2 = init.then(issue("p1", "m1", 10)).then(hello("s2", "a", "m1")).then(send(d1, "s2", "a", "m1"))
  run pLinked = pToS2.then(introduce("s2", intro(d1, "s2", "a", "m1"), "a"))
  run pUnlinked = pToS2.then(unlink("p1", "s2")).then(introduce("s2", intro(d1, "s2", "a", "m1"), "a"))
  run pStolenLong = init.then(issue("p2", "m3", 40)).then(hello("s1", "a", "m3")).then(send({ ...d1, pool: "p2", key: "m3", notAfter: 40 }, "s1", "a", "x"))
    .then(introduce("s1", intro({ ...d1, pool: "p2", key: "m3", notAfter: 40 }, "s1", "a", "x"), "a"))
  run pStolenNode = init.then(issue("p2", "s2", 10)).then(hello("s1", "a", "s2")).then(send({ ...d1, pool: "p2", key: "s2" }, "s1", "a", "x"))
    .then(introduce("s1", intro({ ...d1, pool: "p2", key: "s2" }, "s1", "a", "x"), "a"))
  run pNodePool = init.then(issue("s2", "m3", 10)).then(hello("s1", "a", "m3")).then(send({ ...d1, pool: "s2", key: "m3" }, "s1", "a", "x"))
    .then(introduce("s1", intro({ ...d1, pool: "s2", key: "m3" }, "s1", "a", "x"), "a"))
  run pPersonal = init.then(issue("p1", "m1", 10)).then(hello("lap", "a", "m1")).then(send(d1, "lap", "a", "m1")).then(introduce("lap", intro(d1, "lap", "a", "m1"), "a"))
  run pMember = pIssued.then(hello("m2", "a", "m1")).then(send(d1, "m2", "a", "m1")).then(introduce("m2", intro(d1, "m2", "a", "m1"), "a"))
  run pThree = init.then(issue("p1", "m1", 10)).then(issue("p1", "m2", 10)).then(issue("p2", "m3", 10))
    .then(hello("s1", "a", "m1")).then(hello("s1", "a", "m2")).then(hello("s1", "a", "m3"))
    .then(send(d1, "s1", "a", "m1")).then(send({ ...d1, key: "m2" }, "s1", "a", "m2")).then(send({ ...d1, pool: "p2", key: "m3" }, "s1", "a", "x"))
    .then(introduce("s1", i1, "a")).then(introduce("s1", intro({ ...d1, key: "m2" }, "s1", "a", "m2"), "a"))
    .then(introduce("s1", intro({ ...d1, pool: "p2", key: "m3" }, "s1", "a", "x"), "a"))
  run pForgedMember = pIssued.then(hello("s2", "a", "m1")).then(forge(d1, "s2", ("s2", "a", "m1"))).then(introduce("s2", intro(d1, "s2", "a", "x"), "a"))
  run pForgedPool = init.then(hello("s1", "a", "m3")).then(forge({ ...d1, key: "m3" }, "s1", ("s1", "a", "m3")))
    .then(introduce("s1", intro({ ...d1, key: "m3" }, "s1", "a", "x"), "a"))
  run pOtherSource = pIssued.then(hello("s1", "b", "m1")).then(introduce("s1", i1, "b"))
  run pNoCookie = init.then(issue("p2", "m3", 10)).then(forge({ ...d1, pool: "p2", key: "m3" }, "s1", ("s1", "a", "m3")))
    .then(introduce("s1", intro({ ...d1, pool: "p2", key: "m3" }, "s1", "a", "x"), "a"))
  run pRetired = pIssued.then(retire("p1")).then(introduce("s1", i1, "a"))
  run pExpired = init.then(issue("p1", "m1", 2)).then(hello("s1", "a", "m1")).then(send({ ...d1, notAfter: 2 }, "s1", "a", "m1")).then(tick)
    .then(introduce("s1", intro({ ...d1, notAfter: 2 }, "s1", "a", "m1"), "a"))
}

module cleanp {
  import pool(MUTANTS = Set()).*
  run joinTest = pJoined.expect(members.get("s1").size() == 1 and peersOf("m1") == Set("s1") and inv)
  run expiryTest = pJoined.then(9.reps(_ => tick)).expect(members.get("s1") == Set() and inv)
  run retireTest = pJoined.then(retire("p1")).expect(members.get("s1") == Set() and peersOf("m1") == Set() and inv)
  run unlinkTest = pJoined.then(unlink("p1", "s1")).expect(members.get("s1") == Set() and peersOf("m1") == Set() and inv)
  run regenesisTest = pJoined.then(regenesis).expect(members.get("s1") == Set() and inv)
  run reissueTest = pJoined.then(regenesis).then(issue("p1", "m1", 10)).expect(inv)
  run replayTest = pJoined.then(introduce("s1", i1, "a")).fail()
  run otherNodeTest = pIssued.then(hello("s2", "a", "m1")).then(introduce("s2", i1, "a")).fail()
  run otherSourceTest = pOtherSource.fail()
  run unlinkedTest = pUnlinked.fail()
  run linkedTest = pLinked.expect(members.get("s2").size() == 1 and inv)
  run stolenNodeKeyTest = init.then(issue("p2", "s1", 10)).then(hello("s1", "a", "s1")).then(send({ ...d1, pool: "p2", key: "s1" }, "s1", "a", "x")).fail()
  run stolenNodeAsMemberTest = pStolenNode.fail()
  run poolKeyAsMemberTest = init.then(issue("p2", "p2", 10)).then(hello("s1", "a", "p2")).then(send({ ...d1, pool: "p2", key: "p2" }, "s1", "a", "x"))
    .then(introduce("s1", intro({ ...d1, pool: "p2", key: "p2" }, "s1", "a", "x"), "a")).fail()
  run stolenLongTest = pStolenLong.fail()
  run nodeAsPoolTest = pNodePool.fail()
  run memberReceiverTest = pMember.fail()
  run personalTest = pPersonal.fail()
  run limitTest = pThree.fail()
  run forgedMemberTest = pForgedMember.fail()
  run forgedPoolTest = pForgedPool.fail()
  run noCookieTest = pNoCookie.fail()
  run retiredTest = pRetired.fail()
  run expiredTest = pExpired.fail()
}
module mNoExpiry {
  import pool(MUTANTS = Set("noExpiry")).*
  run caughtTest = pJoined.then(9.reps(_ => tick)).expect(not(inv))
}
module mKeepOnRetire {
  import pool(MUTANTS = Set("keepOnRetire")).*
  run caughtTest = pJoined.then(retire("p1")).expect(not(inv))
}
module mKeepUnlinked {
  import pool(MUTANTS = Set("keepUnlinked")).*
  run caughtTest = pJoined.then(unlink("p1", "s1")).expect(not(inv))
}
module mAnyChain {
  import pool(MUTANTS = Set("anyChain")).*
  run caughtTest = pJoined.then(regenesis).expect(not(inv))
}
module mNoCookie {
  import pool(MUTANTS = Set("noCookie")).*
  run caughtTest = pNoCookie.expect(not(inv))
}
module mCookieAnySource {
  import pool(MUTANTS = Set("cookieAnySource")).*
  run caughtTest = pOtherSource.expect(not(inv))
}
module mNoMemberSig {
  import pool(MUTANTS = Set("noMemberSig")).*
  run caughtTest = pForgedMember.expect(not(inv))
}
module mNoPoolSig {
  import pool(MUTANTS = Set("noPoolSig")).*
  run caughtTest = pForgedPool.expect(not(inv))
}
module mNoPoolKind {
  import pool(MUTANTS = Set("noPoolKind")).*
  run caughtTest = pNodePool.expect(not(inv))
}
module mAcceptRetired {
  import pool(MUTANTS = Set("acceptRetired")).*
  run caughtTest = pRetired.expect(not(inv))
}
module mTrustLink {
  import pool(MUTANTS = Set("trustLink")).*
  run caughtTest = pUnlinked.expect(not(inv))
}
module mPersonalAccepts {
  import pool(MUTANTS = Set("personalAccepts")).*
  run caughtTest = pPersonal.expect(not(inv))
}
module mAcceptExpired {
  import pool(MUTANTS = Set("acceptExpired")).*
  run caughtTest = pExpired.expect(not(inv))
}
module mNoCap {
  import pool(MUTANTS = Set("noCap")).*
  run caughtTest = pStolenLong.expect(not(inv))
}
module mNoUnique {
  import pool(MUTANTS = Set("noUnique")).*
  run caughtTest = pStolenNode.expect(not(inv))
}
module mNoLimit {
  import pool(MUTANTS = Set("noLimit")).*
  run caughtTest = pThree.expect(not(inv))
}
module mMemberAccepts {
  import pool(MUTANTS = Set("memberAccepts")).*
  run caughtTest = pMember.expect(not(inv))
}
