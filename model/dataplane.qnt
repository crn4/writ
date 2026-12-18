// Data plane model: agents build peers, AllowedIPs, WireGuard sessions and a receiver flow table
// from the chain state they have applied, and an attacker delivers any packet to any agent.
// The chain is abstracted to what the access definition yields per block: permitted flows
// (source node, destination node, port) with the time until which they are in force, the nodes
// in force, the gateways' routes and the block time; fold.qnt checks how these arise.
// Endpoints and the relay belong to the attacker's network: a packet may arrive from anywhere,
// and only its WireGuard key (authenticated by the handshake) and its source address count.
// A prefix flow (client, gateway, target, port) is permitted by an Allow with prefixes and covers the
// targets it shares with the gateway's Routes in force, never a network address; the gateway forwards
// it to its LAN unless the target is one of the gateway's own local addresses, and the LAN only answers
// flows a client opened. The client routes a target through a gateway by local choice (per gateway,
// never one target through two gateways) and accepts from it only replies on flows it opened through
// that gateway; changing the choice closes the client's flows through a gateway it no longer selects.
// A forwarded packet's source is the client's own node address (transit traffic from a prefix source
// is not modelled), and a LAN target stands for a prefix, so the subtraction of a gateway's connected
// subnets from a wider Route is left to the agent. DNS answers only for the node itself and its peers.
// An agent's apply is atomic here (peers, AllowedIPs and the filter's view change in one step); the
// agent changes them one after another, which is safe only because no gateway's AllowedIPs, an exit's
// included, contain a network address, and that is checked by the agent's tests, not by this model.
// One protocol, no source ports.
module dataplane {
  const MUTANTS: Set[str]
  def mut(x: str): bool = MUTANTS.contains(x)

  pure val NODES = Set("a", "b", "c")
  pure val PREFIXES = Set("p1", "p2")
  pure val LOCALS = Set("la", "lb", "lc")
  pure val LOCAL = Map("a" -> "la", "b" -> "lb", "c" -> "lc")
  pure val TARGETS = PREFIXES.union(LOCALS)
  pure val ADDRS = NODES.union(TARGETS)
  pure val PORTS = Set(1, 2)
  pure val MAXH = 8

  type Flow = (str, str, int)
  type PFlow = (str, str, str, int)
  type Grant = { f: Flow, until: int }
  type PGrant = { f: PFlow, until: int }
  type St = { perm: Set[Grant], pperm: Set[PGrant], force: Set[str], time: int, routes: str -> Set[str] }
  type Agent = {
    h: int, fresh: bool, peers: Set[str], allowed: str -> Set[str], sessions: Set[str],
    inb: Set[Flow], outb: Set[Flow], choice: str -> Set[str], fwd: Set[PFlow], pout: Set[PFlow],
  }
  type Acc = { ok: bool, x: str, k: str, a: str, p: int }
  type Ev = { kind: str, x: str, k: str, a: str, p: int }

  var chain: List[St]
  var agents: str -> Agent
  var last: Acc
  var ev: Ev
  var opened: Set[PFlow]

  pure val noAcc: Acc = { ok: false, x: "", k: "", a: "", p: 0 }
  pure val noEv: Ev = { kind: "", x: "", k: "", a: "", p: 0 }
  pure val genesis: St = { perm: Set(), pperm: Set(), force: NODES, time: 1, routes: NODES.mapBy(_ => Set()) }
  pure val noChoice: str -> Set[str] = NODES.mapBy(_ => Set())
  pure val down: Agent = {
    h: 0, fresh: false, peers: Set(), allowed: NODES.mapBy(_ => Set()), sessions: Set(),
    inb: Set(), outb: Set(), choice: noChoice, fwd: Set(), pout: Set(),
  }

  def top: St = chain[length(chain) - 1]
  def view(x: str): St = chain[agents.get(x).h]

  pure def inForce(s: St, f: Flow): bool = and {
    s.force.contains(f._1), s.force.contains(f._2), s.perm.exists(g => g.f == f and g.until > s.time),
  }
  pure def valid(s: St, f: Flow): bool = and {
    mut("ignoresForce") or (s.force.contains(f._1) and s.force.contains(f._2)),
    s.perm.exists(g => g.f == f and (mut("pastUntil") or g.until > s.time)),
  }
  pure def inForceP(s: St, f: PFlow): bool = and {
    s.force.contains(f._1), s.force.contains(f._2), s.pperm.exists(g => g.f == f and g.until > s.time),
    s.routes.get(f._2).contains(f._3), not(NODES.contains(f._3)),
  }
  pure def validP(s: St, f: PFlow): bool = and {
    s.force.contains(f._1), s.force.contains(f._2), s.pperm.exists(g => g.f == f and g.until > s.time),
    mut("routeNotIntersected") or s.routes.get(f._2).contains(f._3),
    mut("hairpinNetworkAddr") or not(NODES.contains(f._3)),
  }
  pure def prefixFlow(s: St, x: str, n: str): bool =
    TARGETS.union(NODES).exists(q => PORTS.exists(p => validP(s, (x, n, q, p)) or validP(s, (n, x, q, p))))
  pure def peersOf(s: St, x: str): Set[str] =
    NODES.filter(n => n != x and (PORTS.exists(p => valid(s, (n, x, p)) or valid(s, (x, n, p))) or prefixFlow(s, x, n)))
  pure def peersMut(s: St, x: str): Set[str] = if (mut("peersWithoutFlow")) NODES.exclude(Set(x)) else peersOf(s, x)
  pure def chosenOf(choice: str -> Set[str], n: str): Set[str] =
    if (mut("globalChoice")) NODES.fold(Set(), (acc, m) => acc.union(choice.get(m))) else choice.get(n)
  pure def allowedOf(s: St, x: str, choice: str -> Set[str]): str -> Set[str] = {
    val peers = peersMut(s, x)
    NODES.mapBy(n =>
      if (not(peers.contains(n))) Set()
      else {
        val routes = if (mut("routeWithoutChoice")) s.routes.get(n) else s.routes.get(n).intersect(chosenOf(choice, n))
        val own = if (mut("keepsNetworkAddrs")) routes else routes.exclude(NODES)
        Set(n).union(own)
      })
  }
  pure def keep(s: St, f: Flow): bool = if (mut("recheckReverse")) valid(s, (f._2, f._1, f._3)) else valid(s, f)
  pure def keepP(s: St, f: PFlow): bool = mut("prefixNoRecheck") or validP(s, f)
  pure def rebuild(s: St, x: str, g: Agent): Agent = {
    val peers = peersMut(s, x)
    {
      ...g,
      peers: peers,
      allowed: if (mut("allowedNotRebuilt")) g.allowed else allowedOf(s, x, g.choice),
      sessions: if (mut("keepsSessions")) g.sessions else g.sessions.intersect(peers),
      inb: if (mut("noRecheck")) g.inb else g.inb.filter(f => keep(s, f)),
      outb: if (mut("noRecheck") or mut("outboundNoRecheck")) g.outb else g.outb.filter(f => keep(s, f)),
      fwd: g.fwd.filter(f => keepP(s, f)),
      pout: g.pout.filter(f => keepP(s, f)),
    }
  }

  action init = all { chain' = [genesis], agents' = NODES.mapBy(_ => down), last' = noAcc, ev' = noEv, opened' = Set() }

  action block(s: St): bool = all {
    length(chain) < MAXH,
    chain' = chain.append(s), agents' = agents, last' = noAcc, ev' = noEv, opened' = opened,
  }
  action grant(f: Flow, until: int): bool = all {
    f._1 != f._2,
    block({ ...top, perm: top.perm.union(Set({ f: f, until: until })) }),
  }
  action revoke(f: Flow): bool = block({ ...top, perm: top.perm.filter(g => g.f != f) })
  action pgrant(f: PFlow, until: int): bool = all {
    f._1 != f._2,
    block({ ...top, pperm: top.pperm.union(Set({ f: f, until: until })) }),
  }
  action prevoke(f: PFlow): bool = block({ ...top, pperm: top.pperm.filter(g => g.f != f) })
  action retire(n: str): bool = all { top.force.contains(n), block({ ...top, force: top.force.exclude(Set(n)) }) }
  action enroll(n: str): bool = all { not(top.force.contains(n)), block({ ...top, force: top.force.union(Set(n)) }) }
  action route(g: str, r: Set[str]): bool = block({ ...top, routes: top.routes.set(g, r) })
  action tick: bool = block({ ...top, time: top.time + 1 })

  action setAgent(x: str, g: Agent): bool = all { agents' = agents.set(x, g), chain' = chain, last' = noAcc, ev' = noEv, opened' = opened }
  action event(e: Ev): bool = all { agents' = agents, chain' = chain, last' = noAcc, ev' = e, opened' = opened }

  action apply(x: str): bool = {
    val g = agents.get(x)
    all {
      g.h < length(chain) - 1,
      val s = chain[g.h + 1]
      val moved = { ...g, h: g.h + 1 }
      setAgent(x, if (g.fresh) rebuild(s, x, moved) else moved),
    }
  }
  action refresh(x: str): bool = {
    val g = agents.get(x)
    all { not(g.fresh), setAgent(x, rebuild(view(x), x, { ...g, fresh: true })) }
  }
  action stale(x: str): bool = {
    val g = agents.get(x)
    all {
      g.fresh,
      setAgent(x, if (mut("staleKeepsPeers")) { ...g, fresh: false }
        else { ...down, h: g.h, choice: g.choice }),
    }
  }
  action choose(x: str, gw: str, r: Set[str]): bool = {
    val g = agents.get(x)
    val c = g.choice.set(gw, r)
    val chosen = { ...g, choice: c, pout: if (mut("chooseKeepsFlows")) g.pout else g.pout.filter(f => f._2 != gw or r.contains(f._3)) }
    all {
      mut("globalChoice") or NODES.forall(m => m == gw or g.choice.get(m).intersect(r) == Set()),
      setAgent(x, if (g.fresh and not(mut("chooseKeepsAllowed"))) { ...chosen, allowed: allowedOf(view(x), x, c) } else chosen),
    }
  }
  action sendP(x: str, gw: str, q: str, p: int): bool = {
    val g = agents.get(x)
    all {
      g.fresh, mut("sendUnchosen") or g.allowed.get(gw).contains(q), mut("outboundUnchecked") or validP(view(x), (x, gw, q, p)),
      setAgent(x, { ...g, pout: g.pout.union(Set((x, gw, q, p))) }),
    }
  }
  action forwardIn(gw: str, k: str, q: str, p: int): bool = {
    val g = agents.get(gw)
    val f = (k, gw, q, p)
    all {
      g.fresh, g.sessions.contains(k), g.allowed.get(k).contains(k), TARGETS.union(NODES).contains(q),
      g.fwd.contains(f) or (validP(view(gw), f) and (mut("forwardToLocal") or q != LOCAL.get(gw))),
      agents' = agents.set(gw, { ...g, fwd: g.fwd.union(Set(f)) }),
      chain' = chain, last' = noAcc, ev' = { kind: "fwd", x: gw, k: k, a: q, p: p }, opened' = opened.union(Set(f)),
    }
  }
  action lanInject(gw: str, q: str, n: str, p: int): bool = {
    val g = agents.get(gw)
    val f = (n, gw, q, p)
    all {
      g.fresh, TARGETS.contains(q),
      any {
        all { g.fwd.contains(f), agents' = agents },
        all { mut("lanAnyClient"), not(g.fwd.contains(f)), NODES.exists(m => g.fwd.contains((m, gw, q, p))), agents' = agents },
        all { mut("lanOpensFlow"), not(g.fwd.contains(f)), agents' = agents.set(gw, { ...g, fwd: g.fwd.union(Set(f)) }) },
      },
      chain' = chain, last' = noAcc, ev' = { kind: "lan", x: gw, k: n, a: q, p: p }, opened' = opened,
    }
  }
  action deliverP(x: str, k: str, a: str, p: int): bool = {
    val g = agents.get(x)
    all {
      g.sessions.contains(k), TARGETS.contains(a),
      mut("anyAddress") or g.allowed.get(k).contains(a),
      g.pout.contains((x, k, a, p)) or (mut("replyAnyGateway") and NODES.exists(m => g.pout.contains((x, m, a, p)))),
      event({ kind: "reply", x: x, k: k, a: a, p: p }),
    }
  }
  pure def holds(g: Agent, x: str, k: str, a: str, p: int): bool = or {
    a == k and (g.inb.contains((k, x, p)) or g.outb.contains((x, k, p))),
    g.fwd.contains((k, x, a, p)),
    g.pout.contains((x, k, a, p)),
  }
  action errIn(x: str, k: str, a: str, p: int): bool = {
    val g = agents.get(x)
    all {
      g.sessions.contains(k),
      if (mut("errAnyPeer")) NODES.exists(m => holds(g, x, m, a, p)) else holds(g, x, k, a, p),
      event({ kind: "err", x: x, k: k, a: a, p: p }),
    }
  }
  action lanErr(gw: str, n: str, q: str, p: int): bool = {
    val g = agents.get(gw)
    all { g.fwd.contains((n, gw, q, p)), event({ kind: "lanerr", x: gw, k: n, a: q, p: p }) }
  }
  action dns(x: str, n: str): bool = {
    val g = agents.get(x)
    val known = if (mut("dnsWithoutFlow")) view(x).force.contains(n) else g.peers.contains(n)
    event({ kind: if (g.fresh and (n == x or known)) "dns" else "nx", x: x, k: n, a: "", p: 0 })
  }
  action handshake(x: str, k: str): bool = {
    val g = agents.get(x)
    all { mut("handshakeAnyKey") or g.peers.contains(k), setAgent(x, { ...g, sessions: g.sessions.union(Set(k)) }) }
  }
  action send(x: str, n: str, p: int): bool = {
    val g = agents.get(x)
    all {
      g.fresh, mut("outboundUnchecked") or valid(view(x), (x, n, p)),
      setAgent(x, { ...g, outb: g.outb.union(Set((x, n, p))) }),
    }
  }
  action deliver(x: str, k: str, a: str, p: int): bool = {
    val g = agents.get(x)
    val s = view(x)
    all {
      g.sessions.contains(k),
      mut("anyAddress") or g.allowed.get(k).contains(a),
      any {
        all { g.inb.contains((a, x, p)), agents' = agents },
        all { g.outb.contains((x, a, p)), agents' = agents },
        all { mut("unsolicitedReply"), valid(s, (x, a, p)), agents' = agents },
        all {
          not(g.inb.contains((a, x, p))), not(g.outb.contains((x, a, p))), valid(s, (a, x, p)),
          agents' = agents.set(x, { ...g, inb: g.inb.union(Set((a, x, p))) }),
        },
      },
      chain' = chain,
      last' = { ok: true, x: x, k: k, a: a, p: p }, ev' = noEv, opened' = opened,
    }
  }

  action step = any {
    nondet n = NODES.oneOf() nondet m = NODES.oneOf() nondet p = PORTS.oneOf()
      nondet u = 1.to(MAXH + 1).oneOf() any { grant((n, m, p), u), revoke((n, m, p)) },
    nondet n = NODES.oneOf() any { retire(n), enroll(n) },
    nondet n = NODES.oneOf() nondet m = NODES.oneOf() nondet q = TARGETS.union(NODES).oneOf() nondet p = PORTS.oneOf()
      nondet u = 1.to(MAXH + 1).oneOf() any { pgrant((n, m, q, p), u), prevoke((n, m, q, p)) },
    nondet n = NODES.oneOf() nondet r = TARGETS.union(NODES).powerset().oneOf() route(n, r),
    tick,
    nondet x = NODES.oneOf() any {
      apply(x), refresh(x), stale(x),
      nondet gw = NODES.oneOf() nondet r = TARGETS.union(NODES).powerset().oneOf() choose(x, gw, r),
      nondet gw = NODES.oneOf() nondet q = TARGETS.oneOf() nondet p = PORTS.oneOf() sendP(x, gw, q, p),
      nondet k = NODES.oneOf() nondet q = TARGETS.union(NODES).oneOf() nondet p = PORTS.oneOf() forwardIn(x, k, q, p),
      nondet q = TARGETS.oneOf() nondet n = NODES.oneOf() nondet p = PORTS.oneOf() lanInject(x, q, n, p),
      nondet k = NODES.oneOf() nondet a = TARGETS.oneOf() nondet p = PORTS.oneOf() deliverP(x, k, a, p),
      nondet n = NODES.oneOf() dns(x, n),
      nondet k = NODES.oneOf() nondet a = ADDRS.oneOf() nondet p = PORTS.oneOf() errIn(x, k, a, p),
      nondet n = NODES.oneOf() nondet q = TARGETS.oneOf() nondet p = PORTS.oneOf() lanErr(x, n, q, p),
      nondet k = NODES.oneOf() handshake(x, k),
      nondet n = NODES.oneOf() nondet p = PORTS.oneOf() send(x, n, p),
      nondet k = NODES.oneOf() nondet a = ADDRS.oneOf() nondet p = PORTS.oneOf() deliver(x, k, a, p),
    },
  }

  val d1: bool = last.ok implies {
    val s = view(last.x)
    inForce(s, (last.a, last.x, last.p)) or agents.get(last.x).outb.contains((last.x, last.a, last.p))
  }
  val d2: bool = last.ok implies last.a == last.k
  val d3: bool = NODES.forall(x => {
    val g = agents.get(x)
    not(g.fresh) implies (g.peers == Set() and g.sessions == Set() and g.inb == Set() and g.outb == Set()
      and g.fwd == Set() and g.pout == Set() and NODES.forall(n => g.allowed.get(n) == Set()))
  })
  val d4: bool = NODES.forall(x => {
    val g = agents.get(x)
    val s = view(x)
    g.peers.forall(n => PORTS.exists(p => inForce(s, (n, x, p)) or inForce(s, (x, n, p))
      or TARGETS.exists(q => inForceP(s, (n, x, q, p)) or inForceP(s, (x, n, q, p)))))
      and g.sessions.subseteq(g.peers)
      and NODES.forall(n => not(g.peers.contains(n)) implies g.allowed.get(n) == Set())
  }) and (last.ok implies agents.get(last.x).peers.contains(last.k))
  val d5: bool = NODES.forall(x => {
    val g = agents.get(x)
    val s = view(x)
    NODES.forall(n => g.allowed.get(n).subseteq(Set(n).union(s.routes.get(n).intersect(g.choice.get(n)).exclude(NODES))))
      and NODES.forall(n => NODES.forall(m => n != m implies g.allowed.get(n).intersect(g.allowed.get(m)) == Set()))
  })
  val d6: bool = NODES.forall(x => {
    val g = agents.get(x)
    g.inb.union(g.outb).forall(f => inForce(view(x), f)) and g.fwd.union(g.pout).forall(f => inForceP(view(x), f))
  })
  val dF: bool = ev.kind == "fwd" implies {
    val f = (ev.k, ev.x, ev.a, ev.p)
    inForceP(view(ev.x), f) and ev.a != LOCAL.get(ev.x)
  }
  val dL: bool = NODES.forall(x => agents.get(x).fwd.subseteq(opened))
    and (ev.kind == "lan" implies agents.get(ev.x).fwd.contains((ev.k, ev.x, ev.a, ev.p)))
  val dP: bool = (ev.kind == "reply" implies agents.get(ev.x).pout.contains((ev.x, ev.k, ev.a, ev.p)))
    and NODES.forall(x => agents.get(x).pout.forall(f => agents.get(x).allowed.get(f._2).contains(f._3)))
  val dD: bool = ev.kind == "dns" implies {
    val g = agents.get(ev.x)
    g.fresh and (ev.k == ev.x or g.peers.contains(ev.k))
  }
  val dE: bool = (ev.kind == "err" implies holds(agents.get(ev.x), ev.x, ev.k, ev.a, ev.p))
    and (ev.kind == "lanerr" implies agents.get(ev.x).fwd.contains((ev.k, ev.x, ev.a, ev.p)))
  val inv: bool = d1 and d2 and d3 and d4 and d5 and d6 and dF and dL and dP and dD and dE

  run pFlow = init.then(grant(("a", "b", 1), 5)).then(apply("b")).then(refresh("b")).then(handshake("b", "a"))
  run pGw = init.then(pgrant(("b", "a", "p1", 1), 6)).then(route("a", Set("p1", "la"))).then(apply("a")).then(apply("a"))
    .then(apply("b")).then(apply("b")).then(refresh("a")).then(refresh("b")).then(handshake("a", "b")).then(handshake("b", "a"))
    .then(choose("b", "a", Set("p1")))
  run pFwd = pGw.then(sendP("b", "a", "p1", 1)).then(forwardIn("a", "b", "p1", 1))
  run pTwoClients = pFwd.then(grant(("c", "a", 2), 6)).then(apply("a")).then(handshake("a", "c"))
  run pReply = init.then(grant(("b", "a", 1), 5)).then(apply("b")).then(refresh("b")).then(handshake("b", "a"))
    .then(send("b", "a", 1))
}

module cleand {
  import dataplane(MUTANTS = Set()).*
  run permittedTest = pFlow.then(deliver("b", "a", "a", 1)).expect(inv and agents.get("b").inb.contains(("a", "b", 1)))
  run otherPortTest = pFlow.then(deliver("b", "a", "a", 2)).fail()
  run otherAddressTest = pFlow.then(deliver("b", "a", "c", 1)).fail()
  run noSessionTest = init.then(grant(("a", "b", 1), 5)).then(apply("b")).then(refresh("b")).then(deliver("b", "a", "a", 1)).fail()
  run replyTest = pReply.then(deliver("b", "a", "a", 1)).expect(inv)
  run revokeClosesTest = pFlow.then(deliver("b", "a", "a", 1)).then(revoke(("a", "b", 1))).then(apply("b"))
    .expect(inv and agents.get("b").inb == Set() and agents.get("b").peers == Set())
  run revokedFlowDropsTest = pFlow.then(deliver("b", "a", "a", 1)).then(revoke(("a", "b", 1))).then(apply("b"))
    .then(deliver("b", "a", "a", 1)).fail()
  run revokeClosesReplyTest = pReply.then(revoke(("b", "a", 1))).then(apply("b")).expect(inv and agents.get("b").outb == Set())
  run retireTest = pFlow.then(deliver("b", "a", "a", 1)).then(retire("a")).then(apply("b")).expect(inv and agents.get("b").peers == Set())
  run expiryTest = pFlow.then(deliver("b", "a", "a", 1)).then(tick).then(tick).then(tick).then(tick).then(apply("b"))
    .then(apply("b")).then(apply("b")).then(apply("b")).expect(inv and agents.get("b").inb == Set())
  run staleTest = pFlow.then(deliver("b", "a", "a", 1)).then(stale("b")).expect(inv and agents.get("b").peers == Set())
  run staleDropsTest = pFlow.then(stale("b")).then(deliver("b", "a", "a", 1)).fail()
  run behindAgentTest = pFlow.then(revoke(("a", "b", 1))).then(deliver("b", "a", "a", 1)).expect(inv)
  run routeNeedsChoiceTest = pFlow.then(route("a", Set("p1", "b"))).then(apply("b"))
    .expect(inv and agents.get("b").allowed.get("a") == Set("a"))
  run routeChosenTest = pFlow.then(route("a", Set("p1", "b"))).then(apply("b")).then(choose("b", "a", Set("p1", "b")))
    .expect(inv and agents.get("b").allowed.get("a") == Set("a", "p1"))
  run gwForwardTest = pFwd.expect(inv and agents.get("a").fwd.contains(("b", "a", "p1", 1)))
  run gwOtherPortTest = pGw.then(forwardIn("a", "b", "p1", 2)).fail()
  run gwOtherTargetTest = pGw.then(forwardIn("a", "b", "p2", 1)).fail()
  run gwNeedsRouteTest = pGw.then(route("a", Set())).then(apply("a")).then(forwardIn("a", "b", "p1", 1)).fail()
  run gwLocalTest = pGw.then(pgrant(("b", "a", "la", 1), 6)).then(apply("a")).then(forwardIn("a", "b", "la", 1)).fail()
  run gwHairpinTest = pGw.then(pgrant(("b", "a", "c", 1), 6)).then(route("a", Set("p1", "c"))).then(apply("a")).then(apply("a"))
    .then(forwardIn("a", "b", "c", 1)).fail()
  run gwStaleTest = pGw.then(stale("a")).then(forwardIn("a", "b", "p1", 1)).fail()
  run lanReplyTest = pFwd.then(lanInject("a", "p1", "b", 1)).expect(inv).then(deliverP("b", "a", "p1", 1)).expect(inv)
  run lanOpensTest = pGw.then(lanInject("a", "p1", "b", 1)).fail()
  run lanOtherClientTest = pFwd.then(lanInject("a", "p1", "c", 1)).fail()
  run replyNeedsOutboundTest = pGw.then(deliverP("b", "a", "p1", 1)).fail()
  run routeNarrowsTest = pFwd.then(route("a", Set("la"))).then(apply("a")).then(apply("b"))
    .expect(inv and agents.get("a").fwd == Set() and agents.get("b").pout == Set())
  run routeNarrowDropsTest = pFwd.then(route("a", Set("la"))).then(apply("a")).then(lanInject("a", "p1", "b", 1)).fail()
  run prevokeTest = pFwd.then(prevoke(("b", "a", "p1", 1))).then(apply("a")).expect(inv and agents.get("a").fwd == Set())
  run overlapRefusedTest = pGw.then(pgrant(("b", "c", "p1", 1), 6)).then(route("c", Set("p1"))).then(apply("b")).then(apply("b"))
    .then(choose("b", "c", Set("p1"))).fail()
  run otherGatewayReplyTest = pGw.then(sendP("b", "a", "p1", 1)).then(pgrant(("b", "c", "p1", 1), 6)).then(route("c", Set("p1")))
    .then(apply("b")).then(apply("b")).then(choose("b", "a", Set())).then(choose("b", "c", Set("p1"))).then(handshake("b", "c"))
    .then(deliverP("b", "c", "p1", 1)).fail()
  run sendUnchosenTest = pGw.then(choose("b", "a", Set())).then(sendP("b", "a", "p1", 1)).fail()
  run unchooseClosesTest = pFwd.then(choose("b", "a", Set())).expect(inv and agents.get("b").pout == Set())
  run errOwnFlowTest = pFlow.then(deliver("b", "a", "a", 1)).then(errIn("b", "a", "a", 1)).expect(inv and ev.kind == "err")
  run errOutboundTest = pReply.then(errIn("b", "a", "a", 1)).expect(inv and ev.kind == "err")
  run errNoFlowTest = pFlow.then(errIn("b", "a", "a", 1)).fail()
  run errOtherPortTest = pFlow.then(deliver("b", "a", "a", 1)).then(errIn("b", "a", "a", 2)).fail()
  run errForwardedTest = pFwd.then(errIn("a", "b", "p1", 1)).expect(inv and ev.kind == "err")
  run errClientTest = pFwd.then(errIn("b", "a", "p1", 1)).expect(inv and ev.kind == "err")
  run errOtherPeerTest = pTwoClients.then(errIn("a", "c", "p1", 1)).fail()
  run errNoSessionTest = pFwd.then(errIn("a", "c", "p1", 1)).fail()
  run lanErrTest = pFwd.then(lanErr("a", "b", "p1", 1)).expect(inv and ev.kind == "lanerr")
  run lanErrNoFlowTest = pGw.then(lanErr("a", "b", "p1", 1)).fail()
  run lanErrOtherClientTest = pTwoClients.then(lanErr("a", "c", "p1", 1)).fail()
  run dnsPeerTest = pGw.then(dns("b", "a")).expect(inv and ev.kind == "dns")
  run dnsSelfTest = pGw.then(dns("b", "b")).expect(ev.kind == "dns")
  run dnsNoFlowTest = pGw.then(dns("b", "c")).expect(inv and ev.kind == "nx")
  run dnsStaleTest = pGw.then(stale("b")).then(dns("b", "a")).expect(inv and ev.kind == "nx")
  run routedAddressFilteredTest = pFlow.then(route("a", Set("p1"))).then(apply("b")).then(choose("b", "a", Set("p1")))
    .then(deliver("b", "a", "p1", 1)).fail()
}

module mNoRecheck {
  import dataplane(MUTANTS = Set("noRecheck")).*
  run caughtTest = pFlow.then(deliver("b", "a", "a", 1)).then(revoke(("a", "b", 1))).then(apply("b")).expect(not(inv))
}
module mRecheckReverse {
  import dataplane(MUTANTS = Set("recheckReverse")).*
  run caughtTest = pFlow.then(deliver("b", "a", "a", 1)).then(grant(("b", "a", 1), 5)).then(revoke(("a", "b", 1)))
    .then(apply("b")).then(apply("b")).expect(not(inv))
}
module mOutboundNoRecheck {
  import dataplane(MUTANTS = Set("outboundNoRecheck")).*
  run caughtTest = pReply.then(revoke(("b", "a", 1))).then(apply("b")).expect(not(inv))
}
module mOutboundUnchecked {
  import dataplane(MUTANTS = Set("outboundUnchecked")).*
  run caughtTest = pFlow.then(send("b", "a", 2)).expect(not(inv))
}
module mStaleKeepsPeers {
  import dataplane(MUTANTS = Set("staleKeepsPeers")).*
  run caughtTest = pFlow.then(stale("b")).expect(not(inv))
}
module mPastUntil {
  import dataplane(MUTANTS = Set("pastUntil")).*
  run caughtTest = pFlow.then(deliver("b", "a", "a", 1)).then(tick).then(tick).then(tick).then(tick).then(apply("b"))
    .then(apply("b")).then(apply("b")).then(apply("b")).then(deliver("b", "a", "a", 1)).expect(not(inv))
}
module mKeepsSessions {
  import dataplane(MUTANTS = Set("keepsSessions")).*
  run caughtTest = pFlow.then(revoke(("a", "b", 1))).then(apply("b")).expect(not(inv))
}
module mPeersWithoutFlow {
  import dataplane(MUTANTS = Set("peersWithoutFlow")).*
  run caughtTest = init.then(refresh("b")).expect(not(inv))
}
module mRouteWithoutChoice {
  import dataplane(MUTANTS = Set("routeWithoutChoice")).*
  run caughtTest = pFlow.then(route("a", Set("p1"))).then(apply("b")).expect(not(inv))
}
module mKeepsNetworkAddrs {
  import dataplane(MUTANTS = Set("keepsNetworkAddrs")).*
  run caughtTest = pFlow.then(route("a", Set("c"))).then(apply("b")).then(choose("b", "a", Set("c"))).expect(not(inv))
}
module mAnyAddress {
  import dataplane(MUTANTS = Set("anyAddress")).*
  run caughtTest = pFlow.then(grant(("c", "b", 1), 5)).then(apply("b")).then(deliver("b", "a", "c", 1)).expect(not(inv))
}
module mIgnoresForce {
  import dataplane(MUTANTS = Set("ignoresForce")).*
  run caughtTest = pFlow.then(deliver("b", "a", "a", 1)).then(retire("a")).then(apply("b")).expect(not(inv))
}
module mUnsolicitedReply {
  import dataplane(MUTANTS = Set("unsolicitedReply")).*
  run caughtTest = init.then(grant(("b", "a", 1), 5)).then(apply("b")).then(refresh("b")).then(handshake("b", "a"))
    .then(deliver("b", "a", "a", 1)).expect(not(inv))
}
module mAllowedNotRebuilt {
  import dataplane(MUTANTS = Set("allowedNotRebuilt")).*
  run caughtTest = pFlow.then(choose("b", "a", Set())).then(revoke(("a", "b", 1))).then(apply("b")).expect(not(inv))
}
module mChooseKeepsAllowed {
  import dataplane(MUTANTS = Set("chooseKeepsAllowed")).*
  run caughtTest = pFlow.then(route("a", Set("p1"))).then(apply("b")).then(choose("b", "a", Set("p1"))).then(stale("b"))
    .then(refresh("b")).expect(inv).then(choose("b", "a", Set())).expect(not(inv))
}
module mHandshakeAnyKey {
  import dataplane(MUTANTS = Set("handshakeAnyKey")).*
  run caughtTest = pFlow.then(handshake("b", "c")).expect(not(inv))
}
module mForwardToLocal {
  import dataplane(MUTANTS = Set("forwardToLocal")).*
  run caughtTest = pGw.then(pgrant(("b", "a", "la", 1), 6)).then(apply("a")).then(forwardIn("a", "b", "la", 1)).expect(not(inv))
}
module mHairpinNetworkAddr {
  import dataplane(MUTANTS = Set("hairpinNetworkAddr")).*
  run caughtTest = pGw.then(pgrant(("b", "a", "c", 1), 6)).then(route("a", Set("p1", "c"))).then(apply("a")).then(apply("a"))
    .then(forwardIn("a", "b", "c", 1)).expect(not(inv))
}
module mRouteNotIntersected {
  import dataplane(MUTANTS = Set("routeNotIntersected")).*
  run caughtTest = pGw.then(pgrant(("b", "a", "p2", 1), 6)).then(apply("a")).then(forwardIn("a", "b", "p2", 1)).expect(not(inv))
}
module mLanOpensFlow {
  import dataplane(MUTANTS = Set("lanOpensFlow")).*
  run caughtTest = pGw.then(lanInject("a", "p1", "b", 1)).expect(not(inv))
}
module mReplyAnyGateway {
  import dataplane(MUTANTS = Set("replyAnyGateway", "globalChoice")).*
  run pOverlap = pGw.then(sendP("b", "a", "p1", 1)).then(pgrant(("b", "c", "p1", 1), 6)).then(route("c", Set("p1")))
    .then(apply("b")).then(apply("b")).then(choose("b", "c", Set("p1"))).then(handshake("b", "c"))
  run caughtTest = pOverlap.then(deliverP("b", "c", "p1", 1)).expect(not(dP))
}

module cleanGlobalChoice {
  import dataplane(MUTANTS = Set("globalChoice")).*
  run replyNeedsSameGatewayTest = pGw.then(sendP("b", "a", "p1", 1)).then(pgrant(("b", "c", "p1", 1), 6)).then(route("c", Set("p1")))
    .then(apply("b")).then(apply("b")).then(choose("b", "c", Set("p1"))).then(handshake("b", "c")).then(deliverP("b", "c", "p1", 1)).fail()
}
module mGlobalChoice {
  import dataplane(MUTANTS = Set("globalChoice")).*
  run caughtTest = pGw.then(pgrant(("b", "c", "p1", 1), 6)).then(route("c", Set("p1"))).then(apply("b")).then(apply("b"))
    .expect(not(inv))
}
module mPrefixNoRecheck {
  import dataplane(MUTANTS = Set("prefixNoRecheck")).*
  run caughtTest = pFwd.then(route("a", Set("la"))).then(apply("a")).expect(not(inv))
}
module mDnsWithoutFlow {
  import dataplane(MUTANTS = Set("dnsWithoutFlow")).*
  run caughtTest = pGw.then(dns("b", "c")).expect(not(inv))
}
module mSendUnchosen {
  import dataplane(MUTANTS = Set("sendUnchosen")).*
  run caughtTest = pGw.then(choose("b", "a", Set())).then(sendP("b", "a", "p1", 1)).expect(not(inv))
}
module mChooseKeepsFlows {
  import dataplane(MUTANTS = Set("chooseKeepsFlows")).*
  run caughtTest = pFwd.then(choose("b", "a", Set())).expect(not(inv))
}
module mLanAnyClient {
  import dataplane(MUTANTS = Set("lanAnyClient")).*
  run caughtTest = pFwd.then(lanInject("a", "p1", "c", 1)).expect(not(inv))
}

module mErrAnyPeer {
  import dataplane(MUTANTS = Set("errAnyPeer")).*
  run caughtTest = pTwoClients.then(errIn("a", "c", "p1", 1)).expect(not(inv))
}
