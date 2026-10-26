// Data plane model: agents build peers, AllowedIPs, WireGuard sessions and a receiver flow table
// from the chain state they have applied, and an attacker delivers any packet to any agent.
// The chain is abstracted to what the access definition yields per block: permitted flows
// (source node, destination node, port) with the time until which they are in force, the nodes
// in force, the gateways' routes and the block time; fold.qnt checks how these arise.
// Endpoints and the relay belong to the attacker's network: a packet may arrive from anywhere,
// and only its WireGuard key (authenticated by the handshake) and its source address count.
// Gateway routes are modelled only on the client side as AllowedIPs (local choice, minus the network's
// addresses); permission of prefixes through a gateway and its forwarding are stage 5, so no flow has
// a prefix as an end. One protocol (no protocol field), no source ports.
module dataplane {
  const MUTANTS: Set[str]
  def mut(x: str): bool = MUTANTS.contains(x)

  pure val NODES = Set("a", "b", "c")
  pure val PREFIXES = Set("p1", "p2")
  pure val ADDRS = NODES.union(PREFIXES)
  pure val PORTS = Set(1, 2)
  pure val MAXH = 8

  type Flow = (str, str, int)
  type Grant = { f: Flow, until: int }
  type St = { perm: Set[Grant], force: Set[str], time: int, routes: str -> Set[str] }
  type Agent = {
    h: int, fresh: bool, peers: Set[str], allowed: str -> Set[str], sessions: Set[str],
    inb: Set[Flow], outb: Set[Flow], choice: Set[str],
  }
  type Acc = { ok: bool, x: str, k: str, a: str, p: int }

  var chain: List[St]
  var agents: str -> Agent
  var last: Acc

  pure val noAcc: Acc = { ok: false, x: "", k: "", a: "", p: 0 }
  pure val genesis: St = { perm: Set(), force: NODES, time: 1, routes: NODES.mapBy(_ => Set()) }
  pure val down: Agent = {
    h: 0, fresh: false, peers: Set(), allowed: NODES.mapBy(_ => Set()), sessions: Set(),
    inb: Set(), outb: Set(), choice: Set(),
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
  pure def peersOf(s: St, x: str): Set[str] =
    NODES.filter(n => n != x and PORTS.exists(p => valid(s, (n, x, p)) or valid(s, (x, n, p))))
  pure def peersMut(s: St, x: str): Set[str] = if (mut("peersWithoutFlow")) NODES.exclude(Set(x)) else peersOf(s, x)
  pure def allowedOf(s: St, x: str, choice: Set[str]): str -> Set[str] = {
    val peers = peersMut(s, x)
    NODES.mapBy(n =>
      if (not(peers.contains(n))) Set()
      else {
        val routes = if (mut("routeWithoutChoice")) s.routes.get(n) else s.routes.get(n).intersect(choice)
        val own = if (mut("keepsNetworkAddrs")) routes else routes.exclude(NODES)
        Set(n).union(own)
      })
  }
  pure def keep(s: St, f: Flow): bool = if (mut("recheckReverse")) valid(s, (f._2, f._1, f._3)) else valid(s, f)
  pure def rebuild(s: St, x: str, g: Agent): Agent = {
    val peers = peersMut(s, x)
    {
      ...g,
      peers: peers,
      allowed: if (mut("allowedNotRebuilt")) g.allowed else allowedOf(s, x, g.choice),
      sessions: if (mut("keepsSessions")) g.sessions else g.sessions.intersect(peers),
      inb: if (mut("noRecheck")) g.inb else g.inb.filter(f => keep(s, f)),
      outb: if (mut("noRecheck") or mut("outboundNoRecheck")) g.outb else g.outb.filter(f => keep(s, f)),
    }
  }

  action init = all { chain' = [genesis], agents' = NODES.mapBy(_ => down), last' = noAcc }

  action block(s: St): bool = all {
    length(chain) < MAXH,
    chain' = chain.append(s), agents' = agents, last' = noAcc,
  }
  action grant(f: Flow, until: int): bool = all {
    f._1 != f._2,
    block({ ...top, perm: top.perm.union(Set({ f: f, until: until })) }),
  }
  action revoke(f: Flow): bool = block({ ...top, perm: top.perm.filter(g => g.f != f) })
  action retire(n: str): bool = all { top.force.contains(n), block({ ...top, force: top.force.exclude(Set(n)) }) }
  action enroll(n: str): bool = all { not(top.force.contains(n)), block({ ...top, force: top.force.union(Set(n)) }) }
  action route(g: str, r: Set[str]): bool = block({ ...top, routes: top.routes.set(g, r) })
  action tick: bool = block({ ...top, time: top.time + 1 })

  action setAgent(x: str, g: Agent): bool = all { agents' = agents.set(x, g), chain' = chain, last' = noAcc }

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
  action choose(x: str, r: Set[str]): bool = {
    val g = agents.get(x)
    val chosen = { ...g, choice: r }
    setAgent(x, if (g.fresh and not(mut("chooseKeepsAllowed"))) { ...chosen, allowed: allowedOf(view(x), x, r) } else chosen)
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
      last' = { ok: true, x: x, k: k, a: a, p: p },
    }
  }

  action step = any {
    nondet n = NODES.oneOf() nondet m = NODES.oneOf() nondet p = PORTS.oneOf()
      nondet u = 1.to(MAXH + 1).oneOf() any { grant((n, m, p), u), revoke((n, m, p)) },
    nondet n = NODES.oneOf() any { retire(n), enroll(n) },
    nondet n = NODES.oneOf() nondet r = PREFIXES.union(NODES).powerset().oneOf() route(n, r),
    tick,
    nondet x = NODES.oneOf() any {
      apply(x), refresh(x), stale(x),
      nondet r = PREFIXES.union(NODES).powerset().oneOf() choose(x, r),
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
      and NODES.forall(n => g.allowed.get(n) == Set()))
  })
  val d4: bool = NODES.forall(x => {
    val g = agents.get(x)
    val s = view(x)
    g.peers.forall(n => PORTS.exists(p => inForce(s, (n, x, p)) or inForce(s, (x, n, p))))
      and g.sessions.subseteq(g.peers)
      and NODES.forall(n => not(g.peers.contains(n)) implies g.allowed.get(n) == Set())
  }) and (last.ok implies agents.get(last.x).peers.contains(last.k))
  val d5: bool = NODES.forall(x => {
    val g = agents.get(x)
    val s = view(x)
    NODES.forall(n => g.allowed.get(n).subseteq(Set(n).union(s.routes.get(n).intersect(g.choice).exclude(NODES))))
  })
  val d6: bool = NODES.forall(x => {
    val g = agents.get(x)
    g.inb.union(g.outb).forall(f => inForce(view(x), f))
  })
  val inv: bool = d1 and d2 and d3 and d4 and d5 and d6

  run pFlow = init.then(grant(("a", "b", 1), 5)).then(apply("b")).then(refresh("b")).then(handshake("b", "a"))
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
  run routeChosenTest = pFlow.then(route("a", Set("p1", "b"))).then(apply("b")).then(choose("b", Set("p1", "b")))
    .expect(inv and agents.get("b").allowed.get("a") == Set("a", "p1"))
  run routedAddressFilteredTest = pFlow.then(route("a", Set("p1"))).then(apply("b")).then(choose("b", Set("p1")))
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
  run caughtTest = pFlow.then(route("a", Set("c"))).then(apply("b")).then(choose("b", Set("c"))).expect(not(inv))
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
  run caughtTest = pFlow.then(choose("b", Set())).then(revoke(("a", "b", 1))).then(apply("b")).expect(not(inv))
}
module mChooseKeepsAllowed {
  import dataplane(MUTANTS = Set("chooseKeepsAllowed")).*
  run caughtTest = pFlow.then(route("a", Set("p1"))).then(apply("b")).then(choose("b", Set("p1"))).then(stale("b"))
    .then(refresh("b")).expect(inv).then(choose("b", Set())).expect(not(inv))
}
module mHandshakeAnyKey {
  import dataplane(MUTANTS = Set("handshakeAnyKey")).*
  run caughtTest = pFlow.then(handshake("b", "c")).expect(not(inv))
}
