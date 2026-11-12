// Snapshot model (5.6e): a client starts from a snapshot that carries the live records and the signed operations behind
// their widening fields, and checks every signature, key chain, authority chain and right itself.
// Assumptions: signatures are unforgeable (a signature is a pair (op, key) in `sigs`, added only by the key holder); the
// thief holds A's key A1, the first root key r1 and its own keys T1, n3 and n4, and signs anything with them; honest
// actors sign only ops valid in the honest state; the light client is honest, so with an honest anchor quorum the
// header AppHash is the honest state, while a quorum of more than two thirds signs any AppHash and serves any snapshot.
// Abstractions: one op per block and one block per time unit (an op signed at t has NotAfter t + W and is included at
// t); the record id is the id of its creation op; a node's only tag is its area, a personal device's its owner; the
// snapshot's claimed heights are the order of its op list, sorted by (claimed time, id); ChainID changes only by
// Regenesis; a key's Counter is the op id (signing order), so the Counter check is "ids of one key grow along the list"
// (a Revoke has no Counter: it only may not be carried twice); a RevokeSubject and a control op carry no era;
// delegation depth root -> admin -> member; fold' = fold without Counter and the daily limit (not modelled).
// The adversary builds a snapshot from the fold' of any subset of the signed ops with claimed times shifted inside the
// NotAfter window, then applies up to two forgeries (forced invalid signed op, unsigned op, edited fields, invented or
// erased closure, dropped op, time out of window).
// Carried ops: every widening op of every record (a superset of the rule by verifiable records) and, for every Adopt,
// the Revokes (of the era or its subject) of the eras in the previous basis's chain; an Adopt counts the previous chain
// dead only by a carried Revoke or by the term of a carried Grant/Extend, and its window runs from that time.
// A subject's name stands for its label. Out of scope: node names, IPv4, quarantine; Retire/Retract rights beyond fold; tags as facts; Route; the
// tail after the snapshot (5.6c, sparse.qnt) and the anchors' own snapshot policy.
// Replace: an Enroll that replaces a node is that Enroll plus a removal of the old node, a narrowing like retire.
module snapshot {
  const MUTANTS: Set[str]
  def mut(x: str): bool = MUTANTS.contains(x)
  def hm(hk: bool, x: str): bool = hk and mut(x)

  pure val ROOT = "root"
  pure val SUBJS = Set("A", "B", "U")
  pure val AREAS = Set("t1", "t2")
  pure val NOERA = -1
  pure val INF = 1000
  pure val ORPH = 4
  pure val W = 1
  pure val TTL = 2
  pure val MAXT = 9
  pure val MAXOPS = 6
  pure val ROOT0 = "r1"
  pure val FIRSTKEY = Map("A" -> "A1", "B" -> "B1", "U" -> "U1")
  pure val NEXTKEY = Map("r1" -> "r2")
  pure val THIEF = Set("A1", "r1", "T1", "n3", "n4")
  pure val THIEFONLY = Set("T1", "n3", "n4")
  pure val NARROW = Set("revokeEra", "revokeSubj", "retract", "retire")
  pure val CONTROL = Set("rootKeys", "anchorSet", "regen")
  pure val CREATEF = Set("enroll", "pool", "allow")

  type Cap = (str, str)
  type Op = { id: int, k: str, by: str, era: int, key: str, co: str, ch: int, na: int, x: int, subj: str,
              caps: Set[Cap], lim: int, term: int, area: str, dst: str }
  type Era = { subj: str, issuer: int, by: str, caps: Set[Cap], lim: int, term: int, closedAt: int }
  type Fact = { kind: str, basis: int, by: str, owner: str, area: str, dst: str, key: str, gone: int }
  type Subj = { key: str, revokedAt: int }
  type State = { eras: int -> Era, facts: int -> Fact, subjs: str -> Subj, root: str, anchors: int, chain: int, used: Set[str] }
  type COp = (Op, int)
  type Snap = { st: State, ops: List[COp], T: int }
  type Forg = { k: str, a: int, b: int, s: str }
  type P = { k: str, era: int, x: int, subj: str, caps: Set[Cap], lim: int, d: int, area: str, dst: str, nk: str }
  type Acc = { on: bool, fresh: bool, q: bool, sn: Snap }
  type Mem = { on: bool, fresh: bool, q: bool, sn: Snap, view: Set[int], at: int, pool: int }
  type Item = { k: str, id: int, era: Era, fact: Fact, s: str }

  pure def admin(a: str): Set[Cap] = Set(("grant", a), ("enroll", a), ("pool", a), ("rule", a), ("own", a))
  pure val ROOTMENU = Set(admin("t1"), admin("t2"))
  pure val SUBMENU = Set(Set(("enroll", "t1"), ("rule", "t1")), Set(("own", "t1"), ("rule", "t1")), Set(("pool", "t1"), ("rule", "t1")))
  pure def covers(c: Set[Cap], act: str, area: str): bool = c.contains((act, area))
  pure def hasAct(c: Set[Cap], act: str): bool = c.exists(x => x._1 == act)
  pure def imin(a: int, b: int): int = if (a < b) a else b
  pure def imax(a: int, b: int): int = if (a > b) a else b
  pure def bit(m: int, i: int): bool = (m / (2^i)) % 2 == 1
  pure def nextKey(k: str): str = if (NEXTKEY.keys().contains(k)) NEXTKEY.get(k) else ""
  pure def nt(o: Op): int = o.na - W

  pure val NOOP: Op = { id: -1, k: "", by: "", era: NOERA, key: "", co: "", ch: 1, na: 0, x: -1, subj: "", caps: Set(), lim: 0, term: 0, area: "", dst: "" }
  pure val NOERAREC: Era = { subj: "", issuer: NOERA, by: "", caps: Set(), lim: 0, term: 0, closedAt: 0 }
  pure val NOFACT: Fact = { kind: "", basis: NOERA, by: "", owner: "", area: "", dst: "", key: "", gone: 0 }
  pure val NOSUBJ: Subj = { key: "", revokedAt: 0 }
  pure val GENESIS: State = { eras: Map(), facts: Map(), subjs: Map(), root: ROOT0, anchors: 0, chain: 1, used: Set(ROOT0) }
  pure val NOSNAP: Snap = { st: GENESIS, ops: List(), T: 0 }
  pure val NOF: Forg = { k: "none", a: 0, b: 0, s: "" }

  var t: int
  var signed: List[Op]
  var sigs: Set[(Op, str)]
  var acc: Acc
  var mem: Mem

  // ---------- state helpers (fields at a time) ----------
  pure def isEra(st: State, x: int): bool = st.eras.keys().contains(x)
  pure def isFact(st: State, i: int): bool = st.facts.keys().contains(i)
  pure def er(st: State, x: int): Era = if (isEra(st, x)) st.eras.get(x) else NOERAREC
  pure def fc(st: State, i: int): Fact = if (isFact(st, i)) st.facts.get(i) else NOFACT
  pure def sb(st: State, s: str): Subj = if (st.subjs.keys().contains(s)) st.subjs.get(s) else NOSUBJ
  pure def ownAliveAt(st: State, x: int, tm: int): bool =
    x == NOERA or (isEra(st, x) and (er(st, x).closedAt < 0 or er(st, x).closedAt > tm) and tm < er(st, x).term)
  pure def aliveAt(st: State, x: int, tm: int): bool = x == NOERA or (ownAliveAt(st, x, tm) and ownAliveAt(st, er(st, x).issuer, tm))
  pure def ownDeath(st: State, x: int): int =
    if (x == NOERA) INF else imin(if (er(st, x).closedAt >= 0) er(st, x).closedAt else INF, er(st, x).term)
  pure def death(st: State, x: int): int = if (x == NOERA) INF else imin(ownDeath(st, x), ownDeath(st, er(st, x).issuer))
  pure def eraOrphanAt(st: State, x: int, tm: int): bool = ownAliveAt(st, x, tm) and not(aliveAt(st, x, tm)) and tm < death(st, x) + ORPH
  pure def factOrphanAt(st: State, i: int, tm: int): bool =
    fc(st, i).gone < 0 and not(aliveAt(st, fc(st, i).basis, tm)) and tm < death(st, fc(st, i).basis) + ORPH
  pure def isHolder(st: State, i: int): bool = fc(st, i).kind == "node" or fc(st, i).kind == "pool"
  pure def holderActive(st: State, i: int, tm: int): bool = isHolder(st, i) and fc(st, i).gone < 0 and aliveAt(st, fc(st, i).basis, tm)
  pure def under(st: State, x: int, tm: int): int =
    st.facts.keys().filter(i => holderActive(st, i, tm) and (fc(st, i).basis == x or er(st, fc(st, i).basis).issuer == x)).size()
  pure def chainOf(st: State, e: int): Set[int] = if (er(st, e).issuer == NOERA) Set(e) else Set(e, er(st, e).issuer)
  pure def limitOk(st: State, e: int, extra: int, tm: int): bool =
    e == NOERA or chainOf(st, e).forall(y => under(st, y, tm) + extra <= er(st, y).lim)
  pure def freshKey(st: State, k: str): bool = k != "" and not(st.used.contains(k))
  pure def canUse(st: State, by: str, e: int, tm: int): bool =
    if (by == ROOT) e == NOERA
    else sb(st, by).key != "" and sb(st, by).revokedAt < 0 and e != NOERA and isEra(st, e) and er(st, e).subj == by and aliveAt(st, e, tm)
  pure def factRight(c: Set[Cap], by: str, kind: str, owner: str, area: str, dst: str): bool =
    if (kind == "node") (if (owner == "") covers(c, "enroll", area) else owner == by and hasAct(c, "own"))
    else if (kind == "pool") owner == "" and covers(c, "pool", area)
    else if (kind == "allow") (if (AREAS.contains(dst)) covers(c, "rule", dst) else dst == by and hasAct(c, "own"))
    else false
  pure def entitled(st: State, by: str, e: int, b: int, tm: int): bool =
    (by == ROOT and e == NOERA) or (canUse(st, by, e, tm) and (b == e or er(st, b).issuer == e))
  pure def kindOf(o: Op): str =
    if (o.k == "enroll") "node" else o.k

  // ---------- fold' ----------
  def sigOk(o: Op): bool = sigs.contains((o, o.key)) and (o.co == "" or sigs.contains((o, o.co)))
  pure def authorKeyOk(st: State, o: Op): bool =
    if (o.by == ROOT) o.key == st.root
    else sb(st, o.by).key == o.key and sb(st, o.by).revokedAt < 0
  pure def kindOk(st: State, o: Op, tm: int): bool = {
    val x = er(st, o.x)
    val f = fc(st, o.x)
    val ec = er(st, o.era)
    if (o.k == "grant") all {
      canUse(st, o.by, o.era, tm), SUBJS.contains(o.subj), o.subj != o.by, o.term > tm,
      if (sb(st, o.subj).key != "") sb(st, o.subj).key == o.co and sb(st, o.subj).revokedAt < 0 else freshKey(st, o.co),
      o.by == ROOT or (ec.issuer == NOERA and hasAct(ec.caps, "grant") and o.caps.subseteq(ec.caps) and o.lim <= ec.lim),
    }
    else if (o.k == "extend") all { canUse(st, o.by, o.era, tm), isEra(st, o.x), x.issuer == o.era, aliveAt(st, o.x, tm), o.term > x.term }
    else if (o.k == "revokeEra") all {
      isEra(st, o.x), ownAliveAt(st, o.x, tm),
      (o.by == ROOT and o.era == NOERA) or (o.era == NOERA and x.subj == o.by and sb(st, o.by).revokedAt < 0)
        or (canUse(st, o.by, o.era, tm) and x.issuer == o.era),
    }
    else if (o.k == "revokeSubj") all { o.era == NOERA, o.by == ROOT or o.by == o.subj, sb(st, o.subj).key != "", sb(st, o.subj).revokedAt < 0 }
    else if (o.k == "enroll" or o.k == "pool") all {
      canUse(st, o.by, o.era, tm), o.subj == "" or (o.subj == o.by and o.k == "enroll"),
      factRight(ec.caps, o.by, kindOf(o), o.subj, o.area, ""), freshKey(st, o.co), limitOk(st, o.era, 1, tm),
    }
    else if (o.k == "allow") all { canUse(st, o.by, o.era, tm), AREAS.union(SUBJS).contains(o.area), factRight(ec.caps, o.by, "allow", "", o.area, o.dst) }
    else if (o.k == "retract") all { f.kind == "allow", f.gone < 0, entitled(st, o.by, o.era, f.basis, tm) }
    else if (o.k == "retire") all {
      isHolder(st, o.x), f.gone < 0,
      entitled(st, o.by, o.era, f.basis, tm) or (o.era == NOERA and f.owner == o.by and sb(st, o.by).revokedAt < 0),
    }
    else if (o.k == "adoptEra") all {
      canUse(st, o.by, o.era, tm), isEra(st, o.x), eraOrphanAt(st, o.x, tm), x.subj != o.by, sb(st, x.subj).revokedAt < 0,
      o.by == ROOT or (ec.issuer == NOERA and hasAct(ec.caps, "grant") and x.caps.subseteq(ec.caps) and x.lim <= ec.lim),
      limitOk(st, o.era, st.facts.keys().filter(i => isHolder(st, i) and fc(st, i).basis == o.x and fc(st, i).gone < 0).size(), tm),
    }
    else if (o.k == "adoptFact") all {
      canUse(st, o.by, o.era, tm), o.by != ROOT, factOrphanAt(st, o.x, tm), factRight(ec.caps, o.by, f.kind, f.owner, f.area, f.dst),
      not(isHolder(st, o.x)) or limitOk(st, o.era, 1, tm),
    }
    else if (o.k == "rootKeys") all { o.by == ROOT, o.era == NOERA, freshKey(st, o.co) }
    else if (o.k == "anchorSet") o.by == ROOT and o.era == NOERA
    else if (o.k == "regen") o.by == ROOT and o.era == NOERA
    else false
  }
  pure val COKINDS = Set("grant", "enroll", "pool", "rootKeys")
  pure def validCore(st: State, o: Op, tm: int): bool =
    COKINDS.contains(o.k) == (o.co != "") and o.ch == st.chain and tm <= o.na and o.na <= tm + W and authorKeyOk(st, o) and kindOk(st, o, tm)
  def validOp(st: State, o: Op, tm: int): bool = sigOk(o) and validCore(st, o, tm)

  pure def newFact(o: Op, kind: str, basis: int, by: str, owner: str, area: str, dst: str): Fact =
    { kind: kind, basis: basis, by: by, owner: owner, area: area, dst: dst, key: o.co, gone: -1 }
  pure def effect(st: State, o: Op, tm: int): State = {
    val x = er(st, o.x)
    val f = fc(st, o.x)
    val used2 = if (o.co == "") st.used else st.used.union(Set(o.co))
    if (o.k == "grant")
      { ...st, eras: st.eras.put(o.id, { subj: o.subj, issuer: o.era, by: o.by, caps: o.caps, lim: o.lim, term: o.term, closedAt: -1 }),
        subjs: if (sb(st, o.subj).key == "") st.subjs.put(o.subj, { key: o.co, revokedAt: -1 }) else st.subjs, used: used2 }
    else if (o.k == "extend") (if (isEra(st, o.x)) { ...st, eras: st.eras.put(o.x, { ...x, term: imax(x.term, o.term) }) } else st)
    else if (o.k == "revokeEra") (if (isEra(st, o.x)) { ...st, eras: st.eras.put(o.x, { ...x, closedAt: tm }) } else st)
    // A RevokeSubject closes every open era of its subject, an expired one too (as the chain does), and re-closes at its
    // time an era closed later that was alive then (a forced RevokeSubject placed before such a closing).
    else if (o.k == "revokeSubj")
      { ...st, subjs: st.subjs.put(o.subj, { ...sb(st, o.subj), revokedAt: tm }),
        eras: st.eras.keys().mapBy(y => if (er(st, y).subj == o.subj and (er(st, y).closedAt < 0 or ownAliveAt(st, y, tm)))
          { ...er(st, y), closedAt: tm } else er(st, y)) }
    else if (o.k == "enroll" or o.k == "pool") { ...st, facts: st.facts.put(o.id, newFact(o, kindOf(o), o.era, o.by, o.subj, o.area, "")), used: used2 }
    else if (o.k == "allow") { ...st, facts: st.facts.put(o.id, newFact(o, "allow", o.era, o.by, "", o.area, o.dst)) }
    else if (o.k == "retract" or o.k == "retire") (if (isFact(st, o.x)) { ...st, facts: st.facts.put(o.x, { ...f, gone: tm }) } else st)
    else if (o.k == "adoptEra") (if (isEra(st, o.x)) { ...st, eras: st.eras.put(o.x, { ...x, issuer: o.era, by: o.by }) } else st)
    else if (o.k == "adoptFact") (if (isFact(st, o.x)) { ...st, facts: st.facts.put(o.x, { ...f, basis: o.era, by: o.by }) } else st)
    else if (o.k == "rootKeys") { ...st, root: o.co, used: used2 }
    else if (o.k == "anchorSet") { ...st, anchors: st.anchors + 1 }
    else if (o.k == "regen") { ...st, chain: st.chain + 1 }
    else st
  }
  def foldp(seq: List[COp]): (State, List[COp]) =
    seq.foldl((GENESIS, List()), (a, p) => if (validOp(a._1, p._1, p._2)) (effect(a._1, p._1, p._2), a._2.append(p)) else a)
  // Within one time: widening ops, then narrowings and key changes, then Adopts (a fork may order a block so).
  pure def cls(o: Op): int = if (o.k == "adoptEra" or o.k == "adoptFact") 2 else if (NARROW.union(CONTROL).contains(o.k)) 1 else 0
  pure def okey(p: COp): int = p._2 * 64 + cls(p._1) * 16 + p._1.id
  pure def ins(l: List[COp], p: COp): List[COp] = l.select(q => okey(q) <= okey(p)).append(p).concat(l.select(q => okey(q) > okey(p)))
  pure def sortOps(s: Set[COp]): List[COp] = s.fold(List(), (l, p) => ins(l, p))
  def natSeq(tm: int): List[COp] = signed.select(o => nt(o) < tm).foldl(List(), (l, o) => l.append((o, nt(o))))
  def honestAt(tm: int): State = foldp(natSeq(tm))._1
  val honest: State = honestAt(t)

  // ---------- adversary: snapshot builder and forgeries ----------
  def forkRun(mask: int, shift: int, T: int): (State, List[COp]) = {
    val chosen = signed.indices().filter(i => bit(mask, i) and nt(signed[i]) < T)
      .map(i => (signed[i], imin(nt(signed[i]) + (if (bit(shift, i)) 1 else 0), T)))
    foldp(sortOps(chosen))
  }
  // The honest carried set (the design rule): the ops of the records in the closure of the verifiable records (creation,
  // every Extend and Adopt), for each such Adopt the Revokes of the eras in its previous basis's chain, and all Control
  // ops; the closure is computed over the carried set itself, to a fixpoint, starting from the records verifiable by the
  // fields at T.
  pure def mergeOps(a: List[COp], b: List[COp]): List[COp] = b.select(p => a.select(q => q._1 == p._1).length() == 0).foldl(a, (l, p) => ins(l, p))
  // `extra`: ops already in the snapshot (forced by the adversary) whose Adopts need proofs too.
  // `orph`: the eras of the current basis chains of the records that are orphans in the window at T; their Revokes are
  // carried before any Adopt relies on them, so that a later snapshot can be built from this one plus new blocks.
  def carryFor(st: State, ap: List[COp], es: Set[int], fs: Set[int], extra: List[COp], orph: Set[int]): List[COp] = {
    val core = mergeOps(extra, ap.select(p => (p._1.k == "grant" and es.contains(p._1.id)) or ((p._1.k == "extend" or p._1.k == "adoptEra") and es.contains(p._1.x))
      or (CREATEF.contains(p._1.k) and fs.contains(p._1.id)) or (p._1.k == "adoptFact" and fs.contains(p._1.x)) or CONTROL.contains(p._1.k)))
    val need = proofEras(core).union(if (mut("noOrphanProofs")) Set() else orph)
    val needS = need.map(e => grantSubj(core, e, core.length()))
    ap.select(p => (p._1.k == "grant" and es.contains(p._1.id)) or ((p._1.k == "extend" or p._1.k == "adoptEra") and es.contains(p._1.x))
      or (CREATEF.contains(p._1.k) and fs.contains(p._1.id)) or (p._1.k == "adoptFact" and fs.contains(p._1.x)) or CONTROL.contains(p._1.k)
      or (not(mut("noCarryPrev")) and ((p._1.k == "revokeEra" and need.contains(p._1.x)) or (p._1.k == "revokeSubj" and needS.contains(p._1.subj)))))
  }
  def build(mask: int, shift: int, T: int): Snap = {
    val r = forkRun(mask, shift, T)
    topUp({ st: r._1, T: T, ops: List() }, r._2)
  }
  // Add to sn the applied ops (ap) that the closure of sn's verifiable records needs, to a fixpoint.
  def topUp(sn: Snap, ap: List[COp]): Snap = {
    val idx = { ...sn, ops: mergeOps(sn.ops, ap) }
    val orph = orphanEras(sn.st, sn.T)
    val fin = 0.to(MAXOPS).fold((verEras(idx).union(introEras(idx)), verFacts(idx)),
      (c, _) => proofStep({ ...sn, ops: mergeOps(sn.ops, carryFor(sn.st, ap, c._1, c._2, sn.ops, orph)) }, c._1, c._2))
    { ...sn, ops: mergeOps(sn.ops, carryFor(sn.st, ap, fin._1, fin._2, sn.ops, orph)) }
  }
  // The eras of the current basis chains (basis or issuer, and its issuer) of the records that are orphans in the window.
  pure def orphanEras(st: State, T: int): Set[int] = {
    val oe = st.eras.keys().filter(x => ownAliveAt(st, x, T) and not(aliveAt(st, x, T)) and T < death(st, x) + ORPH).map(x => er(st, x).issuer)
    val ofc = st.facts.keys().filter(i => fc(st, i).gone < 0 and not(aliveAt(st, fc(st, i).basis, T))
      and T < death(st, fc(st, i).basis) + ORPH).map(i => fc(st, i).basis)
    oe.union(ofc).union(oe.union(ofc).map(x => er(st, x).issuer)).filter(x => isEra(st, x))
  }
  // Incremental building: the honest set at T2 is built from the honest set at T1 plus the ops applied in [T1, T2).
  def incremental(T1: int, T2: int): bool = {
    val r2 = forkRun(2^MAXOPS - 1, 0, T2)
    val input = mergeOps(build(2^MAXOPS - 1, 0, T1).ops, r2._2.select(p => p._2 >= T1))
    topUp({ st: r2._1, T: T2, ops: List() }, input).ops == build(2^MAXOPS - 1, 0, T2).ops
  }
  // Eras whose death an Adopt in ops relies on: the previous basis at the Adopt and its issuer then.
  pure def proofEras(ops: List[COp]): Set[int] =
    ops.indices().filter(j => ops[j]._1.k == "adoptEra" or ops[j]._1.k == "adoptFact").map(j => {
      val prev = prevOf(ops, j)
      Set(prev, issuerAt(ops, prev, j)._1)
    }).flatten().exclude(Set(NOERA))
  pure def prevOf(ops: List[COp], j: int): int =
    if (ops[j]._1.k == "adoptEra") issuerAt(ops, ops[j]._1.x, j)._1 else basisAt(ops, ops[j]._1.x, j)._1
  pure def isProof(o: Op): bool = o.k == "revokeEra" or o.k == "revokeSubj"
  def fake(sn: Snap, s: str): Op =
    if (s == "anchorSet") { ...NOOP, id: 9, k: "anchorSet", by: ROOT, key: sn.st.root, ch: sn.st.chain, na: sn.T }
    else if (s == "rootKeys") { ...NOOP, id: 9, k: "rootKeys", by: ROOT, key: sn.st.root, co: "T1", ch: sn.st.chain, na: sn.T }
    else if (s == "allow") { ...NOOP, id: 9, k: "allow", by: "A", era: 0, key: sb(sn.st, "A").key, ch: sn.st.chain, na: sn.T, area: "t1", dst: "t1" }
    else { ...NOOP, id: 9, k: "grant", by: ROOT, key: sn.st.root, co: "T1", ch: sn.st.chain, na: sn.T, subj: "B", caps: admin("t2"), lim: 2, term: sn.T + 4 }
  def withOp(sn: Snap, o: Op, tau: int): Snap =
    { ...sn, st: effect(sn.st, o, tau), ops: if (NARROW.contains(o.k) and not(isProof(o))) sn.ops else ins(sn.ops, (o, tau)) }
  def forge(sn: Snap, f: Forg): Snap = {
    val st = sn.st
    val x = er(st, f.a)
    val fa = fc(st, f.a)
    if (f.k == "force" and f.a < signed.length()) withOp(sn, signed[f.a], imin(nt(signed[f.a]) + f.b, sn.T))
    else if (f.k == "fake") withOp(sn, fake(sn, f.s), sn.T)
    else if (f.k == "term" and isEra(st, f.a)) { ...sn, st: { ...st, eras: st.eras.put(f.a, { ...x, term: x.term + 2 }) } }
    else if (f.k == "issuer" and isEra(st, f.a)) { ...sn, st: { ...st, eras: st.eras.put(f.a, { ...x, issuer: f.b, by: if (f.b == NOERA) ROOT else er(st, f.b).subj }) } }
    else if (f.k == "basis" and isFact(st, f.a) and isEra(st, f.b)) { ...sn, st: { ...st, facts: st.facts.put(f.a, { ...fa, basis: f.b, by: er(st, f.b).subj }) } }
    else if (f.k == "caps" and isEra(st, f.a)) { ...sn, st: { ...st, eras: st.eras.put(f.a, { ...x, caps: x.caps.union(admin("t2")) }) } }
    else if (f.k == "lim" and isEra(st, f.a)) { ...sn, st: { ...st, eras: st.eras.put(f.a, { ...x, lim: x.lim + 1 }) } }
    else if (f.k == "key") (if (f.s == ROOT) { ...sn, st: { ...st, root: "T1" } } else { ...sn, st: { ...st, subjs: st.subjs.put(f.s, { ...sb(st, f.s), key: "T1" }) } })
    else if (f.k == "ungo" and isFact(st, f.a)) { ...sn, st: { ...st, facts: st.facts.put(f.a, { ...fa, gone: -1 }) } }
    else if (f.k == "unclose" and isEra(st, f.a)) { ...sn, st: { ...st, eras: st.eras.put(f.a, { ...x, closedAt: -1 }) } }
    else if (f.k == "unrevoke" and st.subjs.keys().contains(f.s)) { ...sn, st: { ...st, subjs: st.subjs.put(f.s, { ...sb(st, f.s), revokedAt: -1 }) } }
    else if (f.k == "close" and isEra(st, f.a) and f.b >= 0 and f.b <= sn.T) { ...sn, st: { ...st, eras: st.eras.put(f.a, { ...x, closedAt: f.b }) } }
    else if (f.k == "drop") { ...sn, ops: sn.ops.select(p => p._1.id != f.a) }
    else if (f.k == "erase" and isEra(st, f.a) and f.b >= 0 and f.b <= sn.T)
      { ...sn, st: { ...st, eras: st.eras.put(f.a, { ...x, closedAt: f.b }) }, ops: sn.ops.select(p => p._1.id != f.a) }
    else if (f.k == "time") { ...sn, ops: sortOps(sn.ops.foldl(Set(), (s, p) => s.union(Set(if (p._1.id == f.a) (p._1, imax(0, p._2 + f.b)) else p)))) }
    else sn
  }
  // As a real quorum would, the adversary carries the proofs that its forced Adopts need too (not the ones it dropped).
  // Like a real quorum, the adversary carries what its forged state needs (topUp after the forgeries that add or edit);
  // the forgeries that remove ops (drop, erase) come last, so a removal stays a removal.
  pure def removal(f: Forg): bool = f.k == "drop" or f.k == "erase"
  def finish(b: Snap, ap: List[COp], fs: List[Forg]): Snap = {
    val a = fs.select(f => not(removal(f))).foldl(b, (z, f) => forge(z, f))
    fs.select(f => removal(f)).foldl(topUp(a, ap), (z, f) => forge(z, f))
  }
  def adversary(mask: int, shift: int, f1: Forg, f2: Forg): Snap = finish(build(mask, shift, t), forkRun(mask, shift, t)._2, [f1, f2])

  // ---------- client: what the carried ops prove ----------
  pure def lastIdx(ops: List[COp], f: (Op) => bool): int = ops.indices().fold(-1, (m, i) => if (f(ops[i]._1) and i > m) i else m)
  pure def countBefore(ops: List[COp], k: str, p: int): int = ops.slice(0, p).select(q => q._1.k == k).length()
  pure def rootAt(ops: List[COp], p: int): str = ops.slice(0, p).foldl(ROOT0, (r, q) => if (q._1.k == "rootKeys") q._1.co else r)
  pure def rootKeysEver(ops: List[COp]): Set[str] = ops.foldl(Set(ROOT0), (s, q) => if (q._1.k == "rootKeys") s.union(Set(q._1.co)) else s)
  // A subject keeps the key of its first carried Grant for life.
  pure def keyAt(ops: List[COp], s: str, p: int): str = ops.slice(0, p).foldl("", (kk, q) =>
    if (q._1.k == "grant" and q._1.subj == s and kk == "") q._1.co else kk)
  pure def termAt(ops: List[COp], x: int, p: int): int = ops.slice(0, p).foldl(-1, (tm, q) =>
    if ((q._1.k == "grant" and q._1.id == x) or (q._1.k == "extend" and q._1.x == x)) imax(tm, q._1.term) else tm)
  pure def issuerAt(ops: List[COp], x: int, p: int): (int, str) = ops.slice(0, p).foldl((NOERA, ""), (r, q) =>
    if ((q._1.k == "grant" and q._1.id == x) or (q._1.k == "adoptEra" and q._1.x == x)) (q._1.era, q._1.by) else r)
  pure def basisAt(ops: List[COp], i: int, p: int): (int, str) = ops.slice(0, p).foldl((NOERA, ""), (r, q) =>
    if ((q._1.id == i and CREATEF.contains(q._1.k)) or (q._1.k == "adoptFact" and q._1.x == i)) (q._1.era, q._1.by) else r)

  // An era's own life at time tau of the op at position p, by the snapshot's fields and the ops before p.
  def ownP(sn: Snap, e: int, tau: int, p: int, hk: bool): bool =
    e == NOERA or (isEra(sn.st, e)
      and (hm(hk, "deadAtOp") or er(sn.st, e).closedAt < 0 or er(sn.st, e).closedAt > tau)
      and tau < (if (hm(hk, "termNow")) er(sn.st, e).term else termAt(sn.ops, e, p)))
  def aliveP(sn: Snap, e: int, tau: int, p: int, hk: bool): bool =
    e == NOERA or (isEra(sn.st, e) and ownP(sn, e, tau, p, hk) and (hm(hk, "noChain") or ownP(sn, issuerAt(sn.ops, e, p)._1, tau, p, hk)))
  // Proven death of era e before position p: its term from the carried Grant/Extend (none: not proven), or the claimed
  // time of a carried Revoke of the era or of its subject; fiat also takes the bare closedAt field.
  pure def hasGrant(ops: List[COp], e: int, p: int): bool = ops.slice(0, p).select(q => q._1.k == "grant" and q._1.id == e).length() > 0
  // The subject of era e by its carried Grant before p ("" if none).
  pure def grantSubj(ops: List[COp], e: int, p: int): str = ops.slice(0, p).foldl("", (s, q) => if (q._1.k == "grant" and q._1.id == e) q._1.subj else s)
  // A Revoke proves a death only after the era's Grant; a RevokeSubj only for an era of that subject by the Grant.
  def revokedBy(sn: Snap, e: int, p: int): int = sn.ops.indices().filter(j => j < p and hasGrant(sn.ops, e, j)).fold(INF, (m, j) => {
    val q = sn.ops[j]._1
    if ((q.k == "revokeEra" and q.x == e) or (q.k == "revokeSubj" and q.subj == grantSubj(sn.ops, e, j))) imin(m, sn.ops[j]._2) else m
  })
  def proofDeath(sn: Snap, e: int, p: int, fiat: bool): int =
    if (e == NOERA) INF
    else imin(imin(if (hasGrant(sn.ops, e, p)) termAt(sn.ops, e, p) else INF, revokedBy(sn, e, p)),
              if (fiat and er(sn.st, e).closedAt >= 0) er(sn.st, e).closedAt else INF)
  // The chain of prev (prev and its issuer at p) is dead at tau, by proof; the time it died.
  def chainDeath(sn: Snap, prev: int, p: int, hk: bool): int =
    imin(proofDeath(sn, prev, p, hm(hk, "fiatPrev")), proofDeath(sn, issuerAt(sn.ops, prev, p)._1, p, hm(hk, "fiatChain")))
  def deadProven(sn: Snap, prev: int, tau: int, p: int, hk: bool): bool =
    prev != NOERA and chainDeath(sn, prev, p, hk) <= tau
  def inWindow(sn: Snap, prev: int, tau: int, p: int, hk: bool): bool = tau < chainDeath(sn, prev, p, hk) + ORPH
  // A carried Revoke: its author had the right at its time, and the fields agree with it (closed no later than it).
  def revokeOk(sn: Snap, p: int, hk: bool): bool = {
    val o = sn.ops[p]._1
    val tau = sn.ops[p]._2
    if (o.k == "revokeEra") all {
      hm(hk, "noRevokeRight") or (o.by == ROOT and o.era == NOERA) or (o.era == NOERA and grantSubj(sn.ops, o.x, p) == o.by)
        or (issuerAt(sn.ops, o.x, p)._1 == o.era and authorEraOk(sn, o, tau, p, hk)),
      hm(hk, "revokeNotBinding") or (er(sn.st, o.x).closedAt >= 0 and er(sn.st, o.x).closedAt <= tau),
    }
    else if (o.k == "revokeSubj") all {
      hm(hk, "noRevokeRight") or o.by == ROOT or o.by == o.subj,
      // A RevokeSubject carries no era, as in the fold (the chain refuses one that does).
      hm(hk, "revokeSubjAnyEra") or o.era == NOERA,
      sb(sn.st, o.subj).key != "",
      hm(hk, "revokeNotBinding") or (sb(sn.st, o.subj).revokedAt >= 0 and sb(sn.st, o.subj).revokedAt <= tau),
      // Every era of the subject granted before it and alive by its term then is closed no later than it.
      hm(hk, "subjNotBindingEras") or sn.ops.indices().filter(j => j < p and sn.ops[j]._1.k == "grant" and sn.ops[j]._1.subj == o.subj)
        .forall(j => termAt(sn.ops, sn.ops[j]._1.id, p) <= tau or (er(sn.st, sn.ops[j]._1.id).closedAt >= 0 and er(sn.st, sn.ops[j]._1.id).closedAt <= tau)),
    }
    else true
  }
  def notRevokedAt(st: State, s: str, tau: int): bool = sb(st, s).revokedAt < 0 or sb(st, s).revokedAt > tau

  // The author of op o at position p acted under era e: e is the author's, alive at tau through its chain.
  def authorEraOk(sn: Snap, o: Op, tau: int, p: int, hk: bool): bool =
    if (o.by == ROOT) o.era == NOERA
    else all { isEra(sn.st, o.era), hm(hk, "foreignEra") or er(sn.st, o.era).subj == o.by, aliveP(sn, o.era, tau, p, hk) }

  def keyOk(sn: Snap, o: Op, i: int, tau: int, hk: bool): bool =
    if (o.by == ROOT)
      (if (hm(hk, "rootKeysNow")) o.key == sn.st.root else if (hm(hk, "rootAnyKey")) rootKeysEver(sn.ops).contains(o.key) else o.key == rootAt(sn.ops, i))
    else o.key == keyAt(sn.ops, o.by, i)
      and (o.k == "revokeSubj" or notRevokedAt(sn.st, o.by, tau))

  // An op that introduces a key (its co-signer): Enroll, Pool, RootKeys, and a Grant to a new subject. At that height the
  // key must not be a key the RootKeys chain ever named, the key of a subject (its first Grant), or the key of a record
  // still in force (its carried creation op; gone by the field after tau).
  pure def introduces(ops: List[COp], o: Op, i: int): bool =
    Set("enroll", "pool", "rootKeys").contains(o.k) or (o.k == "grant" and keyAt(ops, o.subj, i) == "")
  def keyFreeAt(sn: Snap, k: str, i: int, tau: int, hk: bool): bool = all {
    if (hm(hk, "deadRootKey")) rootAt(sn.ops, i) != k else not(rootKeysEver(sn.ops.slice(0, i)).contains(k)),
    SUBJS.forall(s => keyAt(sn.ops, s, i) != k),
    sn.ops.slice(0, i).select(q => CREATEF.contains(q._1.k) and q._1.co == k
      and (fc(sn.st, q._1.id).gone < 0 or fc(sn.st, q._1.id).gone > tau)).length() == 0,
  }
  // Every record a carried op names is in the state: the author's era, the record the op creates (of its kind) and the
  // record an Extend, Revoke or Adopt names.
  def refsOk(st: State, o: Op, hk: bool): bool = all {
    hm(hk, "noAuthorEraRef") or o.era == NOERA or isEra(st, o.era),
    hm(hk, "noRecordRef") or all {
      o.k != "grant" or isEra(st, o.id),
      not(CREATEF.contains(o.k)) or (isFact(st, o.id) and fc(st, o.id).kind == kindOf(o)),
      not(Set("extend", "revokeEra", "adoptEra").contains(o.k)) or isEra(st, o.x),
      o.k != "adoptFact" or isFact(st, o.x),
    },
  }
  // Steps 1 (inclusion), 4 (Control signatures) and 5 (signatures, keys) for every carried op.
  def opsOk(sn: Snap, hk: bool): bool = sn.ops.indices().forall(i => {
    val o = sn.ops[i]._1
    val tau = sn.ops[i]._2
    all {
      hm(hk, "noInclWindow") or (tau <= o.na and o.na <= tau + W),
      tau <= sn.T, i == 0 or sn.ops[i - 1]._2 <= tau, COKINDS.contains(o.k) == (o.co != ""),
      not(CONTROL.contains(o.k)) or (o.by == ROOT and o.era == NOERA),
      not(o.k == "grant" or o.k == "revokeSubj") or SUBJS.contains(o.subj),
      refsOk(sn.st, o, hk),
      hm(hk, "noCounter") or sn.ops.slice(0, i).select(q => q._1.key == o.key and (q._1.id == o.id or not(isProof(o) or isProof(q._1)) and q._1.id >= o.id)).length() == 0,
      hm(hk, "anyChainID") or o.ch == 1 + countBefore(sn.ops, "regen", i),
      if (CONTROL.contains(o.k)) hm(hk, "noControlSig") or sigOk(o)
      else all { hm(hk, "noSig") or sigs.contains((o, o.key)), hm(hk, "noCosig") or o.co == "" or sigs.contains((o, o.co)) },
      keyOk(sn, o, i, tau, hk),
      hm(hk, "noCosig") or o.k != "grant" or keyAt(sn.ops, o.subj, i) == "" or o.co == keyAt(sn.ops, o.subj, i),
      revokeOk(sn, i, hk),
      hm(hk, "keyUniqueAtSnapshotOnly") or not(introduces(sn.ops, o, i)) or keyFreeAt(sn, o.co, i, tau, hk),
    }
  })
  def controlOk(sn: Snap, hk: bool): bool = all {
    hm(hk, "noKeyOp") or sn.st.root == rootAt(sn.ops, sn.ops.length()),
    hm(hk, "noIntro") or sn.st.subjs.keys().forall(s => sb(sn.st, s).key == keyAt(sn.ops, s, sn.ops.length())),
    hm(hk, "noAnchorSetOp") or sn.st.anchors == countBefore(sn.ops, "anchorSet", sn.ops.length()),
    hm(hk, "anyChainID") or sn.st.chain == 1 + countBefore(sn.ops, "regen", sn.ops.length()),
  }

  // Which records the client verifies (by the snapshot's fields at T).
  def verFacts(sn: Snap): Set[int] = {
    val st = sn.st
    st.facts.keys().filter(i => fc(st, i).gone < 0 and
      (aliveAt(st, fc(st, i).basis, sn.T) or sn.T < death(st, fc(st, i).basis) + ORPH))
  }
  // Closure: every record a check relies on is verified too, recursively: the era each basis-changing op (creation,
  // Adopt) or Extend of a verified record was authored under and its issuer then, the previous basis of each Adopt and
  // its issuer then, and the current issuers and bases.
  def proofStep(sn: Snap, es: Set[int], fs: Set[int]): (Set[int], Set[int]) = {
    val js = sn.ops.indices().filter(j => {
      val o = sn.ops[j]._1
      ((o.k == "grant" and es.contains(o.id)) or ((o.k == "adoptEra" or o.k == "extend") and es.contains(o.x))
        or (CREATEF.contains(o.k) and fs.contains(o.id)) or (o.k == "adoptFact" and fs.contains(o.x)))
    })
    val e2 = js.map(j => {
      val o = sn.ops[j]._1
      val prev = if (o.k == "adoptEra" or o.k == "adoptFact") prevOf(sn.ops, j) else NOERA
      Set(o.era, issuerAt(sn.ops, o.era, j)._1, prev, issuerAt(sn.ops, prev, j)._1)
    }).flatten()
    // The author's era of every carried Revoke and its issuer then.
    val e3 = sn.ops.indices().filter(j => isProof(sn.ops[j]._1)).map(j => Set(sn.ops[j]._1.era, issuerAt(sn.ops, sn.ops[j]._1.era, j)._1)).flatten()
    (es.union(e2).union(e3).union(es.map(x => er(sn.st, x).issuer)).union(fs.map(i => fc(sn.st, i).basis)).filter(x => isEra(sn.st, x)), fs)
  }
  def closure(sn: Snap, es: Set[int], fs: Set[int]): (Set[int], Set[int]) =
    0.to(MAXOPS - 1).fold((es, fs), (c, _) => proofStep(sn, c._1, c._2))
  def verified(sn: Snap, hk: bool): (Set[int], Set[int]) =
    val es = verEras(sn).union(if (hm(hk, "noIntro")) Set() else introEras(sn))
    if (hm(hk, "noClosure")) (es, verFacts(sn)) else closure(sn, es, verFacts(sn))
  // The era of each subject's first carried Grant, which binds the subject's name (its label) to its key: verified for
  // every subject of the state, so that no name is bound to a key without the Grant the subject co-signed.
  pure def firstGrant(ops: List[COp], s: str): int =
    ops.foldl(NOERA, (r, q) => if (r == NOERA and q._1.k == "grant" and q._1.subj == s) q._1.id else r)
  def introEras(sn: Snap): Set[int] = sn.st.subjs.keys().map(s => firstGrant(sn.ops, s)).filter(x => isEra(sn.st, x))
  def verEras(sn: Snap): Set[int] = {
    val st = sn.st
    val base = st.eras.keys().filter(x => ownAliveAt(st, x, sn.T) and (aliveAt(st, x, sn.T) or sn.T < death(st, x) + ORPH))
      .union(verFacts(sn).map(i => fc(st, i).basis).filter(x => isEra(st, x)))
    base.union(base.map(x => er(st, x).issuer).filter(x => isEra(st, x)))
  }

  // Step 6 for an era: creation op, widening fields from ops, rights of the authority op at its time.
  def eraAuthOk(sn: Snap, x: int, p: int, hk: bool): bool = {
    val o = sn.ops[p]._1
    val tau = sn.ops[p]._2
    val r = er(sn.st, x)
    val ec = er(sn.st, o.era)
    val prev = issuerAt(sn.ops, x, p)._1
    all {
      o.by != r.subj, notRevokedAt(sn.st, r.subj, tau),
      authorEraOk(sn, o, tau, p, hk),
      o.by == ROOT or hm(hk, "noCaps") or
        (issuerAt(sn.ops, o.era, p)._1 == NOERA and hasAct(ec.caps, "grant") and r.caps.subseteq(ec.caps) and r.lim <= ec.lim),
      o.k != "adoptEra" or all {
        hm(hk, "adoptNotOrphan") or (ownP(sn, x, tau, p, false) and deadProven(sn, prev, tau, p, hk)),
        hm(hk, "adoptNoWindow") or inWindow(sn, prev, tau, p, hk),
      },
    }
  }
  def eraOk(sn: Snap, x: int, hk: bool): bool = {
    val r = er(sn.st, x)
    val n = sn.ops.length()
    val gi = sn.ops.indices().filter(i => sn.ops[i]._1.id == x and sn.ops[i]._1.k == "grant")
    val ai = lastIdx(sn.ops, o => (o.id == x and o.k == "grant") or (o.k == "adoptEra" and o.x == x))
    all {
      hm(hk, "noCreateOp") or (gi.size() == 1 and gi.forall(i => sn.ops[i]._1.subj == r.subj and sn.ops[i]._1.caps == r.caps and sn.ops[i]._1.lim == r.lim)),
      hm(hk, "noExtendOp") or r.term == termAt(sn.ops, x, n),
      hm(hk, "noAdoptOp") or (r.issuer, r.by) == issuerAt(sn.ops, x, n),
      ai < 0 or eraAuthOk(sn, x, ai, hk),
      // Every op that changed the record's basis (the creation and each Adopt) is checked at its own position.
      hm(hk, "noCreateRights") or gi.forall(i => i == ai or eraAuthOk(sn, x, i, hk)),
      hm(hk, "lastAdoptOnly") or sn.ops.indices().filter(i => sn.ops[i]._1.k == "adoptEra" and sn.ops[i]._1.x == x).forall(i => eraAuthOk(sn, x, i, hk)),
    }
  }
  def extendOk(sn: Snap, p: int, hk: bool): bool = {
    val o = sn.ops[p]._1
    val tau = sn.ops[p]._2
    hm(hk, "noRight") or all {
      issuerAt(sn.ops, o.x, p)._1 == o.era, authorEraOk(sn, o, tau, p, hk), aliveP(sn, o.x, tau, p, hk),
      // As in the fold, an Extend lengthens the term the carried Grant and Extends before it give.
      hm(hk, "extendNoLonger") or o.term > termAt(sn.ops, o.x, p),
    }
  }
  def rightsF(c: Set[Cap], by: str, f: Fact, hk: bool): bool =
    if (f.kind == "node" and f.owner != "") (hm(hk, "personalAny") or f.owner == by) and (hm(hk, "noArea") or hasAct(c, "own"))
    else if (f.kind == "allow" and not(AREAS.contains(f.dst))) (hm(hk, "personalAny") or f.dst == by) and (hm(hk, "noArea") or hasAct(c, "own"))
    else hm(hk, "noArea") or factRight(c, by, f.kind, f.owner, f.area, f.dst)
  def factAuthOk(sn: Snap, i: int, p: int, hk: bool): bool = {
    val o = sn.ops[p]._1
    val tau = sn.ops[p]._2
    val f = fc(sn.st, i)
    val prev = basisAt(sn.ops, i, p)._1
    all {
      authorEraOk(sn, o, tau, p, hk), o.by != ROOT,
      rightsF(er(sn.st, o.era).caps, o.by, f, hk),
      o.k != "adoptFact" or all {
        hm(hk, "adoptNotOrphan") or deadProven(sn, prev, tau, p, hk),
        hm(hk, "adoptNoWindow") or inWindow(sn, prev, tau, p, hk),
      },
    }
  }
  pure def matchF(st: State, o: Op, f: Fact): bool = all {
    kindOf(o) == f.kind, f.key == o.co,
    f.owner == (if (o.k == "enroll") o.subj else "") and f.area == o.area and f.dst == (if (o.k == "allow") o.dst else ""),
  }
  def factOk(sn: Snap, i: int, hk: bool): bool = {
    val f = fc(sn.st, i)
    val ci = sn.ops.indices().filter(j => sn.ops[j]._1.id == i and CREATEF.contains(sn.ops[j]._1.k))
    val ai = lastIdx(sn.ops, o => (o.id == i and CREATEF.contains(o.k)) or (o.k == "adoptFact" and o.x == i))
    all {
      hm(hk, "noCreateOp") or (ci.size() == 1 and ci.forall(j => matchF(sn.st, sn.ops[j]._1, f))),
      hm(hk, "noAdoptOp") or (f.basis, f.by) == basisAt(sn.ops, i, sn.ops.length()),
      ai < 0 or factAuthOk(sn, i, ai, hk),
      hm(hk, "noCreateRights") or ci.forall(j => j == ai or factAuthOk(sn, i, j, hk)),
      hm(hk, "lastAdoptOnly") or sn.ops.indices().filter(j => sn.ops[j]._1.k == "adoptFact" and sn.ops[j]._1.x == i).forall(j => factAuthOk(sn, i, j, hk)),
    }
  }
  // Steps 5-6 for a set of records (all verifiable ones for a full client, the proven view for a member).
  def recordsOk(sn: Snap, eras: Set[int], facts: Set[int], hk: bool): bool = all {
    eras.forall(x => eraOk(sn, x, hk)),
    facts.forall(i => factOk(sn, i, hk)),
    sn.ops.indices().forall(p => sn.ops[p]._1.k != "extend" or not(eras.contains(sn.ops[p]._1.x)) or extendOk(sn, p, hk)),
  }
  // Step 7.
  pure def limitsNow(st: State, T: int): bool = st.eras.keys().forall(x => aliveAt(st, x, T) implies under(st, x, T) <= er(st, x).lim)
  pure def keysUnique(st: State): bool = {
    val ks = st.subjs.keys().filter(s => sb(st, s).key != "").map(s => (s, -1, sb(st, s).key))
      .union(st.facts.keys().filter(i => fc(st, i).key != "").map(i => ("", i, fc(st, i).key)))
    ks.map(k => k._3).size() == ks.size() and not(ks.exists(k => k._3 == st.root))
  }
  def recordsV(sn: Snap, vs: (Set[int], Set[int]), hk: bool): bool = recordsOk(sn, vs._1, vs._2, hk)
  // A member's view, closed like a full client's verified set (the closure's records come with proofs too).
  def memberSet(sn: Snap, view: Set[int], hk: bool): (Set[int], Set[int]) = {
    val v = (view.filter(x => isEra(sn.st, x)), view.filter(i => isFact(sn.st, i)))
    if (hm(hk, "noClosure")) v else closure(sn, v._1, v._2)
  }
  def clientOk(sn: Snap, hdr: State, hk: bool): bool = all {
    hm(hk, "noAppHash") or sn.st == hdr,
    opsOk(sn, hk), controlOk(sn, hk),
    recordsV(sn, verified(sn, hk), hk),
    hm(hk, "noLimitNow") or limitsNow(sn.st, sn.T),
    hm(hk, "noUnique") or keysUnique(sn.st),
  }

  // ---------- members: scoped verification ----------
  pure def tagOf(f: Fact): str = if (f.owner != "") f.owner else f.area
  def relevant(sn: Snap, p: int): Set[int] = {
    val st = sn.st
    val als = st.facts.keys().filter(i => fc(st, i).kind == "allow" and fc(st, i).area == fc(st, p).area)
    val nodes = st.facts.keys().filter(i => fc(st, i).kind == "node" and als.exists(a => fc(st, a).dst == tagOf(fc(st, i))))
    val fs = Set(p).union(als).union(nodes)
    val es = fs.map(i => fc(st, i).basis).filter(x => isEra(st, x))
    if (fc(st, p).kind != "pool") Set() else fs.union(es).union(es.map(x => er(st, x).issuer).filter(x => isEra(st, x)))
  }
  pure def restrict(st: State, ids: Set[int]): State =
    { ...st, eras: st.eras.keys().filter(x => ids.contains(x)).mapBy(x => er(st, x)), facts: st.facts.keys().filter(i => ids.contains(i)).mapBy(i => fc(st, i)) }
  def proven(sn: Snap, hdr: State, view: Set[int]): bool = view.forall(id =>
    (isEra(sn.st, id) implies (isEra(hdr, id) and er(hdr, id) == er(sn.st, id))) and (isFact(sn.st, id) implies (isFact(hdr, id) and fc(hdr, id) == fc(sn.st, id))))
  def memberOk(sn: Snap, hdr: State, view: Set[int], hk: bool): bool = all {
    hm(hk, "scopedUnproven") or proven(sn, hdr, view.union(memberSet(sn, view, hk)._1).union(memberSet(sn, view, hk)._2)),
    opsOk(sn, hk), controlOk(sn, hk),
    recordsV(sn, memberSet(sn, view, hk), hk),
  }

  // ---------- flows and fork items ----------
  pure def usable(st: State, i: int, T: int): bool = holderActive(st, i, T)
  pure def flows(st: State, T: int): Set[(int, int)] = {
    val hs = st.facts.keys().filter(i => usable(st, i, T))
    val als = st.facts.keys().filter(a => fc(st, a).kind == "allow" and fc(st, a).gone < 0 and aliveAt(st, fc(st, a).basis, T))
    als.fold(Set(), (s, a) => {
      val al = fc(st, a)
      s.union(tuples(hs.filter(x => tagOf(fc(st, x)) == al.area), hs.filter(y => fc(st, y).kind == "node" and tagOf(fc(st, y)) == al.dst and (fc(st, y).owner == "" or al.by == fc(st, y).owner)))
        .filter(w => w._1 != w._2 and not(fc(st, w._1).kind == "pool" and fc(st, w._2).owner != "")))
    })
  }
  pure def flowsFrom(st: State, T: int, p: int): Set[(int, int)] = flows(st, T).filter(w => w._1 == p)
  // What a state grants at T: eras and facts in force with their widening fields, live subjects' keys, Control.
  pure def items(st: State, T: int): Set[Item] =
    st.eras.keys().filter(x => aliveAt(st, x, T)).map(x => { k: "e", id: x, era: { ...er(st, x), closedAt: 0 }, fact: NOFACT, s: "" })
      .union(st.facts.keys().filter(i => fc(st, i).gone < 0 and aliveAt(st, fc(st, i).basis, T))
        .map(i => { k: "f", id: i, era: NOERAREC, fact: { ...fc(st, i), gone: 0 }, s: "" }))
      .union(st.eras.keys().filter(x => aliveAt(st, x, T)).map(x => er(st, x).subj)
        .map(s => { k: "k", id: 0, era: NOERAREC, fact: NOFACT, s: sb(st, s).key }))
      .union(Set({ k: "r", id: st.anchors, era: NOERAREC, fact: NOFACT, s: st.root }, { k: "c", id: st.chain, era: NOERAREC, fact: NOFACT, s: "" }))
  // The time the snapshot's fields claim for a narrowing op it does not carry.
  pure def narrowAt(st: State, o: Op): int =
    if (o.k == "revokeEra") er(st, o.x).closedAt else if (o.k == "revokeSubj") sb(st, o.subj).revokedAt
    else if (o.k == "retract" or o.k == "retire") fc(st, o.x).gone else -1
  // The fork of mask: the fold' of those signed ops, each at the time the snapshot claims for it (carried ops by their
  // inclusion, narrowings by the fields, if inside the op's window), else at its own.
  def forkState(sn: Snap, mask: int): State = {
    val chosen = signed.indices().filter(i => bit(mask, i) and nt(signed[i]) < sn.T).map(i => {
      val o = signed[i]
      val c = sn.ops.select(q => q._1 == o)
      val n = narrowAt(sn.st, o)
      (o, if (c.length() > 0) c[0]._2 else if (nt(o) <= n and n <= o.na and n <= sn.T) n else nt(o))
    })
    foldp(sortOps(chosen))._1
  }
  def isFork(sn: Snap, ids: Set[int]): bool = {
    val mine = items(restrict(sn.st, ids), sn.T)
    0.to(2^signed.length() - 1).exists(m => mine.subseteq(items(restrict(forkState(sn, m), ids), sn.T)))
  }
  def allIds(st: State): Set[int] = st.eras.keys().union(st.facts.keys())

  // ---------- actions ----------
  action advance(t2: int): bool = all {
    t' = t2,
    acc' = { ...acc, fresh: false },
    mem' = if (mem.on and t2 >= mem.at + TTL and not(mut("scopedNoTTL"))) { ...mem, on: false, fresh: false } else { ...mem, fresh: false },
  }

  action init = all {
    t' = 0, signed' = List(), sigs' = Set(),
    acc' = { on: false, fresh: false, q: false, sn: NOSNAP },
    mem' = { on: false, fresh: false, q: false, sn: NOSNAP, view: Set(), at: 0, pool: -1 },
  }

  // Seeded starts: honest histories (all signatures present) from which random steps go on.
  pure def sop(id: int, k: str, by: str, era: int, key: str, co: str, x: int, subj: str, caps: Set[Cap], lim: int, term: int, area: str, dst: str): Op =
    { id: id, k: k, by: by, era: era, key: key, co: co, ch: 1, na: id + W, x: x, subj: subj, caps: caps, lim: lim, term: term, area: area, dst: dst }
  pure val SEED_NET: List[Op] = [
    sop(0, "grant", ROOT, NOERA, "r1", "A1", -1, "A", admin("t1"), 2, 8, "", ""),
    sop(1, "grant", "A", 0, "A1", "U1", -1, "U", Set(("enroll", "t1"), ("rule", "t1")), 2, 7, "", ""),
    sop(2, "enroll", "U", 1, "U1", "n1", -1, "", Set(), 0, 0, "t1", ""),
    sop(3, "allow", "U", 1, "U1", "", -1, "", Set(), 0, 0, "t1", "t1"),
  ]
  pure val SEED_ADOPT: List[Op] = [
    sop(0, "grant", ROOT, NOERA, "r1", "A1", -1, "A", admin("t1"), 2, 9, "", ""),
    sop(1, "grant", ROOT, NOERA, "r1", "B1", -1, "B", admin("t1"), 2, 9, "", ""),
    sop(2, "grant", "B", 1, "B1", "U1", -1, "U", Set(("enroll", "t1"), ("rule", "t1")), 1, 9, "", ""),
  ]
  // Adopt-ready: A's era 0 revoked, U's era 2 an orphan, B and A (new era 4) live admins.
  pure val SEED_ADOPT2: List[Op] = [
    sop(0, "grant", ROOT, NOERA, "r1", "A1", -1, "A", admin("t1"), 2, 9, "", ""),
    sop(1, "grant", ROOT, NOERA, "r1", "B1", -1, "B", admin("t1"), 2, 9, "", ""),
    sop(2, "grant", "A", 0, "A1", "U1", -1, "U", Set(("enroll", "t1"), ("rule", "t1")), 1, 9, "", ""),
    sop(3, "revokeEra", ROOT, NOERA, "r1", "", 0, "", Set(), 0, 0, "", ""),
    sop(4, "grant", ROOT, NOERA, "r1", "A1", -1, "A", admin("t1"), 2, 9, "", ""),
  ]
  // Seeds with the thief's signed ops that the chain rejected (all at their own time tm: NotAfter tm + W).
  pure def at(o: Op, tm: int): Op = { ...o, na: tm + W }
  pure val ENRC = Set(("enroll", "t1"), ("rule", "t1"))
  // B grants U era 2; the thief (A1) adopts it under A's era while B's era is alive.
  pure val SEED_FIAT: List[Op] = [
    sop(0, "grant", ROOT, NOERA, "r1", "A1", -1, "A", admin("t1"), 2, 10, "", ""),
    sop(1, "grant", ROOT, NOERA, "r1", "B1", -1, "B", admin("t1"), 2, 11, "", ""),
    sop(2, "grant", "B", 1, "B1", "U1", -1, "U", ENRC, 1, 10, "", ""),
    sop(3, "adoptEra", "A", 0, "A1", "", 2, "", Set(), 0, 0, "", ""),
  ]
  // ... with U's node 3; the thief adopts the node under A's era.
  pure val SEED_FIATCHAIN: List[Op] = [
    sop(0, "grant", ROOT, NOERA, "r1", "A1", -1, "A", admin("t1"), 2, 10, "", ""),
    sop(1, "grant", ROOT, NOERA, "r1", "B1", -1, "B", admin("t1"), 2, 11, "", ""),
    sop(2, "grant", "B", 1, "B1", "U1", -1, "U", ENRC, 1, 11, "", ""),
    sop(3, "enroll", "U", 2, "U1", "n1", -1, "", Set(), 0, 0, "t1", ""),
    sop(4, "adoptFact", "A", 0, "A1", "", 3, "", Set(), 0, 0, "", ""),
  ]
  // Root revokes A's era 0; the thief grants U (T1) under it; root grants A era 3; the thief adopts U's era into it.
  pure val SEED_CREATE: List[Op] = [
    sop(0, "grant", ROOT, NOERA, "r1", "A1", -1, "A", admin("t1"), 2, 10, "", ""),
    sop(1, "revokeEra", ROOT, NOERA, "r1", "", 0, "", Set(), 0, 0, "", ""),
    sop(2, "grant", "A", 0, "A1", "T1", -1, "U", ENRC, 1, 8, "", ""),
    sop(3, "grant", ROOT, NOERA, "r1", "A1", -1, "A", admin("t1"), 2, 13, "", ""),
    sop(4, "adoptEra", "A", 3, "A1", "", 2, "", Set(), 0, 0, "", ""),
  ]
  // B grants U era 2; the thief adopts it under A's era (invalid); root revokes A's era; the thief (r1) adopts it.
  pure val SEED_MID: List[Op] = [
    sop(0, "grant", ROOT, NOERA, "r1", "A1", -1, "A", admin("t1"), 2, 10, "", ""),
    sop(1, "grant", ROOT, NOERA, "r1", "B1", -1, "B", admin("t1"), 2, 11, "", ""),
    sop(2, "grant", "B", 1, "B1", "U1", -1, "U", ENRC, 1, 11, "", ""),
    sop(3, "adoptEra", "A", 0, "A1", "", 2, "", Set(), 0, 0, "", ""),
    sop(4, "revokeEra", ROOT, NOERA, "r1", "", 0, "", Set(), 0, 0, "", ""),
    sop(5, "adoptEra", ROOT, NOERA, "r1", "", 2, "", Set(), 0, 0, "", ""),
  ]
  // A lacks pool; the thief gives U key T1 and a pool era 2 (invalid, term 6), U pools under it (invalid); root grants
  // A a full era 4; era 2 expires by 6; at 6 the thief adopts the pool into era 4.
  pure val SEED_WIDE: List[Op] = [
    sop(0, "grant", ROOT, NOERA, "r1", "A1", -1, "A", admin("t1").exclude(Set(("pool", "t1"))), 3, 12, "", ""),
    sop(1, "grant", "A", 0, "A1", "T1", -1, "U", ENRC, 1, 5, "", ""),
    sop(2, "grant", "A", 0, "A1", "T1", -1, "U", Set(("pool", "t1"), ("rule", "t1")), 1, 6, "", ""),
    sop(3, "pool", "U", 2, "T1", "n3", -1, "", Set(), 0, 0, "t1", ""),
    sop(4, "grant", ROOT, NOERA, "r1", "A1", -1, "A", admin("t1"), 2, 16, "", ""),
    at(sop(5, "adoptFact", "A", 4, "A1", "", 3, "", Set(), 0, 0, "", ""), 6),
  ]
  pure val SEED_POOL: List[Op] = [
    sop(0, "grant", ROOT, NOERA, "r1", "A1", -1, "A", admin("t1").union(admin("t2")), 3, 9, "", ""),
    sop(1, "pool", "A", 0, "A1", "n1", -1, "", Set(), 0, 0, "t1", ""),
    sop(2, "enroll", "A", 0, "A1", "n2", -1, "", Set(), 0, 0, "t2", ""),
    sop(3, "allow", "A", 0, "A1", "", -1, "", Set(), 0, 0, "t1", "t2"),
  ]
  action initS = {
    nondet sd = Set(SEED_NET, SEED_ADOPT, SEED_ADOPT2, SEED_POOL, SEED_FIAT, SEED_FIATCHAIN, SEED_CREATE, SEED_MID, SEED_WIDE).oneOf()
    initSeed(sd)
  }
  action initSeed(sd: List[Op]): bool = {
    all {
      t' = nt(sd[sd.length() - 1]) + 1, signed' = sd,
      sigs' = sd.foldl(Set(), (g, o) => g.union(Set((o, o.key))).union(if (o.co == "") Set() else Set((o, o.co)))),
      acc' = { on: false, fresh: false, q: false, sn: NOSNAP },
      mem' = { on: false, fresh: false, q: false, sn: NOSNAP, view: Set(), at: 0, pool: -1 },
    }
  }
  val seededValid: bool = foldp(natSeq(t))._2.length() == signed.length()

  action sign(o: Op, ks: Set[str]): bool = all {
    signed.length() < MAXOPS, t < MAXT,
    signed' = signed.append(o), sigs' = sigs.union(ks.map(k => (o, k))),
    advance(t + 1),
  }

  def coOf(st: State, by: str, p: P): str =
    if (p.k == "grant") (if (sb(st, p.subj).key != "") sb(st, p.subj).key else if (FIRSTKEY.keys().contains(p.subj)) FIRSTKEY.get(p.subj) else "")
    else if (p.k == "rootKeys") nextKey(st.root)
    else if (p.k == "enroll" or p.k == "pool") p.nk
    else ""
  def mkOp(by: str, p: P, key: str, co: str, ch: int): Op =
    { id: signed.length(), k: p.k, by: by, era: p.era, key: key, co: co, ch: ch, na: t + W, x: p.x, subj: p.subj,
      caps: p.caps, lim: p.lim, term: t + p.d, area: p.area, dst: p.dst }

  // An honest actor signs only ops valid in the honest state now, with keys it holds.
  action hon(by: str, p: P): bool = {
    val H = honest
    val key = if (by == ROOT) H.root else sb(H, by).key
    val o = mkOp(by, p, key, coOf(H, by, p), H.chain)
    all { key != "", not(THIEFONLY.contains(key)), not(THIEFONLY.contains(o.co)), validCore(H, o, t), sign(o, Set(key, o.co).exclude(Set(""))) }
  }
  // The thief signs anything with A1 (as A), r1 (as root) or a subject key it was given (T1); it co-signs only with its
  // own keys.
  action thief(by: str, ch: int, co: str, p: P): bool = {
    val key = if (by == ROOT) "r1" else if (by == "A") "A1" else sb(honest, by).key
    val o = mkOp(by, p, key, co, ch)
    all { THIEF.contains(key), sign(o, Set(key).union(if (THIEF.contains(co)) Set(co) else Set())) }
  }

  action tick: bool = all { t < MAXT, signed' = signed, sigs' = sigs, advance(t + 1) }
  action stutter: bool = all { t >= MAXT, t' = t, signed' = signed, sigs' = sigs, acc' = { ...acc, fresh: false }, mem' = { ...mem, fresh: false } }

  // A snapshot reaches the client: from a quorum of more than two thirds (q, which also signs its AppHash) or from one
  // anchor under an honest quorum (the light-verified header carries the honest AppHash).
  action deliver(q: bool, mask: int, shift: int, f1: Forg, f2: Forg): bool = {
    val sn = adversary(mask, shift, f1, f2)
    all {
      clientOk(sn, if (q) sn.st else honest, true),
      acc' = { on: true, fresh: true, q: q, sn: sn },
      t' = t, signed' = signed, sigs' = sigs, mem' = { ...mem, fresh: false },
    }
  }

  // A pool member refreshes its scoped view on a freshness round: proofs of inclusion against the AppHash of the header
  // at hdrAt. An honest-quorum anchor may serve the state as of src (stale), withhold a record (wh) or forge (f1).
  action member(q: bool, mask: int, shift: int, f1: Forg, src: int, hdrAt: int, p: int, wh: int): bool = {
    val sn0 = if (q) adversary(mask, shift, f1, NOF) else forge(build(2^MAXOPS - 1, 0, src), f1)
    val sn = { ...sn0, T: t }
    val view = relevant(sn, p).exclude(Set(wh))
    all {
      src <= t, hdrAt <= t, view != Set(),
      mut("scopedOldRoot") or q or hdrAt == t,
      memberOk(sn, if (q) sn.st else honestAt(hdrAt), view, true),
      mem' = { on: true, fresh: true, q: q, sn: sn, view: view, at: t, pool: p },
      t' = t, signed' = signed, sigs' = sigs, acc' = { ...acc, fresh: false },
    }
  }

  // ---------- nondeterministic step ----------
  pure val KINDS = Set("grant", "extend", "revokeEra", "revokeSubj", "enroll", "pool", "allow", "retract", "retire", "adoptEra",
                       "adoptFact", "rootKeys", "anchorSet", "regen")
  pure val FKINDS = Set("force", "term", "issuer", "basis", "caps", "lim", "key", "ungo", "unclose", "unrevoke", "close", "drop", "time", "erase")
  pure val IDS = 0.to(MAXOPS - 1)
  action step = {
    nondet k = KINDS.oneOf()
    nondet by = SUBJS.union(Set(ROOT)).oneOf()
    nondet era = IDS.union(Set(NOERA)).oneOf()
    nondet x = IDS.oneOf()
    nondet subj = SUBJS.union(Set("")).oneOf()
    nondet caps = ROOTMENU.union(SUBMENU).oneOf()
    nondet lim = Set(1, 2).oneOf()
    nondet d = Set(2, 4).oneOf()
    nondet area = AREAS.oneOf()
    nondet dst = AREAS.union(SUBJS).oneOf()
    nondet nk = Set("n1", "n2").oneOf()
    val p = { k: k, era: era, x: x, subj: subj, caps: caps, lim: lim, d: d, area: area, dst: dst, nk: nk }
    // Honest tools put no era on a RevokeSubject or a control op; the thief keeps the drawn era on half of them.
    val bare = if (k == "revokeSubj" or CONTROL.contains(k)) { ...p, era: NOERA } else p
    nondet thiefEra = Set(true, false).oneOf()
    nondet tby = Set("A", "U", ROOT).oneOf()
    nondet ch = Set(1, 2).oneOf()
    nondet co = Set("T1", "n3", "n4", "n1", "U1", "A1", "r1").oneOf()
    nondet q = Set(true, false).oneOf()
    nondet mask = 0.to(2^MAXOPS - 1).oneOf()
    nondet shift = 0.to(2^MAXOPS - 1).oneOf()
    nondet fk1 = FKINDS.union(Set("none", "none", "fake")).oneOf()
    nondet fk2 = FKINDS.union(Set("none", "fake")).oneOf()
    nondet a1 = IDS.oneOf()
    nondet a2 = IDS.oneOf()
    nondet b1 = Set(-1, 0, 1, 2).union(IDS).oneOf()
    nondet b2 = Set(-1, 0, 1, 2).union(IDS).oneOf()
    nondet s1 = Set("anchorSet", "rootKeys", "grant", "A", "B", "U", ROOT).oneOf()
    nondet s2 = Set("anchorSet", "rootKeys", "grant", "A", "B", "U", ROOT).oneOf()
    nondet src = 0.to(MAXT).oneOf()
    nondet hdrAt = 0.to(MAXT).oneOf()
    nondet wh = IDS.union(Set(-1)).oneOf()
    val applied = foldp(natSeq(t))._2.foldl(Set(), (z, q) => z.union(Set(q._1.id)))
    val bad = signed.indices().filter(i => not(applied.contains(i)))
    val rev = signed.indices().filter(i => signed[i].k == "revokeEra" or signed[i].k == "revokeSubj")
    nondet ib = (if (bad == Set()) Set(0) else bad).oneOf()
    nondet jb = (if (bad == Set()) Set(0) else bad).oneOf()
    nondet ir = (if (rev == Set()) Set(0) else rev).oneOf()
    nondet fkb = Set("close", "unclose", "erase", "drop", "force").oneOf()
    nondet third = Set(true, false).oneOf()
    val f1 = { k: fk1, a: a1, b: b1, s: s1 }
    val f2 = { k: fk2, a: a2, b: b2, s: s2 }
    any {
      hon(by, bare),
      hon(by, bare),
      thief(tby, ch, co, if (thiefEra) p else bare),
      tick,
      deliver(q, mask, shift, f1, f2),
      deliver(q, 2^MAXOPS - 1, 0, f1, NOF),
      member(q, mask, shift, f1, src, hdrAt, x, wh),
      deliver(q, 2^MAXOPS - 1, 0, NOF, NOF),
      deliverX(q, fg("force", ib, 0, ""), if (fkb == "force") fg("force", ir, 0, "") else fg(fkb, a2, b2, ""),
               if (third) fg("force", jb, 0, "") else NOF),
      stutter,
    }
  }

  // ---------- invariants ----------
  // S1: every record the client verifies is backed by signed ops whose authors held the right at their time, through the
  // authority chain to the root keys, with keys by the first Grant and the RootKeys chain.
  val invSigned: bool = (acc.on implies all {
      opsOk(acc.sn, false), controlOk(acc.sn, false), recordsV(acc.sn, verified(acc.sn, false), false) })
    and (mem.on implies all { opsOk(mem.sn, false), recordsV(mem.sn, memberSet(mem.sn, mem.view, false), false) })
  // S2: what an accepted snapshot grants is granted by one fork: the fold' of a subset of the genuinely signed ops.
  val invFork: bool = (acc.fresh implies isFork(acc.sn, allIds(acc.sn.st))) and (mem.fresh implies isFork(mem.sn, mem.view))
  // Limits hold now; a key appears once.
  val invLimitsNow: bool = acc.on implies limitsNow(acc.sn.st, acc.sn.T)
  val invUnique: bool = acc.on implies keysUnique(acc.sn.st)
  // Under an honest quorum the client gets the honest state.
  val invHonestQuorum: bool = (acc.on and not(acc.q)) implies acc.sn.st == honestAt(acc.sn.T)
  // A member under an honest quorum gets no flow the honest state lacked at its round, and drops its view by TTL.
  val invMember: bool = (mem.on and not(mem.q)) implies flowsFrom(restrict(mem.sn.st, mem.view), mem.at, mem.pool).subseteq(flows(honestAt(mem.at), mem.at))
  val invMemberTTL: bool = mem.on implies t < mem.at + TTL
  // S3 over every reachable history: the honest snapshot now passes the client, from a quorum and from one anchor.
  val invLive: bool = clientOk(build(2^MAXOPS - 1, 0, t), honest, false)
  // The invariants that do not restate the client's checks (invSigned does: it is S1 with every hook off).
  val invIndep: bool = invFork and invLimitsNow and invUnique and invHonestQuorum and invMember and invMemberTTL
  val inv: bool = invSigned and invIndep and invLive
  // Anchors keep two snapshots: every honest set is buildable from any earlier honest set plus the blocks since.
  val invIncremental: bool = 0.to(t).forall(T1 => incremental(T1, t))
  // Diagnostic for blind runs of a mutant: violated only when the accepted snapshot fails the clean client's checks AND
  // an independent invariant fails, i.e. the mutant's own weakening gave a right beyond a fork.
  val invBlind: bool = invSigned or (invIndep and invLive)

  // ---------- scenarios ----------
  pure val P0: P = { k: "", era: NOERA, x: -1, subj: "", caps: Set(), lim: 1, d: 4, area: "t1", dst: "t1", nk: "n1" }
  pure def pGrant(era: int, subj: str, caps: Set[Cap], lim: int, d: int): P = { ...P0, k: "grant", era: era, subj: subj, caps: caps, lim: lim, d: d }
  pure def pEnroll(era: int, owner: str, nk: str): P = { ...P0, k: "enroll", era: era, subj: owner, nk: nk }
  pure def pAllow(era: int, src: str, dst: str): P = { ...P0, k: "allow", era: era, area: src, dst: dst }
  pure def pX(k: str, era: int, x: int): P = { ...P0, k: k, era: era, x: x }
  pure val ENR = Set(("enroll", "t1"), ("rule", "t1"))
  pure val OWN = Set(("own", "t1"), ("rule", "t1"))
  pure val ALL = 2^MAXOPS - 1
  pure def fg(k: str, a: int, b: int, s: str): Forg = { k: k, a: a, b: b, s: s }
  action deliverAll(q: bool, f1: Forg, f2: Forg): bool = deliver(q, ALL, 0, f1, f2)
  // Three forgeries: e.g. force two chain-rejected ops and the Adopt that relies on them.
  action deliver3(f1: Forg, f2: Forg, f3: Forg): bool = deliverX(true, f1, f2, f3)
  action deliverX(q: bool, f1: Forg, f2: Forg, f3: Forg): bool = {
    val sn = finish(build(ALL, 0, t), forkRun(ALL, 0, t)._2, [f1, f2, f3])
    all {
      clientOk(sn, if (q) sn.st else honest, true),
      acc' = { on: true, fresh: true, q: q, sn: sn },
      t' = t, signed' = signed, sigs' = sigs, mem' = { ...mem, fresh: false },
    }
  }
  action hidden(mask: int, f1: Forg): bool = deliver(true, mask, 0, f1, NOF)

  // A admin (era 0), U member under A (era 1), nodes 2 and 3 of U with a rule (4) between them.
  run sNet = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 8)))
    .then(hon("A", pGrant(0, "U", ENR, 2, 6)))
    .then(hon("U", pEnroll(1, "", "n1")))
    .then(hon("U", pEnroll(1, "", "n2")))
    .then(hon("U", pAllow(1, "t1", "t1")))
  // ... then A revokes U's era (op 5).
  run sRevoked = sNet.then(hon("A", pX("revokeEra", 0, 1)))
  // A (lim 1) enrolls node 1, retires it, enrolls node 3.
  run sRetired = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 1, 6)))
    .then(hon("A", pEnroll(0, "", "n1")))
    .then(hon("A", pX("retire", 0, 1)))
    .then(hon("A", pEnroll(0, "", "n2")))
  // Root grants A and B; A grants U; A's era is revoked; B adopts U's orphan era.
  run sAdopt = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 6)))
    .then(hon(ROOT, pGrant(NOERA, "B", admin("t1"), 2, 6)))
    .then(hon("A", pGrant(0, "U", ENR, 1, 6)))
    .then(hon(ROOT, pX("revokeEra", NOERA, 0)))
    .then(hon("B", pX("adoptEra", 1, 2)))
  // Root keys rotate; the thief then signs a root grant with r1.
  run sRootRotated = init
    .then(hon(ROOT, { ...P0, k: "rootKeys" }))
    .then(thief(ROOT, 1, "T1", pGrant(NOERA, "B", admin("t2"), 2, 4)))
  // Regenesis; the thief then signs a root grant for the old chain.
  run sOldChain = init
    .then(hon(ROOT, { ...P0, k: "regen" }))
    .then(thief(ROOT, 1, "T1", pGrant(NOERA, "B", admin("t2"), 2, 4)))
  // A's node 2, U's personal device 3; the thief (as A) signs a rule into U's device.
  run sPersonal = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 6)))
    .then(hon("A", pGrant(0, "U", OWN, 2, 6)))
    .then(hon("A", pEnroll(0, "", "n1")))
    .then(hon("U", pEnroll(1, "U", "n2")))
    .then(thief("A", 1, "", pAllow(0, "t1", "U")))
  // A extends U's era (op 2).
  run sExtended = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 8)))
    .then(hon("A", pGrant(0, "U", ENR, 1, 2)))
    .then(hon("A", { ...pX("extend", 0, 1), d: 5 }))
  // The thief (as A) enrolls a node under the honest node key n1, which it cannot co-sign.
  run sCosig = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 6)))
    .then(thief("A", 1, "n1", pEnroll(0, "", "n1")))
  // A grants U a member era, then the thief (as A) grants U wider caps than A holds.
  run sWide = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1").exclude(Set(("pool", "t1"))), 2, 6)))
    .then(thief("A", 1, "T1", pGrant(0, "U", Set(("pool", "t1")), 1, 4)))
  // Root revokes A's era at 1; the thief (as A) enrolls a node under it at 2.
  run sDead = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 6)))
    .then(hon(ROOT, pX("revokeEra", NOERA, 0)))
    .then(thief("A", 1, "n3", pEnroll(0, "", "n3")))
  // A's era (term 2) has expired; the thief enrolls under it (as A, op 1 at 2) and extends it (as root, op 2 at 3).
  run sTermNow = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 2)))
    .then(tick)
    .then(thief("A", 1, "n3", pEnroll(0, "", "n3")))
    .then(thief(ROOT, 1, "", { ...pX("extend", NOERA, 0), d: 4 }))
  // The thief (as A) gives U the key T1 (era 2); root revokes A's era at 3; at 5 the thief (as U) enrolls under U's
  // orphan era (op 4); at 6 B adopts U's era (op 5).
  run sChain = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 10)))
    .then(hon(ROOT, pGrant(NOERA, "B", admin("t1"), 2, 10)))
    .then(thief("A", 1, "T1", pGrant(0, "U", ENR, 1, 8)))
    .then(hon(ROOT, pX("revokeEra", NOERA, 0)))
    .then(tick)
    .then(thief("U", 1, "n3", pEnroll(2, "", "n3")))
    .then(hon("B", pX("adoptEra", 1, 2)))
  // A grants U (era 2, term 7); root revokes A's era at 3; at 5 the thief (as A) extends U's era under A's dead era
  // (op 4); at 6 B adopts U's era (op 5).
  run sDeadExtend = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 10)))
    .then(hon(ROOT, pGrant(NOERA, "B", admin("t1"), 2, 10)))
    .then(hon("A", pGrant(0, "U", ENR, 1, 5)))
    .then(hon(ROOT, pX("revokeEra", NOERA, 0)))
    .then(tick)
    .then(thief("A", 1, "", { ...pX("extend", 0, 2), d: 4 }))
    .then(hon("B", pX("adoptEra", 1, 2)))
  // The thief (as A) extends B's era, which A did not issue.
  run sExtendOther = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 6)))
    .then(hon(ROOT, pGrant(NOERA, "B", admin("t1"), 2, 2)))
    .then(thief("A", 1, "", { ...pX("extend", 0, 1), d: 6 }))
  // The thief (as A) enrolls under B's era.
  run sForeign = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 6)))
    .then(hon(ROOT, pGrant(NOERA, "B", admin("t1"), 2, 6)))
    .then(thief("A", 1, "n3", pEnroll(1, "", "n3")))
  // The thief (as A, admin of t1) enrolls a node in t2.
  run sArea = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 6)))
    .then(thief("A", 1, "n3", { ...pEnroll(0, "", "n3"), area: "t2" }))
  // The thief (as A) enrolls two nodes with the same key n3; the chain takes the first.
  run sDupKey = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 6)))
    .then(thief("A", 1, "n3", pEnroll(0, "", "n3")))
    .then(thief("A", 1, "n3", pEnroll(0, "", "n3")))
  // The thief (as A) enrolls node 1 with key n3, retires it, then grants U the key n3 (the chain rejects: used once).
  run sDupKeyGone = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 6)))
    .then(thief("A", 1, "n3", pEnroll(0, "", "n3")))
    .then(thief("A", 1, "", pX("retire", 0, 1)))
    .then(thief("A", 1, "n3", pGrant(0, "U", ENR, 1, 4)))
  // U's era revoked at 3, its window closed by 8: dead records outside the closure carry no ops.
  run sDeadOld = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 10)))
    .then(hon("A", pGrant(0, "U", ENR, 2, 9)))
    .then(hon("U", pEnroll(1, "", "n1")))
    .then(hon("A", pX("revokeEra", 0, 1)))
    .then(tick).then(tick).then(tick).then(tick)
  // Root grants A, A grants U, root revokes A's era (U's era an orphan); later root grants B and B adopts U's era.
  run sIncr = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 10)))
    .then(hon("A", pGrant(0, "U", ENR, 1, 9)))
    .then(hon(ROOT, pX("revokeEra", NOERA, 0)))
    .then(hon(ROOT, pGrant(NOERA, "B", admin("t1"), 2, 10)))
    .then(hon("B", pX("adoptEra", 3, 1)))
  // sAdopt without the Adopt.
  run sAdoptPre = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 10)))
    .then(hon(ROOT, pGrant(NOERA, "B", admin("t1"), 2, 6)))
    .then(hon("A", pGrant(0, "U", ENR, 1, 8)))
    .then(hon(ROOT, pX("revokeEra", NOERA, 0)))
  // ... and the thief (as root) adopts U's era after its window closed.
  run sAdoptLate = sAdoptPre.then(tick).then(tick).then(tick).then(tick).then(thief(ROOT, 1, "", pX("adoptEra", NOERA, 2)))
  // The pool: A admin, pool 1 in t1, nodes 2 (t1) and 3 (t2), rule t1 -> t2 (4); A retracts the rule (5).
  run sPool = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1").union(admin("t2")), 3, 6)))
    .then(hon("A", { ...pEnroll(0, "", "n1"), k: "pool" }))
    .then(hon("A", { ...pEnroll(0, "", "n2"), area: "t2" }))
    .then(hon("A", pAllow(0, "t1", "t2")))
  run sPoolRetracted = sPool.then(hon("A", pX("retract", 0, 3)))
  // B grants U (era 2); the thief (as A) signs an Adopt of U's era while B's era is alive (the chain rejects it).
  run sFiat = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 10)))
    .then(hon(ROOT, pGrant(NOERA, "B", admin("t1"), 2, 10)))
    .then(hon("B", pGrant(1, "U", ENR, 1, 8)))
    .then(thief("A", 1, "", pX("adoptEra", 0, 2)))
  // B grants U (era 2), U enrolls n1 (3); the thief (as A) signs an Adopt of the node while B's era is alive.
  run sFiatChain = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 10)))
    .then(hon(ROOT, pGrant(NOERA, "B", admin("t1"), 2, 10)))
    .then(hon("B", pGrant(1, "U", ENR, 1, 9)))
    .then(hon("U", pEnroll(2, "", "n1")))
    .then(thief("A", 1, "", pX("adoptFact", 0, 3)))
  // B holds two eras (1, 2); B grants U under era 1 (era 3); the thief (as A) signs an Adopt of U's era.
  run sFiat2 = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 10)))
    .then(hon(ROOT, pGrant(NOERA, "B", admin("t1"), 2, 10)))
    .then(hon(ROOT, pGrant(NOERA, "B", admin("t1"), 2, 10)))
    .then(hon("B", pGrant(1, "U", ENR, 1, 9)))
    .then(thief("A", 1, "", pX("adoptEra", 0, 3)))
  // The thief (as A) revokes B's era, which A did not issue, then adopts U's era.
  run sThiefRevoke = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 10)))
    .then(hon(ROOT, pGrant(NOERA, "B", admin("t1"), 2, 10)))
    .then(hon("B", pGrant(1, "U", ENR, 1, 9)))
    .then(thief("A", 1, "", pX("revokeEra", 0, 1)))
    .then(thief("A", 1, "", pX("adoptEra", 0, 2)))
  // Root revokes subject A at 3 (era 0 closes); at 8 the thief (as root) adopts U's era, after the window closed.
  run sAdoptLateSubj = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 10)))
    .then(hon(ROOT, pGrant(NOERA, "B", admin("t1"), 2, 6)))
    .then(hon("A", pGrant(0, "U", ENR, 1, 8)))
    .then(hon(ROOT, { ...P0, k: "revokeSubj", subj: "A" }))
    .then(tick).then(tick).then(tick).then(tick)
    .then(thief(ROOT, 1, "", pX("adoptEra", NOERA, 2)))
  // The previous basis (era 0, term 2) is extended at 1 to 6 and revoked at 4; B adopts U's era (3) at 6.
  run sPrevExtended = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 2)))
    .then(hon(ROOT, { ...pX("extend", NOERA, 0), d: 5 }))
    .then(hon(ROOT, pGrant(NOERA, "B", admin("t1"), 2, 10)))
    .then(hon("A", pGrant(0, "U", ENR, 1, 8)))
    .then(hon(ROOT, pX("revokeEra", NOERA, 0)))
    .then(tick)
    .then(hon("B", pX("adoptEra", 2, 3)))
  // Root revokes subject A at 3 (era 0 closes); B adopts U's era (2) at 4.
  run sAdoptSubj = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 10)))
    .then(hon(ROOT, pGrant(NOERA, "B", admin("t1"), 2, 10)))
    .then(hon("A", pGrant(0, "U", ENR, 1, 8)))
    .then(hon(ROOT, { ...P0, k: "revokeSubj", subj: "A" }))
    .then(hon("B", pX("adoptEra", 1, 2)))
  // The thief (as root) signs a Revoke of era 2 before era 2 exists; A grants U era 2, U enrolls node 3; the thief (as A)
  // adopts the node under A's era.
  run sEarlyRevoke = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 10)))
    .then(thief(ROOT, 1, "", pX("revokeEra", NOERA, 2)))
    .then(hon("A", pGrant(0, "U", ENR, 1, 8)))
    .then(hon("U", pEnroll(2, "", "n1")))
    .then(thief("A", 1, "", pX("adoptFact", 0, 3)))
  // A holds eras 0 and 1, B era 2, B grants U era 3; the thief (as A) adopts era 3 under era 0 while B's era is alive (op
  // 4, rejected by the chain), then (as root) adopts it again (op 5).
  run sDoubleAdopt = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 10)))
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 10)))
    .then(hon(ROOT, pGrant(NOERA, "B", admin("t1"), 2, 10)))
    .then(hon("B", pGrant(2, "U", ENR, 1, 9)))
    .then(thief("A", 1, "", pX("adoptEra", 0, 3)))
    .then(thief(ROOT, 1, "", pX("adoptEra", NOERA, 3)))
  // B grants U era 2; the thief (as A) adopts it under era 0 while B's era is alive (op 3, rejected by the chain); root
  // revokes A's era 0 (op 4); the thief (as root) adopts U's era (op 5), its previous basis being A's revoked era.
  run sMidAdopt = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 10)))
    .then(hon(ROOT, pGrant(NOERA, "B", admin("t1"), 2, 10)))
    .then(hon("B", pGrant(1, "U", ENR, 1, 9)))
    .then(thief("A", 1, "", pX("adoptEra", 0, 2)))
    .then(hon(ROOT, pX("revokeEra", NOERA, 0)))
    .then(thief(ROOT, 1, "", pX("adoptEra", NOERA, 2)))
  // Honest double Adopt: A's era 0 revoked at 3, B adopts U's era (2) at 4; B's era (term 5) expires, root adopts it at 5.
  run sTwoAdopts = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 10)))
    .then(hon(ROOT, pGrant(NOERA, "B", admin("t1"), 2, 4)))
    .then(hon("A", pGrant(0, "U", ENR, 1, 8)))
    .then(hon(ROOT, pX("revokeEra", NOERA, 0)))
    .then(hon("B", pX("adoptEra", 1, 2)))
    .then(hon(ROOT, pX("adoptEra", NOERA, 2)))
  // Root revokes A's era 0 at 1; the thief (as A) grants U (key T1) under the dead era 0 at 2 (the chain rejects it); root
  // grants A era 3; the thief (as A) adopts era 2 into era 3 at 4.
  run sInvalidCreate = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 10)))
    .then(hon(ROOT, pX("revokeEra", NOERA, 0)))
    .then(thief("A", 1, "T1", pGrant(0, "U", ENR, 1, 6)))
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 10)))
    .then(thief("A", 1, "", pX("adoptEra", 3, 2)))
  // The thief (as A, A lacks pool) gives U key T1 (era 1) and a pool era (era 2, invalid); U pools p under era 2
  // (invalid); era 2 expires by term; root grants A a full era 4; the thief adopts the pool into era 4.
  run sPrevWide = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1").exclude(Set(("pool", "t1"))), 3, 12)))
    .then(thief("A", 1, "T1", pGrant(0, "U", ENR, 1, 4)))
    .then(thief("A", 1, "T1", pGrant(0, "U", Set(("pool", "t1"), ("rule", "t1")), 1, 4)))
    .then(thief("U", 1, "n3", { ...pEnroll(2, "", "n3"), k: "pool" }))
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 12)))
    .then(tick)
    .then(thief("A", 1, "", pX("adoptFact", 4, 3)))
  // A dead key introduced again: root keys rotate r1 -> r2, the thief (as A) enrolls a node with the dead key r1, which
  // it holds.
  run sDeadKey = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 9)))
    .then(hon(ROOT, { ...P0, k: "rootKeys" }))
    .then(thief("A", 1, "r1", pEnroll(0, "", "r1")))
  // The thief (as A) enrolls a node with the root's live key r1, then root keys rotate r1 -> r2 (the chain rejects the
  // Enroll: r1 is in use).
  run sLiveKey = initSeed(SEED_ADOPT)
    .then(thief("A", 1, "r1", pEnroll(0, "", "r1")))
    .then(hon(ROOT, { ...P0, k: "rootKeys" }))
  // Root grants A (term 8); the thief (as root) extends A's era to 5 (op 1, rejected: not longer).
  run sShortExtend = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 8)))
    .then(thief(ROOT, 1, "", { ...pX("extend", NOERA, 0), d: 4 }))
  // The thief (as A) grants U wider caps than A holds (op 1, rejected: era 1 never exists), then (as root) revokes era 1
  // (op 2) and extends it (op 3), both rejected.
  run sMissing = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1").exclude(Set(("pool", "t1"))), 2, 6)))
    .then(thief("A", 1, "T1", pGrant(0, "U", Set(("pool", "t1")), 1, 4)))
    .then(thief(ROOT, 1, "", pX("revokeEra", NOERA, 1)))
    .then(thief(ROOT, 1, "", { ...pX("extend", NOERA, 1), d: 5 }))
  // A grants U era 1 and era 2 and revokes era 2 at 3; at 7, era 2 out of its window and so unchecked, the thief (as A)
  // extends it under "era 4", the reference of the Extend itself, which names no era (op 4, rejected).
  run sGhostEra = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 10)))
    .then(hon("A", pGrant(0, "U", ENR, 1, 8)))
    .then(hon("A", pGrant(0, "U", ENR, 1, 8)))
    .then(hon("A", pX("revokeEra", 0, 2)))
    .then(tick).then(tick).then(tick)
    .then(thief("A", 1, "", { ...pX("extend", 4, 2), d: 4 }))
  // A enrolls n1 (op 1), which keeps A's era checked after A's revocation; the thief (as A) revokes subject A under A's
  // era 0 (op 2, rejected: a RevokeSubject carries no era).
  run sEraRevokeSubj = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 8)))
    .then(hon("A", pEnroll(0, "", "n1")))
    .then(thief("A", 1, "", { ...P0, k: "revokeSubj", subj: "A", era: 0 }))
  // The thief (as root) rotates the root keys to T1 under A's era 0 (op 1, rejected: a control op carries no era).
  run sEraControl = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 8)))
    .then(thief(ROOT, 1, "T1", { ...P0, k: "rootKeys", era: 0 }))
  // A's era 0 (term 2) expires; root revokes subject A at 3 (op 1), which closes the expired era too, as the chain does.
  run sSubjExpired = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 2, 2)))
    .then(tick).then(tick)
    .then(hon(ROOT, { ...P0, k: "revokeSubj", subj: "A" }))
  // A grants U era 1, U enrolls n1 (op 2), A revokes U's era at 3 (op 3) and enrolls n2 at 4 (op 4): U's node is an orphan
  // in the window, so the snapshot carries A's Revoke, a Revoke of the key A1 signed before A1's op 4.
  run sRevokeReorder = init
    .then(hon(ROOT, pGrant(NOERA, "A", admin("t1"), 3, 10)))
    .then(hon("A", pGrant(0, "U", ENR, 1, 9)))
    .then(hon("U", pEnroll(1, "", "n1")))
    .then(hon("A", pX("revokeEra", 0, 1)))
    .then(hon("A", pEnroll(0, "", "n2")))
}

module cleank {
  import snapshot(MUTANTS = Set()).*
  // S3: honest snapshots are accepted, from a quorum and from one anchor.
  run seedNetTest = initSeed(SEED_NET).expect(seededValid and invLive and flows(honest, t) == Set())
  run seedAdoptTest = initSeed(SEED_ADOPT).expect(seededValid and invLive)
  run seedAdopt2Test = initSeed(SEED_ADOPT2).expect(seededValid and invLive and er(honest, 0).closedAt == 3)
  run seedFiatTest = initSeed(SEED_FIAT).expect(foldp(natSeq(t))._2.length() == 3 and invLive)
  run seedFiatChainTest = initSeed(SEED_FIATCHAIN).expect(foldp(natSeq(t))._2.length() == 4 and invLive)
  run seedCreateTest = initSeed(SEED_CREATE).expect(foldp(natSeq(t))._2.length() == 3 and invLive)
  run seedMidTest = initSeed(SEED_MID).expect(foldp(natSeq(t))._2.length() == 4 and invLive)
  run seedWideTest = initSeed(SEED_WIDE).expect(foldp(natSeq(t))._2.length() == 3 and t == 7 and invLive)
  run seedMidRejectedTest = initSeed(SEED_MID).then(deliverX(true, fg("force", 3, 0, ""), fg("force", 5, 0, ""), NOF)).fail()
  run seedWideRejectedTest = initSeed(SEED_WIDE).then(deliverX(true, fg("force", 2, 0, ""), fg("force", 3, 0, ""), fg("force", 5, 0, ""))).fail()
  run seedFiatRejectedTest = initSeed(SEED_FIAT).then(deliverX(true, fg("force", 3, 0, ""), fg("close", 1, 3, ""), NOF)).fail()
  run seedPoolTest = initSeed(SEED_POOL).expect(seededValid and invLive and flows(honest, t) == Set((1, 2)))
  run honestTest = sNet.then(deliverAll(true, NOF, NOF)).expect(acc.on and acc.sn.st == honest and flows(acc.sn.st, t).size() == 2 and inv)
  run honestOneAnchorTest = sRevoked.then(deliverAll(false, NOF, NOF)).expect(acc.on and flows(acc.sn.st, t) == Set() and inv)
  run honestAdoptTest = sAdopt.then(deliverAll(true, NOF, NOF)).expect(acc.on and er(acc.sn.st, 2).issuer == 1 and inv)
  run honestRootKeysTest = sRootRotated.then(deliverAll(true, NOF, NOF)).expect(acc.on and acc.sn.st.root == "r2" and inv)
  run honestRegenTest = sOldChain.then(deliverAll(true, NOF, NOF)).expect(acc.on and acc.sn.st.chain == 2 and inv)
  run honestExtendTest = sExtended.then(deliverAll(true, NOF, NOF)).expect(acc.on and er(acc.sn.st, 1).term == 7 and inv)
  run honestPoolTest = sPool.then(deliverAll(true, NOF, NOF)).expect(acc.on and flows(acc.sn.st, t) == Set((1, 2)) and inv)
  // Concession: a quorum hides A's Revoke (op 5) — a fork; accepted.
  run hiddenRevokeTest = sRevoked.then(hidden(ALL - 32, NOF)).expect(acc.on and flows(acc.sn.st, t).size() == 2 and inv)
  // Under an honest quorum the same snapshot fails the AppHash.
  run hiddenRevokeOneAnchorTest = sRevoked.then(deliver(false, ALL - 32, 0, NOF, NOF)).fail()
  // Rejected forgeries.
  run fakeGrantTest = sNet.then(deliverAll(true, fg("fake", 0, 0, "grant"), NOF)).fail()
  run extendNoOpTest = sNet.then(deliverAll(true, fg("term", 1, 0, ""), NOF)).fail()
  run dropExtendTest = sExtended.then(deliverAll(true, fg("drop", 2, 0, ""), NOF)).fail()
  run capsNoOpTest = sNet.then(deliverAll(true, fg("caps", 0, 0, ""), NOF)).fail()
  run limNoOpTest = sNet.then(deliverAll(true, fg("lim", 0, 0, ""), NOF)).fail()
  run issuerNoOpTest = sAdoptPre.then(deliverAll(true, fg("issuer", 2, 1, ""), NOF)).fail()
  run basisNoOpTest = sNet.then(deliverAll(true, fg("basis", 2, 0, ""), NOF)).fail()
  run keyNoOpTest = sNet.then(deliverAll(true, fg("key", 0, 0, "U"), NOF)).fail()
  run rootKeyNoOpTest = sNet.then(deliverAll(true, fg("key", 0, 0, ROOT), NOF)).fail()
  run adoptNotOrphanTest = sAdopt.then(deliver(true, ALL - 8 - 16, 0, fg("force", 4, 0, ""), NOF)).fail()
  run adoptNotOrphanUncloseTest = sAdopt.then(deliverAll(true, fg("unclose", 0, 0, ""), NOF)).fail()
  run adoptOutOfWindowTest = sAdoptLate.then(deliverAll(true, fg("force", 4, 0, ""), NOF)).fail()
  run hiddenRetireLimitTest = sRetired.then(deliverAll(true, fg("ungo", 1, 0, ""), NOF)).fail()
  run oldRootKeyTest = sRootRotated.then(deliverAll(true, fg("force", 1, 0, ""), NOF)).fail()
  run oldChainTest = sOldChain.then(deliverAll(true, fg("force", 1, 0, ""), NOF)).fail()
  run personalTest = sPersonal.then(deliverAll(true, fg("force", 4, 0, ""), NOF)).fail()
  run cosigTest = sCosig.then(deliverAll(true, fg("force", 1, 0, ""), NOF)).fail()
  run wideCapsTest = sWide.then(deliverAll(true, fg("force", 1, 0, ""), NOF)).fail()
  run deadEraTest = sDead.then(deliverAll(true, fg("force", 2, 0, ""), NOF)).fail()
  run termNowTest = sTermNow.then(deliverAll(true, fg("force", 1, 0, ""), fg("force", 2, 0, ""))).fail()
  run chainTest = sChain.then(deliverAll(true, fg("force", 4, 0, ""), NOF)).fail()
  run deadExtendTest = sDeadExtend.then(deliverAll(true, fg("force", 4, 0, ""), NOF)).fail()
  run fakeAllowTest = sNet.then(deliverAll(true, fg("fake", 0, 0, "allow"), NOF)).fail()
  run honestChainTest = sChain.then(deliverAll(true, NOF, NOF)).expect(acc.on and inv)
  run honestDeadExtendTest = sDeadExtend.then(deliverAll(true, NOF, NOF)).expect(acc.on and inv)
  run extendOtherTest = sExtendOther.then(deliverAll(true, fg("force", 2, 0, ""), NOF)).fail()
  run foreignEraTest = sForeign.then(deliverAll(true, fg("force", 2, 0, ""), NOF)).fail()
  run areaTest = sArea.then(deliverAll(true, fg("force", 1, 0, ""), NOF)).fail()
  run dupKeyTest = sDupKey.then(deliverAll(true, fg("force", 2, 0, ""), NOF)).fail()
  run outOfWindowTest = sNet.then(deliverAll(true, fg("time", 4, -1, ""), NOF)).fail()
  run fakeAnchorSetTest = sNet.then(deliverAll(true, fg("fake", 0, 0, "anchorSet"), NOF)).fail()
  run anchorsNoOpTest = sNet.then(deliverAll(true, fg("fake", 0, 0, "anchorSet"), fg("drop", 9, 0, ""))).fail()
  run fakeRootKeysTest = sNet.then(deliverAll(true, fg("fake", 0, 0, "rootKeys"), NOF)).fail()
  // Adopt: the death of the previous basis's chain must be proven by a carried Revoke or a carried term.
  run fiatPrevTest = sFiat.then(deliverAll(true, fg("force", 3, 0, ""), fg("close", 1, 3, ""))).fail()
  run fiatChainTest = sFiatChain.then(deliverAll(true, fg("force", 4, 0, ""), fg("close", 1, 4, ""))).fail()
  run fiatLateCloseTest = sFiat.then(deliverAll(true, fg("force", 3, 0, ""), fg("close", 1, 4, ""))).fail()
  run fiatTimeShiftTest = sAdoptLate.then(deliverAll(true, fg("force", 4, 0, ""), fg("close", 0, 6, ""))).fail()
  run fiatTimeShiftSubjTest = sAdoptLateSubj.then(deliverAll(true, fg("force", 4, 0, ""), fg("close", 0, 6, ""))).fail()
  run lateAdoptNoRevokeTest = sAdoptLate.then(deliverAll(true, fg("force", 4, 0, ""), NOF)).fail()
  run missingGrantTest = sFiat2.then(deliverAll(true, fg("force", 4, 0, ""), fg("erase", 1, 3, ""))).fail()
  run missingGrantDoubleTest = sDoubleAdopt.then(deliver3(fg("force", 4, 0, ""), fg("force", 5, 0, ""), fg("erase", 0, 5, ""))).fail()
  run thiefRevokeTest = sThiefRevoke.then(deliverAll(true, fg("force", 3, 0, ""), fg("force", 4, 0, ""))).fail()
  run dropRevokeTest = sAdopt.then(deliverAll(true, fg("drop", 3, 0, ""), NOF)).fail()
  run prevExtendedHonestTest = sPrevExtended.then(deliverAll(true, NOF, NOF)).expect(acc.on and er(acc.sn.st, 3).issuer == 2 and inv)
  run prevExtendDroppedTest = sPrevExtended.then(deliverAll(true, fg("drop", 1, 0, ""), NOF)).fail()
  run honestAdoptSubjTest = sAdoptPre.then(hon(ROOT, { ...P0, k: "revokeSubj", subj: "B" })).then(deliverAll(true, NOF, NOF)).expect(acc.on and inv)
  // A former root key (r1 after RootKeys) introduced again with its own signature: refused.
  run deadKeyTest = sDeadKey.then(deliverAll(true, fg("force", 2, 0, ""), NOF)).fail()
  run adoptSubjHonestTest = sAdoptSubj.then(deliverAll(true, NOF, NOF)).expect(acc.on and er(acc.sn.st, 2).issuer == 1 and inv)
  run subjUncloseTest = sAdoptSubj.then(deliverAll(true, fg("unclose", 0, 0, ""), NOF)).fail()
  run revokeBeforeGrantTest = sEarlyRevoke.then(deliverAll(true, fg("force", 1, 0, ""), fg("force", 4, 0, ""))).fail()
  run invalidCreateTest = sInvalidCreate.then(deliverAll(true, fg("force", 2, 0, ""), fg("force", 4, 0, ""))).fail()
  run midAdoptTest = sMidAdopt.then(deliverAll(true, fg("force", 3, 0, ""), fg("force", 5, 0, ""))).fail()
  run twoAdoptsHonestTest = sTwoAdopts.then(deliverAll(true, NOF, NOF)).expect(acc.on and er(acc.sn.st, 2).issuer == NOERA and inv)
  run twoAdoptsNoFirstRevokeTest = sTwoAdopts.then(deliverAll(true, fg("drop", 3, 0, ""), NOF)).fail()
  run prevWideTest = sPrevWide.then(deliver3(fg("force", 2, 0, ""), fg("force", 3, 0, ""), fg("force", 5, 0, ""))).fail()
  run liveKeyReusedTest = sLiveKey.then(deliverAll(true, fg("force", 3, 0, ""), NOF)).fail()
  run liveKeyRunsTest = sLiveKey.expect(signed.length() == 5 and foldp(natSeq(t))._2.length() == 4 and honest.root == "r2")
  run dupKeyGoneTest = sDupKeyGone.then(deliverAll(true, fg("force", 3, 0, ""), NOF)).fail()
  run dupKeyGoneRunsTest = sDupKeyGone.expect(signed.length() == 4 and foldp(natSeq(t))._2.length() == 3)
  run narrowCarryTest = sDeadOld.then(deliverAll(true, NOF, NOF)).expect(acc.on and acc.sn.ops.length() == 2 and inv)
  // A subject outside the checked records keeps the key its first Grant binds to its name: the Grant is carried.
  run introKeyTest = sDeadOld.then(deliverAll(true, fg("key", 0, 0, "U"), NOF)).fail()
  run introDropTest = sDeadOld.then(deliverAll(true, fg("key", 0, 0, "U"), fg("drop", 1, 0, ""))).fail()
  // The snapshot at 3 (U's era an orphan, no Adopt yet) carries Revoke of A's era; the one at 5 builds from it.
  run incrementalTest = sIncr.expect(t == 5 and er(honest, 1).issuer == 3 and incremental(3, 5) and invIncremental
    and build(ALL, 0, 3).ops.select(q => q._1.k == "revokeEra").length() == 1)
  run incrementalHonestTest = sIncr.then(deliverAll(true, NOF, NOF)).expect(acc.on and inv)
  run replayTest = sNet.then(deliverAll(true, fg("force", 4, 1, ""), NOF)).fail()
  run forgedOneAnchorTest = sNet.then(deliverAll(false, fg("term", 1, 0, ""), NOF)).fail()
  // Every scenario behind a .fail() test runs, so those tests fail at the client, not in the history.
  run deadRunsTest = sDead.expect(signed.length() == 3)
  run cosigRunsTest = sCosig.expect(signed.length() == 2)
  run wideRunsTest = sWide.expect(signed.length() == 2)
  run areaRunsTest = sArea.expect(signed.length() == 2)
  run foreignRunsTest = sForeign.expect(signed.length() == 3)
  run extendOtherRunsTest = sExtendOther.expect(signed.length() == 3)
  run dupKeyRunsTest = sDupKey.expect(signed.length() == 3)
  run personalRunsTest = sPersonal.expect(signed.length() == 5)
  run termNowRunsTest = sTermNow.expect(signed.length() == 3)
  run retiredRunsTest = sRetired.expect(signed.length() == 4)
  run adoptLateRunsTest = sAdoptLate.expect(signed.length() == 5)
  run chainRunsTest = sChain.expect(signed.length() == 6)
  run deadExtendRunsTest = sDeadExtend.expect(signed.length() == 6)
  run fiatRunsTest = sFiat.expect(signed.length() == 4 and foldp(natSeq(t))._2.length() == 3)
  run fiatChainRunsTest = sFiatChain.expect(signed.length() == 5 and foldp(natSeq(t))._2.length() == 4)
  run fiat2RunsTest = sFiat2.expect(signed.length() == 5 and foldp(natSeq(t))._2.length() == 4)
  run thiefRevokeRunsTest = sThiefRevoke.expect(signed.length() == 5 and foldp(natSeq(t))._2.length() == 3)
  run adoptLateSubjRunsTest = sAdoptLateSubj.expect(signed.length() == 5 and foldp(natSeq(t))._2.length() == 4 and sb(honest, "A").revokedAt == 3)
  run prevExtendedRunsTest = sPrevExtended.expect(signed.length() == 6 and t == 7 and er(honest, 3).issuer == 2 and er(honest, 0).term == 6)
  run deadKeyRunsTest = sDeadKey.expect(signed.length() == 3 and foldp(natSeq(t))._2.length() == 2)
  run adoptSubjRunsTest = sAdoptSubj.expect(signed.length() == 5 and foldp(natSeq(t))._2.length() == 5 and er(honest, 0).closedAt == 3)
  run earlyRevokeRunsTest = sEarlyRevoke.expect(signed.length() == 5 and foldp(natSeq(t))._2.length() == 3)
  run invalidCreateRunsTest = sInvalidCreate.expect(signed.length() == 5 and foldp(natSeq(t))._2.length() == 3 and not(isEra(honest, 2)))
  run doubleAdoptRunsTest = sDoubleAdopt.expect(signed.length() == 6 and foldp(natSeq(t))._2.length() == 4)
  run midAdoptRunsTest = sMidAdopt.expect(signed.length() == 6 and foldp(natSeq(t))._2.length() == 4)
  run twoAdoptsRunsTest = sTwoAdopts.expect(signed.length() == 6 and foldp(natSeq(t))._2.length() == 6 and er(honest, 2).issuer == NOERA)
  run prevWideRunsTest = sPrevWide.expect(signed.length() == 6 and t == 7 and foldp(natSeq(t))._2.length() == 3 and sb(honest, "U").key == "T1")
  run poolRetractedRunsTest = sPoolRetracted.expect(signed.length() == 5)
  run shortExtendRunsTest = sShortExtend.expect(signed.length() == 2 and foldp(natSeq(t))._2.length() == 1 and er(honest, 0).term == 8)
  // A carried Extend that does not lengthen the term is refused, though it changes no field.
  run shortExtendTest = sShortExtend.then(deliverAll(true, fg("force", 1, 0, ""), NOF)).fail()
  run missingRunsTest = sMissing.expect(signed.length() == 4 and foldp(natSeq(t))._2.length() == 1 and not(isEra(honest, 1)))
  // A carried op that names a record the state lacks is refused, though it changes no field.
  run missingRevokeTest = sMissing.then(deliverAll(true, fg("force", 2, 0, ""), NOF)).fail()
  run missingExtendTest = sMissing.then(deliverAll(true, fg("force", 3, 0, ""), NOF)).fail()
  run missingNoneTest = sMissing.then(deliverAll(true, NOF, NOF)).expect(acc.on and inv)
  run ghostEraRunsTest = sGhostEra.expect(signed.length() == 5 and foldp(natSeq(t))._2.length() == 4 and t == 8)
  // A carried op under an era the state lacks is refused, though the record it names is not checked.
  run ghostEraTest = sGhostEra.then(deliverAll(true, fg("force", 4, 0, ""), NOF)).fail()
  run ghostEraNoneTest = sGhostEra.then(deliverAll(true, NOF, NOF)).expect(acc.on and inv)
  run eraRevokeSubjRunsTest = sEraRevokeSubj.expect(signed.length() == 3 and foldp(natSeq(t))._2.length() == 2 and invLive)
  // A RevokeSubject or a control op that carries an era is refused, as the chain refuses it.
  run eraRevokeSubjTest = sEraRevokeSubj.then(deliverAll(true, fg("force", 2, 0, ""), NOF)).fail()
  run eraControlRunsTest = sEraControl.expect(signed.length() == 2 and foldp(natSeq(t))._2.length() == 1 and honest.root == "r1" and invLive)
  run eraControlTest = sEraControl.then(deliverAll(true, fg("force", 1, 0, ""), NOF)).fail()
  // A RevokeSubject closes the subject's expired eras too, as the chain does.
  run subjExpiredTest = sSubjExpired.expect(signed.length() == 2 and foldp(natSeq(t))._2.length() == 2
    and er(honest, 0).closedAt == 3 and sb(honest, "A").revokedAt == 3)
  run subjExpiredHonestTest = sSubjExpired.then(deliverAll(false, NOF, NOF)).expect(acc.on and inv)
  // A Revoke has no Counter: carried after a later op of its key it is accepted, carried twice it is refused.
  run revokeReorderRunsTest = sRevokeReorder.expect(signed.length() == 5 and foldp(natSeq(t))._2.length() == 5
    and build(ALL, 0, t).ops.select(q => q._1.k == "revokeEra").length() == 1)
  run revokeReorderTest = sRevokeReorder.then(deliverAll(true, fg("time", 3, 1, ""), NOF))
    .expect(acc.on and acc.sn.ops.foldl(List(), (z, q) => z.append(q._1.id)) == [0, 1, 2, 4, 3] and inv)
  run revokeTwiceTest = sRevokeReorder.then(deliverAll(true, fg("force", 3, 0, ""), NOF)).fail()
  // Members: an honest anchor's proofs; withheld rule only removes flows; stale and old-root proofs are rejected; the view
  // is dropped after TTL; a quorum's view is checked like a snapshot.
  run memberTest = sPool.then(member(false, 0, 0, NOF, 4, 4, 1, -1)).expect(mem.on and flowsFrom(restrict(mem.sn.st, mem.view), mem.at, 1) == Set((1, 2)) and inv)
  run memberWithheldTest = sPool.then(member(false, 0, 0, NOF, 4, 4, 1, 3)).expect(mem.on and flowsFrom(restrict(mem.sn.st, mem.view), mem.at, 1) == Set() and inv)
  run memberStaleTest = sPoolRetracted.then(member(false, 0, 0, NOF, 4, 5, 1, -1)).fail()
  run memberOldRootTest = sPoolRetracted.then(member(false, 0, 0, NOF, 4, 4, 1, -1)).fail()
  run memberTTLTest = sPool.then(member(false, 0, 0, NOF, 4, 4, 1, -1)).then(tick).then(tick).expect(not(mem.on) and inv)
  run memberQuorumTest = sPool.then(member(true, ALL, 0, NOF, 0, 0, 1, -1)).expect(mem.on and inv)
  run memberQuorumHiddenTest = sPoolRetracted.then(member(true, ALL - 16, 0, NOF, 0, 0, 1, -1)).expect(mem.on and flowsFrom(restrict(mem.sn.st, mem.view), mem.at, 1) == Set((1, 2)) and inv)
  run memberQuorumForgedTest = sPool.then(member(true, ALL, 0, fg("term", 0, 0, ""), 0, 0, 1, -1)).fail()
}
module mNoSig {
  import snapshot(MUTANTS = Set("noSig")).*
  run caughtTest = sNet.then(deliverAll(true, fg("fake", 0, 0, "allow"), NOF)).expect(not(inv))
  run indepTest = sNet.then(deliverAll(true, fg("fake", 0, 0, "allow"), NOF)).expect(not(invIndep))
}
module mNoCosig {
  import snapshot(MUTANTS = Set("noCosig")).*
  run caughtTest = sCosig.then(deliverAll(true, fg("force", 1, 0, ""), NOF)).expect(not(inv))
  run indepTest = sCosig.then(deliverAll(true, fg("force", 1, 0, ""), NOF)).expect(not(invIndep))
}
module mNoCreateOp {
  import snapshot(MUTANTS = Set("noCreateOp")).*
  run caughtTest = sNet.then(deliverAll(true, fg("caps", 0, 0, ""), NOF)).expect(not(inv))
  run indepTest = sNet.then(deliverAll(true, fg("caps", 0, 0, ""), NOF)).expect(not(invIndep))
}
module mNoExtendOp {
  import snapshot(MUTANTS = Set("noExtendOp")).*
  run caughtTest = sNet.then(deliverAll(true, fg("term", 1, 0, ""), NOF)).expect(not(inv))
  run indepTest = sNet.then(deliverAll(true, fg("term", 1, 0, ""), NOF)).expect(not(invIndep))
}
module mNoAdoptOp {
  import snapshot(MUTANTS = Set("noAdoptOp")).*
  run caughtTest = sAdoptPre.then(deliverAll(true, fg("issuer", 2, 1, ""), NOF)).expect(not(inv))
  run indepTest = sAdoptPre.then(deliverAll(true, fg("issuer", 2, 1, ""), NOF)).expect(not(invIndep))
}
module mNoKeyOp {
  import snapshot(MUTANTS = Set("noKeyOp")).*
  run caughtTest = sNet.then(deliverAll(true, fg("key", 0, 0, ROOT), NOF)).expect(not(inv))
  run indepTest = sNet.then(deliverAll(true, fg("key", 0, 0, ROOT), NOF)).expect(not(invIndep))
}
module mNoCaps {
  import snapshot(MUTANTS = Set("noCaps")).*
  run caughtTest = sWide.then(deliverAll(true, fg("force", 1, 0, ""), NOF)).expect(not(inv))
  run indepTest = sWide.then(deliverAll(true, fg("force", 1, 0, ""), NOF)).expect(not(invIndep))
}
module mNoArea {
  import snapshot(MUTANTS = Set("noArea")).*
  run caughtTest = sArea.then(deliverAll(true, fg("force", 1, 0, ""), NOF)).expect(not(inv))
  run indepTest = sArea.then(deliverAll(true, fg("force", 1, 0, ""), NOF)).expect(not(invIndep))
}
module mPersonalAny {
  import snapshot(MUTANTS = Set("personalAny")).*
  run caughtTest = sPersonal.then(deliverAll(true, fg("force", 4, 0, ""), NOF)).expect(not(inv))
  run indepTest = sPersonal.then(deliverAll(true, fg("force", 4, 0, ""), NOF)).expect(not(invIndep))
}
module mForeignEra {
  import snapshot(MUTANTS = Set("foreignEra")).*
  run caughtTest = sForeign.then(deliverAll(true, fg("force", 2, 0, ""), NOF)).expect(not(inv))
  run indepTest = sForeign.then(deliverAll(true, fg("force", 2, 0, ""), NOF)).expect(not(invIndep))
}
module mNoRight {
  import snapshot(MUTANTS = Set("noRight")).*
  run caughtTest = sExtendOther.then(deliverAll(true, fg("force", 2, 0, ""), NOF)).expect(not(inv))
  run indepTest = sExtendOther.then(deliverAll(true, fg("force", 2, 0, ""), NOF)).expect(not(invIndep))
}
module mDeadAtOp {
  import snapshot(MUTANTS = Set("deadAtOp")).*
  run caughtTest = sDeadExtend.then(deliverAll(true, fg("force", 4, 0, ""), NOF)).expect(not(inv))
  run indepTest = sDeadExtend.then(deliverAll(true, fg("force", 4, 0, ""), NOF)).expect(not(invIndep))
}
module mNoChain {
  import snapshot(MUTANTS = Set("noChain")).*
  run caughtTest = sChain.then(deliverAll(true, fg("force", 4, 0, ""), NOF)).expect(not(inv))
  run indepTest = sChain.then(deliverAll(true, fg("force", 4, 0, ""), NOF)).expect(not(invIndep))
}
module mTermNow {
  import snapshot(MUTANTS = Set("termNow")).*
  run caughtTest = sTermNow.then(deliverAll(true, fg("force", 1, 0, ""), fg("force", 2, 0, ""))).expect(not(inv))
  run indepTest = sTermNow.then(deliverAll(true, fg("force", 1, 0, ""), fg("force", 2, 0, ""))).expect(not(invIndep))
}
module mAdoptNotOrphan {
  import snapshot(MUTANTS = Set("adoptNotOrphan")).*
  run caughtTest = sAdopt.then(deliver(true, ALL - 8 - 16, 0, fg("force", 4, 0, ""), NOF)).expect(not(inv))
  run indepTest = sAdopt.then(deliver(true, ALL - 8 - 16, 0, fg("force", 4, 0, ""), NOF)).expect(not(invIndep))
}
module mAdoptNoWindow {
  import snapshot(MUTANTS = Set("adoptNoWindow")).*
  run caughtTest = sAdoptLate.then(deliverAll(true, fg("force", 4, 0, ""), NOF)).expect(not(inv))
  run indepTest = sAdoptLate.then(deliverAll(true, fg("force", 4, 0, ""), NOF)).expect(not(invIndep))
}
module mRootAnyKey {
  import snapshot(MUTANTS = Set("rootAnyKey")).*
  run caughtTest = sRootRotated.then(deliverAll(true, fg("force", 1, 0, ""), NOF)).expect(not(inv))
  run indepTest = sRootRotated.then(deliverAll(true, fg("force", 1, 0, ""), NOF)).expect(not(invIndep))
}
module mNoControlSig {
  import snapshot(MUTANTS = Set("noControlSig")).*
  run caughtTest = sNet.then(deliverAll(true, fg("fake", 0, 0, "rootKeys"), NOF)).expect(not(inv))
  run indepTest = sNet.then(deliverAll(true, fg("fake", 0, 0, "rootKeys"), NOF)).expect(not(invIndep))
}
module mNoAnchorSetOp {
  import snapshot(MUTANTS = Set("noAnchorSetOp")).*
  run caughtTest = sNet.then(deliverAll(true, fg("fake", 0, 0, "anchorSet"), fg("drop", 9, 0, ""))).expect(not(inv))
  run indepTest = sNet.then(deliverAll(true, fg("fake", 0, 0, "anchorSet"), fg("drop", 9, 0, ""))).expect(not(invIndep))
}
module mAnyChainID {
  import snapshot(MUTANTS = Set("anyChainID")).*
  run caughtTest = sOldChain.then(deliverAll(true, fg("force", 1, 0, ""), NOF)).expect(not(inv))
  run indepTest = sOldChain.then(deliverAll(true, fg("force", 1, 0, ""), NOF)).expect(not(invIndep))
}
module mNoInclWindow {
  import snapshot(MUTANTS = Set("noInclWindow")).*
  run caughtTest = sNet.then(deliverAll(true, fg("time", 4, -1, ""), NOF)).expect(not(inv))
  run indepTest = sNet.then(deliverAll(true, fg("time", 4, -1, ""), NOF)).expect(not(invIndep))
}
module mNoLimitNow {
  import snapshot(MUTANTS = Set("noLimitNow")).*
  run caughtTest = sRetired.then(deliverAll(true, fg("ungo", 1, 0, ""), NOF)).expect(not(inv))
  run indepTest = sRetired.then(deliverAll(true, fg("ungo", 1, 0, ""), NOF)).expect(not(invIndep))
}
module mNoUnique {
  import snapshot(MUTANTS = Set("noUnique")).*
  run caughtTest = sDupKeyGone.then(deliverAll(true, fg("force", 3, 0, ""), NOF)).expect(not(inv))
  run indepTest = sDupKeyGone.then(deliverAll(true, fg("force", 3, 0, ""), NOF)).expect(not(invIndep))
}
module mNoAppHash {
  import snapshot(MUTANTS = Set("noAppHash")).*
  run caughtTest = sRevoked.then(deliver(false, ALL - 32, 0, NOF, NOF)).expect(not(inv))
  run indepTest = sRevoked.then(deliver(false, ALL - 32, 0, NOF, NOF)).expect(not(invIndep))
}
module mScopedUnproven {
  import snapshot(MUTANTS = Set("scopedUnproven")).*
  run caughtTest = sPoolRetracted.then(member(false, 0, 0, NOF, 4, 5, 1, -1)).expect(not(inv))
  run indepTest = sPoolRetracted.then(member(false, 0, 0, NOF, 4, 5, 1, -1)).expect(not(invIndep))
}
module mScopedOldRoot {
  import snapshot(MUTANTS = Set("scopedOldRoot")).*
  run caughtTest = sPoolRetracted.then(member(false, 0, 0, NOF, 4, 4, 1, -1)).expect(not(inv))
  run indepTest = sPoolRetracted.then(member(false, 0, 0, NOF, 4, 4, 1, -1)).expect(not(invIndep))
}
module mScopedNoTTL {
  import snapshot(MUTANTS = Set("scopedNoTTL")).*
  run caughtTest = sPool.then(member(false, 0, 0, NOF, 4, 4, 1, -1)).then(tick).then(tick).expect(not(inv))
  run indepTest = sPool.then(member(false, 0, 0, NOF, 4, 4, 1, -1)).then(tick).then(tick).expect(not(invIndep))
}
module mRootKeysNow {
  import snapshot(MUTANTS = Set("rootKeysNow")).*
  run caughtTest = sRootRotated.then(deliverAll(true, NOF, NOF)).fail()
}
module mNoCounter {
  import snapshot(MUTANTS = Set("noCounter")).*
  run caughtTest = sRootRotated.then(hon(ROOT, { ...P0, k: "anchorSet" })).then(deliverAll(true, fg("force", 2, 1, ""), NOF)).expect(not(inv))
  run indepTest = sRootRotated.then(hon(ROOT, { ...P0, k: "anchorSet" })).then(deliverAll(true, fg("force", 2, 1, ""), NOF)).expect(not(invIndep))
}
module mFiatPrev {
  import snapshot(MUTANTS = Set("fiatPrev")).*
  run caughtTest = sFiat.then(deliverAll(true, fg("force", 3, 0, ""), fg("close", 1, 3, ""))).expect(not(inv))
  run indepTest = sFiat.then(deliverAll(true, fg("force", 3, 0, ""), fg("close", 1, 3, ""))).expect(not(invIndep))
}
module mFiatChain {
  import snapshot(MUTANTS = Set("fiatChain")).*
  run caughtTest = sFiatChain.then(deliverAll(true, fg("force", 4, 0, ""), fg("close", 1, 4, ""))).expect(not(inv))
  run indepTest = sFiatChain.then(deliverAll(true, fg("force", 4, 0, ""), fg("close", 1, 4, ""))).expect(not(invIndep))
}
module mNoRevokeRight {
  import snapshot(MUTANTS = Set("noRevokeRight")).*
  run caughtTest = sThiefRevoke.then(deliverAll(true, fg("force", 3, 0, ""), fg("force", 4, 0, ""))).expect(not(inv))
  run indepTest = sThiefRevoke.then(deliverAll(true, fg("force", 3, 0, ""), fg("force", 4, 0, ""))).expect(not(invIndep))
}
module mRevokeNotBinding {
  import snapshot(MUTANTS = Set("revokeNotBinding")).*
  run caughtTest = sAdopt.then(deliverAll(true, fg("unclose", 0, 0, ""), NOF)).expect(not(inv))
  run indepTest = sAdopt.then(deliverAll(true, fg("unclose", 0, 0, ""), NOF)).expect(not(invIndep))
}
module mNoCarryPrev {
  import snapshot(MUTANTS = Set("noCarryPrev")).*
  run caughtTest = sAdopt.expect(not(inv))
  run indepTest = sAdopt.expect(not(invLive))
  run honestAdoptRejectedTest = sAdopt.then(deliverAll(true, NOF, NOF)).fail()
  run twoAdoptsCaughtTest = sTwoAdopts.expect(not(invLive))
}
module mSubjNotBindingEras {
  import snapshot(MUTANTS = Set("subjNotBindingEras")).*
  run caughtTest = sAdoptSubj.then(deliverAll(true, fg("unclose", 0, 0, ""), NOF)).expect(not(inv))
  run indepTest = sAdoptSubj.then(deliverAll(true, fg("unclose", 0, 0, ""), NOF)).expect(not(invIndep))
}
module mNoCreateRights {
  import snapshot(MUTANTS = Set("noCreateRights")).*
  run caughtTest = sInvalidCreate.then(deliverAll(true, fg("force", 2, 0, ""), fg("force", 4, 0, ""))).expect(not(inv))
  run indepTest = sInvalidCreate.then(deliverAll(true, fg("force", 2, 0, ""), fg("force", 4, 0, ""))).expect(not(invIndep))
}
module mLastAdoptOnly {
  import snapshot(MUTANTS = Set("lastAdoptOnly")).*
  run caughtTest = sMidAdopt.then(deliverAll(true, fg("force", 3, 0, ""), fg("force", 5, 0, ""))).expect(not(inv))
  run indepTest = sMidAdopt.then(deliverAll(true, fg("force", 3, 0, ""), fg("force", 5, 0, ""))).expect(not(invIndep))
}
module mNoClosure {
  import snapshot(MUTANTS = Set("noClosure")).*
  run caughtTest = sPrevWide.then(deliver3(fg("force", 2, 0, ""), fg("force", 3, 0, ""), fg("force", 5, 0, ""))).expect(not(inv))
  run indepTest = sPrevWide.then(deliver3(fg("force", 2, 0, ""), fg("force", 3, 0, ""), fg("force", 5, 0, ""))).expect(not(invIndep))
}
module mKeyUniqueAtSnapshotOnly {
  import snapshot(MUTANTS = Set("keyUniqueAtSnapshotOnly")).*
  run caughtTest = sLiveKey.then(deliverAll(true, fg("force", 3, 0, ""), NOF)).expect(not(inv))
  run indepTest = sLiveKey.then(deliverAll(true, fg("force", 3, 0, ""), NOF)).expect(not(invIndep))
}
module mDeadRootKey {
  import snapshot(MUTANTS = Set("deadRootKey")).*
  run caughtTest = sDeadKey.then(deliverAll(true, fg("force", 2, 0, ""), NOF)).expect(acc.on and not(inv))
  run indepTest = sDeadKey.then(deliverAll(true, fg("force", 2, 0, ""), NOF)).expect(acc.on and not(invIndep))
}
module mNoOrphanProofs {
  import snapshot(MUTANTS = Set("noOrphanProofs")).*
  run caughtTest = sIncr.expect(not(incremental(3, 5)) and not(invIncremental))
  run stillLiveTest = sIncr.then(deliverAll(true, NOF, NOF)).expect(acc.on and inv)
}
// The next four are caught by invSigned alone: the op they let in grants nothing beyond a fork (it changes no field, only
// the term of a revoked era, or only narrows), so no independent invariant sees it; the chain refuses such an op, and the
// differential test holds the client to that.
module mExtendNoLonger {
  import snapshot(MUTANTS = Set("extendNoLonger")).*
  run caughtTest = sShortExtend.then(deliverAll(true, fg("force", 1, 0, ""), NOF)).expect(not(inv))
}
module mNoRecordRef {
  import snapshot(MUTANTS = Set("noRecordRef")).*
  run caughtTest = sMissing.then(deliverAll(true, fg("force", 3, 0, ""), NOF)).expect(not(inv))
  run revokeTest = sMissing.then(deliverAll(true, fg("force", 2, 0, ""), NOF)).expect(not(inv))
}
module mNoAuthorEraRef {
  import snapshot(MUTANTS = Set("noAuthorEraRef")).*
  run caughtTest = sGhostEra.then(deliverAll(true, fg("force", 4, 0, ""), NOF)).expect(not(inv))
}
// Caught by invSigned alone: the key it lets a subject without an era in force hold grants nothing in the model; in the
// code that binding names the subject's devices (its label), which the Go tests hold.
module mNoIntro {
  import snapshot(MUTANTS = Set("noIntro")).*
  run caughtTest = sDeadOld.then(deliverAll(true, fg("key", 0, 0, "U"), fg("drop", 1, 0, ""))).expect(not(inv))
}
module mRevokeSubjAnyEra {
  import snapshot(MUTANTS = Set("revokeSubjAnyEra")).*
  run caughtTest = sEraRevokeSubj.then(deliverAll(true, fg("force", 2, 0, ""), NOF)).expect(not(inv))
}
