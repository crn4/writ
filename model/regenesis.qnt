// Regenesis model: the old chain, one Regenesis record at height H, the new chain from H + 1,
// nodes that switch on their own or get a trusted header of the new chain from a human.
// Assumptions: the record is authentic (signed by the root threshold); the old chain may still
// grow after H, as when fewer than a third of the anchors have stopped; block contents are Revokes.
// Out of scope: the light client, the root ceremony, AppHash mismatches, re-signing after H.
// Heights only grow within one lineage, so the number check (own + 1) adds nothing here.
module regenesis {
  const MUTANTS: Set[str]
  def mut(x: str): bool = MUTANTS.contains(x)

  pure val NODES = Set("n1", "n2")
  pure val MAXH = 6

  type Record = { ok: bool, h: int, timeH: int }
  type Node = { chain: int, h: int, time: int, revs: Set[int], mono: bool }

  var t: int
  var oldTop: int
  var oldTime: int -> int
  var oldRevs: Set[int]
  var rec: Record
  var newTop: int
  var newTime: int -> int
  var newRevs: Set[int]
  var nodes: str -> Node

  def revsUpTo(h: int): Set[int] = oldRevs.filter(x => x <= h)
  def onNew(n: str): bool = nodes.get(n).chain == 1
  def newRevsUpTo(h: int): Set[int] = newRevs.filter(x => x <= h)

  action init = all {
    t' = 1, oldTop' = 1, oldTime' = Map(1 -> 1), oldRevs' = Set(),
    rec' = { ok: false, h: 0, timeH: 0 }, newTop' = 0, newTime' = Map(), newRevs' = Set(),
    nodes' = NODES.mapBy(_ => { chain: 0, h: 1, time: 1, revs: Set(), mono: true }),
  }

  action oldBlock(rev: bool): bool = all {
    oldTop < MAXH,
    t' = t + 1, oldTop' = oldTop + 1, oldTime' = oldTime.put(oldTop + 1, t + 1),
    oldRevs' = if (rev) oldRevs.union(Set(oldTop + 1)) else oldRevs,
    rec' = rec, newTop' = newTop, newTime' = newTime, newRevs' = newRevs, nodes' = nodes,
  }

  action regenesis(h: int, atH: bool): bool = all {
    not(rec.ok), 1 <= h, h <= oldTop,
    val g = if (mut("earlyGenesis")) oldTime.get(h) - 1 else if (atH) oldTime.get(h) else t + 1
    all {
      t' = t + 1, rec' = { ok: true, h: h, timeH: oldTime.get(h) },
      newTop' = h + 1, newTime' = Map(h + 1 -> g),
      oldTop' = oldTop, oldTime' = oldTime, oldRevs' = oldRevs, newRevs' = newRevs, nodes' = nodes,
    }
  }

  action newBlock(rev: bool): bool = all {
    rec.ok, newTop < rec.h + MAXH,
    t' = t + 1, newTop' = newTop + 1, newTime' = newTime.put(newTop + 1, t + 1),
    newRevs' = if (rev) newRevs.union(Set(newTop + 1)) else newRevs,
    oldTop' = oldTop, oldTime' = oldTime, oldRevs' = oldRevs, rec' = rec, nodes' = nodes,
  }

  action setNode(n: str, x: Node): bool = all {
    nodes' = nodes.set(n, x),
    t' = t, oldTop' = oldTop, oldTime' = oldTime, oldRevs' = oldRevs, rec' = rec, newTop' = newTop, newTime' = newTime,
    newRevs' = newRevs,
  }
  def moved(x: Node, h: int, time: int): Node = { ...x, h: h, time: time, mono: x.mono and time >= x.time }

  action applyOld(n: str): bool = {
    val x = nodes.get(n)
    all {
      x.chain == 0, x.h < oldTop,
      setNode(n, { ...moved(x, x.h + 1, oldTime.get(x.h + 1)), revs: x.revs.union(oldRevs.filter(r => r == x.h + 1)) }),
    }
  }

  action switchOn(n: str): bool = {
    val x = nodes.get(n)
    all {
      rec.ok, x.chain == 0, mut("switchPastH") or x.h <= rec.h,
      val caught = if (mut("noCatchUp")) x.revs else x.revs.union(revsUpTo(rec.h))
      setNode(n, { ...moved(x, rec.h, rec.timeH), chain: 1, revs: caught }),
    }
  }

  // The human hands over the new chain's head and its state; the old chain after H is void,
  // so time may go back relative to what the node applied there.
  action human(n: str): bool = {
    val x = nodes.get(n)
    all {
      rec.ok, x.chain == 0, x.h > rec.h,
      val revs = if (mut("humanKeepsRevs")) x.revs else revsUpTo(rec.h)
      setNode(n, { ...x, chain: 1, h: newTop, time: newTime.get(newTop), revs: revs.union(newRevsUpTo(newTop)) }),
    }
  }

  action applyNew(n: str): bool = {
    val x = nodes.get(n)
    all {
      x.chain == 1, x.h < newTop,
      val got = if (mut("skipsNewRevoke")) x.revs else x.revs.union(newRevs.filter(r => r == x.h + 1))
      setNode(n, { ...moved(x, x.h + 1, newTime.get(x.h + 1)), revs: got }),
    }
  }

  action step = any {
    nondet r = Set(true, false).oneOf() oldBlock(r),
    nondet h = 1.to(MAXH).oneOf() nondet atH = Set(true, false).oneOf() regenesis(h, atH),
    nondet r = Set(true, false).oneOf() newBlock(r),
    nondet n = NODES.oneOf() any { applyOld(n), switchOn(n), human(n), applyNew(n) },
  }

  val invState: bool = NODES.forall(n => onNew(n) implies
    nodes.get(n).revs == revsUpTo(rec.h).union(newRevsUpTo(nodes.get(n).h)))
  val invMonotone: bool = NODES.forall(n => nodes.get(n).mono)
  val inv: bool = invState and invMonotone

  run pChain = init.then(oldBlock(false)).then(oldBlock(true)).then(oldBlock(false))
  run pBehind = pChain.then(applyOld("n1")).then(regenesis(4, false)).then(newBlock(true)).then(newBlock(true))
  run pAhead = pChain.then(applyOld("n1")).then(applyOld("n1")).then(applyOld("n1")).then(regenesis(2, false)).then(newBlock(true))
}

module cleanr {
  import regenesis(MUTANTS = Set()).*
  run behindSwitchesTest = pBehind.then(switchOn("n1")).then(applyNew("n1")).then(applyNew("n1"))
    .expect(onNew("n1") and nodes.get("n1").h == 6 and inv)
  run aheadNeedsHumanTest = pAhead.then(switchOn("n1")).fail()
  run humanTest = pAhead.then(human("n1")).expect(onNew("n1") and inv)
  run bothTest = pBehind.then(switchOn("n1")).then(switchOn("n2")).then(applyNew("n2")).expect(inv)
  run genesisAtHTest = pChain.then(regenesis(4, true)).then(switchOn("n1")).then(applyNew("n1")).expect(inv)
  run sameStateTest = pBehind.then(switchOn("n1")).then(switchOn("n2")).then(applyNew("n1")).then(applyNew("n2"))
    .then(applyNew("n1")).then(applyNew("n2")).expect(inv and nodes.get("n1").revs.size() == 2)
}
module mSkipsNewRevoke {
  import regenesis(MUTANTS = Set("skipsNewRevoke")).*
  run caughtTest = pBehind.then(switchOn("n1")).then(applyNew("n1")).then(applyNew("n1")).expect(not(inv))
}
module mSwitchPastH {
  import regenesis(MUTANTS = Set("switchPastH")).*
  run caughtTest = pAhead.then(switchOn("n1")).expect(not(inv))
}
module mNoCatchUp {
  import regenesis(MUTANTS = Set("noCatchUp")).*
  run caughtTest = pBehind.then(switchOn("n1")).expect(not(inv))
}
module mEarlyGenesis {
  import regenesis(MUTANTS = Set("earlyGenesis")).*
  run caughtTest = pBehind.then(switchOn("n1")).then(applyNew("n1")).expect(not(inv))
}
module mHumanKeepsRevs {
  import regenesis(MUTANTS = Set("humanKeepsRevs")).*
  run caughtTest = pAhead.then(human("n1")).expect(not(inv))
}
