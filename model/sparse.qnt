// Sparse replay model (5.6c): the client applies only the blocks an anchor delivers, checks each delivered header
// against its own state, and moves to a light-verified top only through the AppHash and emptiness checks.
// Assumptions: the light client is honest (a verified top is the real block); an anchor may omit blocks and may
// forge blocks only under the keys of a compromised anchor set (a set retired longer than the trust period ago);
// COMPROMISED must be downward closed (a set retired before a compromised one is beyond the trust period too);
// a node whose next block is signed by a compromised set (its own time is older than the trust period, since that set
// was in force at its height) catches up into a separate file.
// Abstractions: block time = height; the state is the set of effective blocks (height, whether it changed the anchor
// set); AppHash(k) = the state after k - 1; the validator set of height k = the anchor set after max(k - 2, 0).
// Out of scope: op validity (fold), Included, Regenesis bases, freshness rounds (a verified header of a round is a top).
module sparse {
  const MUTANTS: Set[str]
  const COMPROMISED: Set[int]
  def mut(x: str): bool = MUTANTS.contains(x)

  pure val MAXH = 6

  type Block = { eff: bool, anch: bool }
  type Entry = { h: int, anch: bool }
  type Ledger = { h: int, time: int, state: Set[Entry], back: bool }
  type Stage = { on: bool, l: Ledger }

  var top: int
  var blocks: int -> Block
  var target: int
  var client: Ledger
  var stage: Stage

  def honest(m: int): Set[Entry] = 1.to(m).filter(b => blocks.get(b).eff).map(b => { h: b, anch: blocks.get(b).anch })
  def epochOf(s: Set[Entry], m: int): int = s.filter(r => r.anch and r.h <= m).size()
  def epochAfter(m: int): int = epochOf(honest(top), m)
  def setFor(k: int): int = epochAfter(if (k - 2 > 0) k - 2 else 0)
  def derived(l: Ledger, k: int): int = {
    val from = if (mut("setOffset")) k - 1 else k - 2
    epochOf(l.state, if (from > 0) from else 0)
  }
  def appHash(k: int): Set[Entry] = honest(k - 1)
  val cur: Ledger = if (stage.on) stage.l else client

  action init = all {
    top' = 0, blocks' = Map(), target' = 0,
    client' = { h: 0, time: 0, state: Set(), back: false }, stage' = { on: false, l: { h: 0, time: 0, state: Set(), back: false } },
  }

  action grow(eff: bool, anch: bool): bool = all {
    top < MAXH, eff or not(anch),
    top' = top + 1, blocks' = blocks.put(top + 1, { eff: eff, anch: anch }),
    target' = target, client' = client, stage' = stage,
  }

  action light(h: int): bool = all {
    1 <= h, h <= top, mut("tickAnyHeader") or h > client.h, not(stage.on),
    target' = h,
    stage' = if (derived(client, client.h + 1).in(COMPROMISED) and not(mut("noStaging"))) { on: true, l: client } else stage,
    top' = top, blocks' = blocks, client' = client,
  }

  action settle(n: Ledger): bool = all {
    val l = { ...n, back: n.back or n.h < cur.h }
    if (stage.on and l.h == target) all { client' = l, stage' = { ...stage, on: false } }
    else if (stage.on) all { client' = client, stage' = { ...stage, l: l } }
    else all { client' = l, stage' = stage },
    top' = top, blocks' = blocks, target' = target,
  }

  action deliver(k: int): bool = all {
    cur.h < k, k <= target,
    derived(cur, k) == setFor(k),
    mut("noAppHashCheck") or appHash(k) == cur.state,
    val b = blocks.get(k)
    settle({ ...cur, h: k, time: k, state: if (b.eff) cur.state.union(Set({ h: k, anch: b.anch })) else cur.state }),
  }

  action forge(k: int, eff: bool, anch: bool): bool = all {
    cur.h < k, k < target, eff or not(anch),
    derived(cur, k).in(COMPROMISED),
    settle({ ...cur, h: k, time: k, state: if (eff) cur.state.union(Set({ h: k, anch: anch })) else cur.state }),
  }

  action reach: bool = all {
    target > 0, cur.h != target,
    if (mut("tickAnyHeader")) true else cur.h < target,
    mut("tickNoAppHash") or (stage.on and mut("stageNoCheck")) or appHash(target) == cur.state,
    mut("noEmptyCheck") or not(blocks.get(target).eff),
    settle({ ...cur, h: target, time: if (mut("tickKeepsTime")) cur.time else target }),
  }

  action step = any {
    nondet e = Set(true, false).oneOf() nondet a = Set(true, false).oneOf() grow(e, a),
    nondet h = 1.to(MAXH).oneOf() light(h),
    nondet k = 1.to(MAXH).oneOf() deliver(k),
    nondet k = 1.to(MAXH).oneOf() nondet e = Set(true, false).oneOf() nondet a = Set(true, false).oneOf() forge(k, e, a),
    reach,
  }

  val invState: bool = client.state == honest(client.h)
  val invTime: bool = client.time == client.h
  val invMonotone: bool = not(client.back)
  val inv: bool = invState and invTime and invMonotone

  run pQuiet = init.then(grow(true, false)).then(grow(false, false)).then(grow(false, false)).then(grow(false, false))
  run pBusy = init.then(grow(true, false)).then(grow(false, false)).then(grow(true, false)).then(grow(false, false)).then(grow(false, false))
  run pAnchors = init.then(grow(true, true)).then(grow(true, true)).then(grow(false, false)).then(grow(false, false))
}

module cleans {
  import sparse(MUTANTS = Set(), COMPROMISED = Set()).*
  run quietTest = pQuiet.then(light(1)).then(deliver(1)).then(light(4)).then(reach).expect(client.h == 4 and inv)
  run busyTest = pBusy.then(light(5)).then(deliver(1)).then(deliver(3)).then(reach).expect(client.h == 5 and inv)
  run omittedTest = pBusy.then(light(5)).then(deliver(3)).fail()
  run omittedAtTopTest = pBusy.then(light(5)).then(deliver(1)).then(reach).fail()
  run nonEmptyTopTest = pBusy.then(light(3)).then(deliver(1)).then(reach).fail()
  run nonEmptyTopDeliveredTest = pBusy.then(light(3)).then(deliver(1)).then(deliver(3)).expect(client.h == 3 and inv)
  run anchorsTest = pAnchors.then(light(4)).then(deliver(1)).then(deliver(2)).then(reach).expect(client.h == 4 and inv)
  run noForgeryTest = pBusy.then(light(5)).then(forge(1, true, false)).fail()
  run lowerHeaderTest = pBusy.then(light(5)).then(deliver(1)).then(deliver(3)).then(reach).then(light(2)).fail()
}
module cleanc {
  import sparse(MUTANTS = Set(), COMPROMISED = Set(0)).*
  run forgedDiscardedTest = pBusy.then(light(5)).then(forge(2, true, false)).then(deliver(3)).fail()
  run forgedNotExposedTest = pBusy.then(light(5)).then(forge(2, true, false)).expect(stage.on and inv)
  run oldSetSignsNextTest = init.then(grow(true, true)).then(grow(true, true)).then(grow(true, true)).then(light(1)).then(deliver(1))
    .then(light(3)).then(forge(2, false, false)).expect(stage.on and inv)
  run catchUpTest = pBusy.then(light(5)).then(deliver(1)).then(deliver(3)).then(reach).expect(not(stage.on) and client.h == 5 and inv)
}
module cleanc2 {
  import sparse(MUTANTS = Set(), COMPROMISED = Set(0, 1)).*
  run twoOldSetsTest = pAnchors.then(light(1)).then(deliver(1)).then(light(4)).then(forge(3, true, false)).expect(stage.on and inv)
}
module mNoAppHashCheck {
  import sparse(MUTANTS = Set("noAppHashCheck"), COMPROMISED = Set()).*
  run caughtTest = pBusy.then(light(5)).then(deliver(3)).expect(not(inv))
}
module mNoEmptyCheck {
  import sparse(MUTANTS = Set("noEmptyCheck"), COMPROMISED = Set()).*
  run caughtTest = pBusy.then(light(3)).then(deliver(1)).then(reach).expect(not(inv))
}
module mTickNoAppHash {
  import sparse(MUTANTS = Set("tickNoAppHash"), COMPROMISED = Set()).*
  run caughtTest = pBusy.then(light(5)).then(deliver(1)).then(reach).expect(not(inv))
}
module mTickKeepsTime {
  import sparse(MUTANTS = Set("tickKeepsTime"), COMPROMISED = Set()).*
  run caughtTest = pQuiet.then(light(4)).then(deliver(1)).then(reach).expect(not(inv))
}
module mTickAnyHeader {
  import sparse(MUTANTS = Set("tickAnyHeader"), COMPROMISED = Set()).*
  run caughtTest = pQuiet.then(light(1)).then(deliver(1)).then(light(4)).then(reach).then(light(2)).then(reach).expect(not(inv))
}
module mSetOffset {
  import sparse(MUTANTS = Set("setOffset"), COMPROMISED = Set()).*
  run caughtTest = pAnchors.then(light(4)).then(deliver(1)).then(deliver(2)).fail()
}
module mNoStaging {
  import sparse(MUTANTS = Set("noStaging"), COMPROMISED = Set(0)).*
  run caughtTest = pBusy.then(light(5)).then(forge(2, true, false)).expect(not(inv))
}
module mStageNoCheck {
  import sparse(MUTANTS = Set("stageNoCheck"), COMPROMISED = Set(0)).*
  run caughtTest = pBusy.then(light(5)).then(forge(1, false, false)).then(reach).expect(not(inv))
}
