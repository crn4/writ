// Freshness model: one node, the chain head as seen through a quorum of anchors,
// block time that may trail, stall or halt, process restarts, device reboots and a device
// wall clock with any error (the adversary may set it at any time).
// Time unit: 5 s. Assumptions: honest block time trails real time by at most LAG <= EPS;
// an honest wall clock errs by at most TOL = EPS - LAG; rounds run every HALF and may be
// retried after a failure; a round is instant;
// a quorum reply carries the current head (fewer than a third of the anchors are faulty).
// Out of scope: the light client, anchor set changes, Regenesis.
module freshness {
  const MUTANTS: Set[str]
  def mut(x: str): bool = MUTANTS.contains(x)

  pure val TTL = 12
  pure val HALF = 6
  pure val EPS = 2
  pure val LAG = 1
  pure val TOL = EPS - LAG
  pure val MAXERR = 60
  pure val MAXT = 60

  type Ref = { ok: bool, h: int, t: int, c: int, boot: int, proc: int, checked: bool, wall: bool }
  pure val NOREF: Ref = { ok: false, h: 0, t: 0, c: 0, boot: 0, proc: 0, checked: false, wall: false }

  var now: int
  var h: int
  var bt: int
  var btSince: int
  var stallAt: int
  var crawlAt: int
  var haltAt: int
  var faulty: bool
  var boot: int
  var bootAt: int
  var proc: int
  var ref: Ref
  var credit: int
  var freshUntil: int
  var lastNonce: int
  var lastFailed: bool
  var failedTime: bool
  var clockErr: int
  var badClock: bool
  var firstOk: bool
  var wallAt: int
  var wallBt: int
  var wallAge: int
  var wallBad: bool

  def c: int = now - bootAt
  def eps: int = if (mut("bigSlack")) HALF else if (mut("zeroSlack")) 0 else EPS
  def fresh: bool = freshUntil >= 0 and c < freshUntil
  def due: bool = lastNonce < 0 or c >= lastNonce + HALF
  def sameClock: bool = ref.ok and ref.boot == boot and (not(mut("restartIsReboot")) or ref.proc == proc)
  def heightOk: bool = mut("noHeightCheck") or not(ref.ok) or h > ref.h
  def timeOk: bool = mut("noTimeCheck") or not(sameClock) or bt >= ref.t + (c - ref.c) - eps
  def replaces: bool = not(sameClock) or mut("alwaysReplace") or c >= ref.c + HALF
  def wallFirst: bool = not(sameClock) and (mut("wallAfterWall") or not(ref.ok) or ref.checked)
  def wallOk: bool = mut("noWallCheck") or (bt >= now + clockErr - eps and (not(ref.ok) or bt >= ref.t))
  def walls: bool = not(mut("noWallPath")) and wallFirst and wallOk
  def grants: bool = if (not(sameClock)) mut("rebootGrants") or walls else if (replaces) true else ref.checked
  def abs(x: int): int = if (x < 0) -x else x

  action keepChain = all { now' = now, h' = h, bt' = bt, btSince' = btSince, stallAt' = stallAt, crawlAt' = crawlAt, haltAt' = haltAt }
  action keepWall = all { wallAt' = wallAt, wallBt' = wallBt, wallAge' = wallAge, wallBad' = wallBad }

  action init = all {
    now' = 1, h' = 1, bt' = 1, btSince' = 1, stallAt' = -1, crawlAt' = -1, haltAt' = -1, faulty' = false,
    boot' = 0, bootAt' = 0, proc' = 0, ref' = NOREF, credit' = 0, freshUntil' = -1,
    lastNonce' = -1, lastFailed' = false, failedTime' = false,
    clockErr' = 0, badClock' = false, firstOk' = true, wallAt' = -1, wallBt' = 0, wallAge' = 0, wallBad' = false,
  }

  action tick(nh: int, nbt: int, nstall: int, ncrawl: int, nhalt: int, bad: bool): bool = all {
    now < MAXT,
    lastNonce >= 0 and c + 1 <= lastNonce + HALF,
    now' = now + 1, h' = nh, bt' = nbt, btSince' = if (nbt != bt) now + 1 else btSince,
    stallAt' = nstall, crawlAt' = ncrawl, haltAt' = nhalt, faulty' = (faulty or bad),
    boot' = boot, bootAt' = bootAt, proc' = proc, ref' = ref, credit' = credit, freshUntil' = freshUntil,
    lastNonce' = lastNonce, lastFailed' = lastFailed, failedTime' = failedTime,
    clockErr' = clockErr, badClock' = badClock, firstOk' = firstOk, keepWall,
  }
  action honestLag(lag: int): bool = tick(h + 1, if (bt > now + 1 - lag) bt else now + 1 - lag, -1, -1, -1, false)
  action honestBlock = nondet lag = 0.to(LAG).oneOf() honestLag(lag)
  action stallBlock = tick(h + 1, bt, if (stallAt < 0) now + 1 else stallAt, crawlAt, -1, true)
  action crawlBlock = tick(h + 1, if (now % 3 == 0) bt + 1 else bt, stallAt, if (crawlAt < 0) now + 1 else crawlAt, -1, true)
  action haltTick = tick(h, bt, stallAt, crawlAt, if (haltAt < 0) now else haltAt, true)

  action round(deny: bool): bool = all {
    due or lastFailed,
    lastNonce' = c,
    val pass = not(deny) and heightOk and timeOk
    val wallGrant = pass and not(sameClock) and walls
    all {
      lastFailed' = not(pass),
      failedTime' = (not(deny) and not(timeOk)),
      if (pass and replaces) all {
        ref' = { ok: true, h: h, t: bt, c: c, boot: boot, proc: proc, checked: sameClock, wall: wallGrant },
        credit' = if (not(sameClock)) now - bt else if (now - bt <= LAG) 0 else credit,
      } else all { ref' = ref, credit' = credit },
      freshUntil' = if ((pass and grants) or (deny and mut("denyRenews"))) c + TTL else freshUntil,
      if (wallGrant and not(wallAt >= 0 and bt == wallBt)) all {
        wallAt' = now, wallBt' = bt, wallAge' = now - btSince, wallBad' = abs(clockErr) > TOL,
      } else keepWall,
    },
    faulty' = (faulty or deny),
    boot' = boot, bootAt' = bootAt, proc' = proc, clockErr' = clockErr, badClock' = badClock, firstOk' = firstOk,
    keepChain,
  }

  action restart = all {
    proc' = proc + 1, freshUntil' = -1, lastNonce' = -1, lastFailed' = false, failedTime' = false,
    boot' = boot, bootAt' = bootAt, ref' = ref, credit' = credit, faulty' = faulty,
    clockErr' = clockErr, badClock' = badClock, firstOk' = (firstOk and (not(ref.ok) or ref.checked)), keepWall, keepChain,
  }
  action reboot = all {
    boot' = boot + 1, bootAt' = now, proc' = proc + 1, freshUntil' = -1, lastNonce' = -1, lastFailed' = false,
    failedTime' = false, ref' = ref, credit' = credit, faulty' = faulty,
    clockErr' = clockErr, badClock' = badClock, firstOk' = (not(ref.ok) or ref.checked), keepWall, keepChain,
  }
  action skew(e: int): bool = all {
    clockErr' = e, badClock' = (badClock or abs(e) > TOL),
    now' = now, h' = h, bt' = bt, btSince' = btSince, stallAt' = stallAt, crawlAt' = crawlAt, haltAt' = haltAt,
    faulty' = faulty, boot' = boot, bootAt' = bootAt, proc' = proc, ref' = ref, credit' = credit,
    freshUntil' = freshUntil, lastNonce' = lastNonce, lastFailed' = lastFailed, failedTime' = failedTime,
    firstOk' = firstOk, keepWall,
  }

  action step = any {
    honestBlock, stallBlock, crawlBlock, haltTick,
    round(false), round(true),
    restart, reboot,
    nondet e = (-MAXERR).to(MAXERR).oneOf() skew(e),
  }

  // A saved round taken after a reboot may trail real time by the stall in progress (credit);
  // a later stall or halt then goes unnoticed for that much longer, until a round on a running chain.
  // The first round after a reboot grants only against the wall clock (wallAt, wallBt: the first such
  // grant on a block time): with an honest clock only on a block time at most EPS + TOL old (invWallHonest);
  // with any clock, while block time stays where it was, for at most TTL (invWallFrozen).
  val invStall: bool = (stallAt >= 0 and fresh) implies now < stallAt + TTL + EPS + LAG + credit
  val invCrawl: bool = (crawlAt >= 0 and fresh) implies now < crawlAt + TTL + HALF + credit
  val invHalt: bool = (haltAt >= 0 and fresh) implies now < haltAt + HALF + TTL + credit
  val invHonestTime: bool = not(faulty) implies not(failedTime)
  val invHonestFresh: bool = (not(faulty) and lastNonce >= 0 and not(lastFailed) and not(due) and c >= 2 * HALF) implies fresh
  val invHonestFirst: bool = (not(faulty) and not(badClock) and firstOk and lastNonce >= 0 and not(lastFailed)) implies fresh
  val invChecked: bool = fresh implies (ref.checked or ref.wall)
  val invWallHonest: bool = (wallAt >= 0 and not(wallBad)) implies wallAge <= EPS + TOL
  val invWallFrozen: bool = (wallAt >= 0 and bt == wallBt and fresh) implies now < wallAt + TTL
  val inv: bool = invStall and invCrawl and invHalt and invChecked and invHonestTime and invHonestFresh
    and invHonestFirst and invWallHonest and invWallFrozen

  action honestN(k: int): bool = k.reps(_ => honestLag(0))
  action stallN(k: int): bool = k.reps(_ => stallBlock)
  action haltN(k: int): bool = k.reps(_ => haltTick)
  action honest(n: int): bool = n.reps(_ => honestN(HALF).then(round(false)))
  action stalled(n: int): bool = n.reps(_ => stallN(HALF).then(round(false)))
  action halted(n: int): bool = n.reps(_ => haltN(HALF).then(round(false)))
  action crawled(n: int): bool = n.reps(_ => HALF.reps(_ => crawlBlock).then(round(false)))
  action rebootRound = reboot.then(round(false))
  run pStart = init.then(round(false)).then(honest(1))
  run pHonest = pStart.then(honest(5))
  run pLag = pStart.then(honestN(HALF - 1)).then(honestLag(1)).then(round(false))
  run pStall = pStart.then(stalled(4))
  run pRebootInStall = pStall.then(stallBlock).then(rebootRound).then(stalled(3))
  run pRebootInStallBack = pStall.then(stallBlock).then(skew(-MAXERR)).then(rebootRound)
  run pRebootLoopBack = pRebootInStallBack.then(stalled(1))
    .then(3.reps(_ => stallBlock.then(rebootRound).then(stalled(1))))
  run pRestartLoop = pStart.then(12.reps(_ => stallBlock.then(restart).then(round(false))))
  run pRestartAfterBoot = pStart.then(honestLag(0)).then(rebootRound).then(honest(2))
    .then(honestLag(0)).then(restart).then(round(false))
  run pRestartInStallBack = pStart.then(skew(-MAXERR)).then(stallN(HALF)).then(restart).then(round(false))
  run pRestartInHalt = pStart.then(haltTick).then(restart).then(round(false))
    .then(haltN(HALF)).then(round(false)).then(haltTick).then(haltTick)
  run pHalt = pStart.then(halted(3))
  run pHaltBack = pStart.then(honestN(2)).then(haltN(HALF - 2)).then(round(false)).then(halted(2))
    .then(skew(-MAXERR)).then(rebootRound)
  run pCrawl = pStart.then(crawled(4))
  run pRebootInHalt = pHalt.then(rebootRound).then(halted(2))
  run pRebootInHaltBack = pHalt.then(skew(-MAXERR)).then(rebootRound)
  run pDenied = pStart.then(4.reps(_ => honestN(HALF).then(round(true))))
  run pReboot = pStart.then(honestLag(0)).then(rebootRound)
  run pRebootAhead = pStart.then(honestLag(0)).then(skew(EPS + 1)).then(rebootRound)
}

module cleanf {
  import freshness(MUTANTS = Set()).*
  run honestTest = pHonest.expect(fresh and inv)
  run lagTest = pLag.expect(fresh and inv)
  run firstStartTest = init.then(round(false)).expect(fresh and ref.wall and not(ref.checked) and inv)
  run firstStartAheadTest = init.then(skew(EPS + 1)).then(round(false)).expect(not(fresh) and ref.ok and inv)
    .then(honest(1)).expect(fresh and ref.checked and inv)
  run rebootTest = pReboot.expect(fresh and ref.wall and inv)
    .then(honest(1)).expect(fresh and ref.checked and inv)
  run rebootAheadTest = pRebootAhead.expect(not(fresh) and ref.ok and inv)
    .then(honest(1)).expect(fresh and ref.checked and inv)
  run rebootBehindTest = pStart.then(honestLag(0)).then(skew(-MAXERR)).then(rebootRound).expect(fresh and inv)
  run rebootTwiceTest = pReboot.then(honestLag(0)).then(rebootRound).expect(not(fresh) and inv)
    .then(honest(1)).expect(fresh and ref.checked and inv)
  run restartAfterWallTest = pReboot.then(honestLag(0)).then(restart).then(round(false)).expect(not(fresh) and inv)
    .then(honestN(HALF)).then(round(false)).expect(fresh and ref.checked and inv)
  run stallTest = pStall.expect(not(fresh) and inv)
  run rebootInStallTest = pRebootInStall.expect(not(fresh) and inv)
  run rebootInStallFirstTest = pStall.then(stallBlock).then(rebootRound).expect(not(fresh) and not(ref.wall) and inv)
  run rebootInNewStallTest = pStart.then(stallBlock).then(rebootRound).expect(fresh and inv)
    .then(stalled(3)).expect(not(fresh) and inv)
  run rebootInStallBackTest = pRebootInStallBack.expect(fresh and inv)
    .then(stalled(1)).expect(fresh and inv)
    .then(stalled(1)).expect(not(fresh) and inv)
  run rebootLoopBackTest = pRebootLoopBack.expect(not(fresh) and not(ref.wall) and inv)
  run restartInStallBackTest = pRestartInStallBack.expect(not(fresh) and inv)
  run restartLoopTest = pRestartLoop.expect(not(fresh) and inv)
  run restartKeepsCheckTest = pRestartAfterBoot.expect(fresh and inv)
  run haltTest = pHalt.expect(not(fresh) and inv)
  run haltBackTest = pHaltBack.expect(fresh and inv).then(halted(2)).expect(not(fresh) and inv)
  run crawlTest = pCrawl.expect(not(fresh) and inv)
  run creditHaltTest = pStall.then(stallBlock).then(rebootRound)
    .then(stallN(HALF)).then(round(true))
    .then(honestLag(0)).then(haltTick).then(haltTick).then(round(true))
    .then(haltN(HALF)).then(round(false))
    .then(haltN(HALF)).then(round(false)).then(haltTick).expect(inv)
  run creditDecaysTest = pStall.then(stallBlock).then(rebootRound).then(honest(3)).expect(credit == 0 and inv)
  run rebootInHaltTest = pRebootInHalt.expect(not(fresh) and inv)
  run rebootInHaltBackTest = pRebootInHaltBack.expect(not(fresh) and lastFailed and inv)
  run deniedTest = pDenied.expect(not(fresh) and inv)
  run haltRecoversTest = pHalt
    .then(stallBlock).then(honestLag(0)).then(honestLag(0)).then(round(false))
    .then(honest(1)).expect(fresh and inv)
  run restartInHaltTest = pRestartInHalt.expect(inv)
}
module mNoTimeCheck {
  import freshness(MUTANTS = Set("noTimeCheck")).*
  run caughtTest = pStall.expect(not(inv))
  run caughtCrawlTest = pCrawl.expect(not(invCrawl))
}
module mBigSlack {
  import freshness(MUTANTS = Set("bigSlack")).*
  run caughtTest = pStall.expect(not(inv))
}
module mZeroSlack {
  import freshness(MUTANTS = Set("zeroSlack")).*
  run caughtTest = pLag.expect(not(inv))
}
module mAlwaysReplace {
  import freshness(MUTANTS = Set("alwaysReplace")).*
  run caughtTest = pStart.then(20.reps(_ => stallBlock.then(restart).then(round(false)))).expect(not(inv))
}
module mRebootGrants {
  import freshness(MUTANTS = Set("rebootGrants")).*
  run caughtTest = pStall.then(stallBlock).then(rebootRound).expect(not(inv))
}
module mRestartIsReboot {
  import freshness(MUTANTS = Set("restartIsReboot")).*
  run caughtTest = pRestartInStallBack.expect(fresh)
}
module mDenyRenews {
  import freshness(MUTANTS = Set("denyRenews")).*
  run caughtTest = pHalt.then(2.reps(_ => haltN(HALF).then(round(true)))).expect(not(inv))
}
module mNoWallCheck {
  import freshness(MUTANTS = Set("noWallCheck")).*
  run caughtTest = pStall.then(stallBlock).then(rebootRound).expect(not(invWallHonest))
}
module mNoWallPath {
  import freshness(MUTANTS = Set("noWallPath")).*
  run caughtTest = pReboot.expect(not(invHonestFirst))
}
module mWallAfterWall {
  import freshness(MUTANTS = Set("wallAfterWall")).*
  run caughtTest = pRebootLoopBack.expect(not(invWallFrozen))
}
module mNoHeightCheck {
  import freshness(MUTANTS = Set("noHeightCheck")).*
  run caughtTest = pRebootInHaltBack.expect(fresh)
}
