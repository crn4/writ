// Freshness model: one node, the chain head as seen through a quorum of anchors,
// block time that may trail, stall or halt, process restarts, device reboots and a device
// wall clock with any error (the adversary may set it at any time). The light client is
// modelled only by its `now` (lcNow) and the bound it puts on a header's time (headOk, DRIFT).
// Time unit: 5 s. Assumptions: honest block time trails real time by at most LAG <= EPS;
// an honest wall clock errs by at most TOL = EPS - LAG; DRIFT = 4 units (20 s; the agent's
// default is 30 s) is below HALF so that a `now` held behind shows within a round;
// rounds run every HALF, earlier when freshness would end before the next one, and may be
// retried after a failure; a round is instant;
// a quorum reply carries the current head (fewer than a third of the anchors are faulty).
// Out of scope: the light client's signatures and witnesses, anchor set changes, Regenesis.
module freshness {
  const MUTANTS: Set[str]
  def mut(x: str): bool = MUTANTS.contains(x)

  pure val TTL = 12
  pure val HALF = 6
  pure val EPS = 2
  pure val LAG = 1
  pure val TOL = EPS - LAG
  pure val MAXERR = 60
  pure val DRIFT = 4
  pure val MAXT = 60

  type Ref = { ok: bool, h: int, t: int, c: int, boot: int, proc: int, checked: bool, elig: bool, wall: bool }
  pure val NOREF: Ref = { ok: false, h: 0, t: 0, c: 0, boot: 0, proc: 0, checked: false, elig: false, wall: false }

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
  var liveAt: int
  var startAt: int
  var byWall: bool
  var aheadBad: bool
  var behindBad: bool
  var wallEp: int

  def c: int = now - bootAt
  def eps: int = if (mut("bigSlack")) HALF else if (mut("zeroSlack")) 0 else EPS
  def fresh: bool = freshUntil >= 0 and c < freshUntil
  def dueAt(x: int): bool = x >= lastNonce + HALF or (not(mut("dueIgnoresCap")) and not(lastFailed) and freshUntil >= 0 and x < freshUntil and x + HALF >= freshUntil)
  def due: bool = lastNonce < 0 or dueAt(c)
  def sameClock: bool = ref.ok and ref.boot == boot and (not(mut("restartIsReboot")) or ref.proc == proc)
  def sameHead: bool = h == ref.h and bt == ref.t and not(mut("noSameHead")) and (sameClock or mut("sameHeadAnyBoot"))
  def heightOk: bool = mut("noHeightCheck") or not(ref.ok) or h > ref.h or sameHead
  def timeOk: bool = mut("noTimeCheck") or not(sameClock) or (mut("sameHeadNoTime") and sameHead) or bt >= ref.t + (c - ref.c) - eps
  def replaces: bool = not(sameClock) or mut("alwaysReplace") or c >= ref.c + HALF
  def wallFirst: bool = not(sameClock) and (mut("wallAfterWall") or not(ref.ok) or ref.checked)
  def wallSame: bool = sameClock and not(ref.checked) and not(mut("noSameBootWall")) and (mut("sameWallAnyBoot") or ref.elig)
  def wallOk: bool = mut("noWallCheck") or (bt >= now + clockErr - eps and (not(ref.ok) or bt >= ref.t))
  def walls: bool = not(mut("noWallPath")) and (wallFirst or wallSame) and wallOk
  def grants: bool = if (not(sameClock)) mut("rebootGrants") or walls else if (replaces) true else ref.checked or walls
  def capped: bool = (not(ref.checked) and not(mut("sameWallNoCap"))) or (sameHead and not(mut("sameHeadNoCap")))
  def until: int = if (sameClock and not(replaces) and capped) ref.c + TTL else c + TTL
  def projected: int = ref.t + (c - ref.c)
  def wallNow: int = if (ref.ok and ref.t > now + clockErr) ref.t else now + clockErr
  def lcNow: int = if (sameClock and c >= ref.c and (ref.checked or mut("nowFromUnchecked"))) projected
    else if (sameClock and c >= ref.c and not(mut("nowWallOnly"))) max2(projected, wallNow)
    else wallNow
  def headOk: bool = bt <= lcNow + DRIFT
  def abs(x: int): int = if (x < 0) -x else x

  action keepChain = all { now' = now, h' = h, bt' = bt, btSince' = btSince, stallAt' = stallAt, crawlAt' = crawlAt, haltAt' = haltAt }
  action keepWall = all { wallAt' = wallAt, wallBt' = wallBt, wallAge' = wallAge, wallBad' = wallBad, liveAt' = liveAt, startAt' = startAt, byWall' = byWall, aheadBad' = aheadBad, behindBad' = behindBad }

  action init = all {
    now' = 1, h' = 1, bt' = 1, btSince' = 1, stallAt' = -1, crawlAt' = -1, haltAt' = -1, faulty' = false,
    boot' = 0, bootAt' = 0, proc' = 0, ref' = NOREF, credit' = 0, freshUntil' = -1,
    lastNonce' = -1, lastFailed' = false, failedTime' = false,
    clockErr' = 0, badClock' = false, firstOk' = true, wallAt' = -1, wallBt' = 0, wallAge' = 0, wallBad' = false,
    liveAt' = 1, startAt' = 1, byWall' = false, aheadBad' = false, behindBad' = false, wallEp' = -1,
  }

  action tick(nh: int, nbt: int, nstall: int, ncrawl: int, nhalt: int, bad: bool): bool = all {
    now < MAXT,
    lastNonce >= 0 and not(dueAt(c)),
    now' = now + 1, h' = nh, bt' = nbt, btSince' = if (nbt != bt) now + 1 else btSince,
    stallAt' = nstall, crawlAt' = ncrawl, haltAt' = nhalt, faulty' = (faulty or bad),
    boot' = boot, bootAt' = bootAt, proc' = proc, ref' = ref, credit' = credit, freshUntil' = freshUntil,
    lastNonce' = lastNonce, lastFailed' = lastFailed, failedTime' = failedTime,
    clockErr' = clockErr, badClock' = badClock, firstOk' = firstOk,
    wallAt' = wallAt, wallBt' = wallBt, wallAge' = wallAge, wallBad' = wallBad, startAt' = startAt, byWall' = byWall, aheadBad' = aheadBad, behindBad' = behindBad,
    liveAt' = if (bad) -1 else if (liveAt < 0) now + 1 else liveAt, wallEp' = wallEp,
  }
  action honestLag(lag: int): bool = tick(h + 1, if (bt > now + 1 - lag) bt else now + 1 - lag, -1, -1, -1, false)
  action honestBlock = nondet lag = 0.to(LAG).oneOf() honestLag(lag)
  action stallBlock = tick(h + 1, bt, if (stallAt < 0) now + 1 else stallAt, crawlAt, -1, true)
  action crawlBlock = tick(h + 1, if (now % 3 == 0) bt + 1 else bt, stallAt, if (crawlAt < 0) now + 1 else crawlAt, -1, true)
  action haltTick = tick(h, bt, stallAt, crawlAt, if (haltAt < 0) now else haltAt, true)

  action round(deny: bool): bool = all {
    due or lastFailed,
    lastNonce' = c,
    val pass = not(deny) and heightOk and timeOk and headOk
    val wallGrant = pass and walls and not(sameClock and replaces)
    val saved = if (pass and replaces) { ok: true, h: h, t: bt, c: c, boot: boot, proc: proc, checked: sameClock,
      elig: not(sameClock) and wallFirst, wall: not(sameClock) and walls } else ref
    val pending = not(saved.checked) and saved.boot == boot
    val vouched = pass and replaces and sameClock and c >= ref.c + HALF and bt >= ref.t + (c - ref.c) - EPS
    all {
      lastFailed' = (not(pass) or (not(mut("noWallRetry")) and not(grants) and pending)),
      failedTime' = (not(deny) and not(timeOk)),
      ref' = saved,
      if (pass and replaces) credit' = (if (not(sameClock)) now - bt else if (now - bt <= LAG) 0 else credit)
      else credit' = credit,
      freshUntil' = if (pass and grants) until else if (deny and mut("denyRenews")) c + TTL else freshUntil,
      if (wallGrant and now - bt > LAG and not(wallAt >= 0 and bt == wallBt)) all {
        wallAt' = now, wallBt' = bt, wallAge' = now - btSince, wallBad' = abs(clockErr) > TOL,
      } else all { wallAt' = if (vouched) -1 else wallAt, wallBt' = wallBt, wallAge' = wallAge, wallBad' = wallBad },
      liveAt' = if (deny) -1 else liveAt,
      wallEp' = if (wallGrant and now - bt > LAG and wallEp < 0) now else if (vouched) -1 else wallEp,
      byWall' = if (pass and grants) (if (not(sameClock)) walls else not(replaces or ref.checked)) else byWall,
      aheadBad' = aheadBad,
      behindBad' = (behindBad or (clockErr < -TOL and (now - bt > LAG or (not(sameClock) and not(headOk))))),
    },
    faulty' = (faulty or deny),
    boot' = boot, bootAt' = bootAt, proc' = proc, clockErr' = clockErr, badClock' = badClock, firstOk' = firstOk,
    startAt' = startAt, keepChain,
  }

  action restart = all {
    proc' = proc + 1, freshUntil' = -1, lastNonce' = -1, lastFailed' = false, failedTime' = false,
    boot' = boot, bootAt' = bootAt, ref' = ref, credit' = credit, faulty' = faulty,
    clockErr' = clockErr, badClock' = badClock,
    firstOk' = (firstOk and (not(ref.ok) or ref.checked or (ref.elig and ref.boot == boot))),
    wallAt' = wallAt, wallBt' = wallBt, wallAge' = wallAge, wallBad' = wallBad, liveAt' = liveAt, startAt' = now, byWall' = false, aheadBad' = aheadBad, behindBad' = behindBad, keepChain, wallEp' = wallEp,
  }
  action reboot = all {
    boot' = boot + 1, bootAt' = now, proc' = proc + 1, freshUntil' = -1, lastNonce' = -1, lastFailed' = false,
    failedTime' = false, ref' = ref, credit' = credit, faulty' = faulty,
    clockErr' = clockErr, badClock' = badClock, firstOk' = (not(ref.ok) or ref.checked),
    wallAt' = wallAt, wallBt' = wallBt, wallAge' = wallAge, wallBad' = wallBad, liveAt' = liveAt, startAt' = now, byWall' = false, aheadBad' = aheadBad, behindBad' = behindBad, keepChain, wallEp' = wallEp,
  }
  action skew(e: int): bool = all {
    clockErr' = e, badClock' = (badClock or abs(e) > TOL), aheadBad' = (aheadBad or e > TOL), behindBad' = behindBad,
    now' = now, h' = h, bt' = bt, btSince' = btSince, stallAt' = stallAt, crawlAt' = crawlAt, haltAt' = haltAt,
    faulty' = faulty, boot' = boot, bootAt' = bootAt, proc' = proc, ref' = ref, credit' = credit,
    freshUntil' = freshUntil, lastNonce' = lastNonce, lastFailed' = lastFailed, failedTime' = failedTime,
    firstOk' = firstOk, wallAt' = wallAt, wallBt' = wallBt, wallAge' = wallAge, wallBad' = wallBad, liveAt' = liveAt, startAt' = startAt, byWall' = byWall, wallEp' = wallEp,
  }

  action step = any {
    honestBlock, stallBlock, crawlBlock, haltTick,
    round(false), round(true),
    restart, reboot,
    nondet e = (-MAXERR).to(MAXERR).oneOf() skew(e),
  }

  // A saved round taken after a reboot may trail real time by the stall in progress (credit);
  // a later stall or halt then goes unnoticed for that much longer, until a round on a running chain.
  // The first round after a reboot grants only against the wall clock (wallAt, wallBt: the latest such
  // grant on a stale block time, i.e. one that trails real time by more than LAG; a repeat on the marked
  // block time does not move it, a vouched replacement clears it): with an honest clock only on a block
  // time at most EPS + TOL old (invWallHonest); with any clock, while block time stays where it was, for at
  // most TTL until a round that replaces the saved round passes the continuous-clock check (invWallFrozen).
  // A grant on a later round of the boot leaves the saved round in place, and that check is against it: it
  // passes on a block time up to EPS plus the saved round's own lag (LAG, or the credit) old, ends the
  // grant's episode (vouched) and lets the next reboot use the wall clock again; the freshness after it is
  // bounded by invStall, invCrawl and invHalt. A wall grant on live block time is an ordinary grant: a
  // freeze right after it is bounded by invStall, with the credit of a reboot round taken during the freeze.
  // The first wall grant of an episode (wallEp: from a wall grant on a stale time until a round vouched by
  // the continuous clock) may rest on a time the adversary moved on during a stall or crawl; it lasts at
  // most TTL (the residual of docs/freshness.md), so each bound also admits that one window.
  def wallWin: bool = wallEp >= 0 and now < wallEp + TTL
  val invStall: bool = (stallAt >= 0 and fresh) implies (now < stallAt + TTL + EPS + LAG + credit or wallWin)
  val invCrawl: bool = (crawlAt >= 0 and fresh) implies (now < crawlAt + TTL + HALF + credit or wallWin)
  val invHalt: bool = (haltAt >= 0 and fresh) implies (now < haltAt + HALF + TTL + credit or wallWin)
  val invHonestTime: bool = not(faulty) implies not(failedTime)
  val invHonestFresh: bool = (not(faulty) and lastNonce >= 0 and not(lastFailed) and not(due) and c >= 2 * HALF) implies fresh
  val invHonestFirst: bool = (not(faulty) and not(badClock) and firstOk and lastNonce >= 0 and not(lastFailed)) implies fresh
  val invHonestRetry: bool = (not(faulty) and not(badClock) and firstOk and lastNonce >= 0 and ref.boot == boot) implies not(lastFailed)
  val invChecked: bool = fresh implies (ref.checked or (byWall and ref.elig))
  val invWallHonest: bool = (wallAt >= 0 and not(wallBad)) implies wallAge <= EPS + TOL
  val invWallFrozen: bool = (wallAt >= 0 and bt == wallBt and fresh) implies now < wallAt + TTL
  val invLive: bool = (not(aheadBad) and not(behindBad) and liveAt >= 0 and now >= max2(liveAt, startAt) + 2 * HALF + 2) implies fresh
  val inv: bool = invStall and invCrawl and invHalt and invChecked and invHonestTime and invHonestFresh
    and invHonestFirst and invHonestRetry and invWallHonest and invWallFrozen and invLive
  def max2(a: int, b: int): int = if (a > b) a else b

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
    .then(haltN(HALF - 1)).then(round(false)).then(haltTick).then(haltTick)
  run pHalt = pStart.then(halted(3))
  run pHaltBack = pStart.then(honestN(2)).then(haltN(HALF - 2)).then(round(false)).then(halted(2))
    .then(skew(-MAXERR)).then(rebootRound)
  run pCrawl = pStart.then(crawled(4))
  run pRebootInHalt = pHalt.then(rebootRound).then(halted(2))
  run pRebootInHaltBack = pHalt.then(skew(-MAXERR)).then(rebootRound)
  run pDenied = pStart.then(4.reps(_ => honestN(HALF).then(round(true))))
  run pReboot = pStart.then(honestLag(0)).then(rebootRound)
  run pRestartAfterWall = pReboot.then(honestLag(0)).then(restart).then(round(false))
  run pOldFirstBlock = pStart.then(halted(2)).then(haltN(2)).then(reboot).then(round(false)).then(stallBlock).then(round(false))
  run pRestartInStallBackCap = pRebootInStallBack.then(stallBlock).then(restart).then(round(false))
    .then(stallN(HALF - 1)).then(round(false)).then(stallN(HALF))
  run pRebootBehindDrift = pStart.then(honestLag(0)).then(skew(-MAXERR)).then(rebootRound).then(honest(3))
  run pCappedGrant = pStall.then(stallBlock).then(reboot).then(round(false)).then(honestN(HALF - 1)).then(round(false)).then(honestLag(0))
  run pRestartInStallBackLate = pRebootInStallBack.then(stallBlock).then(restart).then(round(false))
    .then(stallN(HALF)).then(round(false)).then(stallN(HALF - 1))
  run pRebootLoopRestart = pRebootInStallBack.then(stalled(2)).then(stallBlock).then(rebootRound)
    .then(stallBlock).then(restart).then(round(false))
  run pRebootAhead = pStart.then(honestLag(0)).then(skew(EPS + 1)).then(rebootRound)
  run pRestartSameBlock = pStart.then(restart).then(round(false))
  run pRestartLoopInHalt = pStart.then(20.reps(_ => haltTick.then(restart).then(round(false))))
  run pBlockTrail = pStart
    .then(stallN(3)).then(honestLag(0)).then(stallN(2)).then(round(false))
    .then(stallBlock).then(honestLag(0)).then(stallN(4)).then(round(false))
  run pHaltLate = pBlockTrail.then(honestLag(0)).then(haltN(5)).then(round(false))
  run pRestartInLateHalt = pHaltLate.then(haltN(EPS)).then(restart).then(round(false))
    .then(haltN(HALF - EPS)).then(round(false)).then(haltN(HALF - 1))
  run pWallSlack = pStart.then(honestLag(1)).then(rebootRound).then(honestN(3)).then(stallN(2))
    .then(restart).then(round(false))
  run pCreditGrant = pStart.then(stallN(5)).then(rebootRound).then(honestLag(0)).then(stallN(2)).then(round(false))
  run pCreditRearmNoGrant = pStart.then(stallN(5)).then(rebootRound).then(honestLag(0)).then(stallN(5)).then(round(false))
    .then(stallN(2)).then(skew(-MAXERR)).then(rebootRound)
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
  run restartAfterWallTest = pRestartAfterWall.expect(fresh and not(ref.checked) and freshUntil == ref.c + TTL and inv)
    .then(honestN(HALF - 1)).expect(due and inv).then(round(false)).expect(fresh and ref.checked and inv)
  run oldFirstBlockTest = pOldFirstBlock.expect(not(fresh) and lastFailed and ref.elig and inv)
    .then(honestLag(0)).then(round(false)).expect(fresh and not(lastFailed) and inv)
    .then(honestN(HALF - 1)).then(round(false)).then(honest(2)).expect(fresh and ref.checked and inv)
  run restartAfterOldFirstBlockTest = pOldFirstBlock.then(honestLag(0)).then(restart).then(round(false))
    .expect(fresh and inv)
  run restartInStallBackCapTest = pRestartInStallBackCap.expect(not(fresh) and inv)
  run rebootTwiceRestartTest = pRebootLoopRestart.expect(not(fresh) and inv)
  run rebootBehindDriftTest = pRebootBehindDrift.expect(fresh and ref.checked and inv)
  run cappedGrantRoundTest = pCappedGrant.expect(fresh and not(ref.checked) and freshUntil == ref.c + TTL and due and inv)
    .then(round(false)).expect(fresh and ref.checked and inv)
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
  run restartSameBlockTest = pRestartSameBlock.expect(fresh and not(lastFailed) and ref.checked and freshUntil == c + TTL and inv)
  run restartSameHeadWithinSlackTest = pStart.then(haltN(EPS)).then(restart).then(round(false))
    .expect(fresh and not(lastFailed) and freshUntil == ref.c + TTL and inv)
    .then(haltN(HALF - EPS)).expect(due and c == ref.c + HALF and inv)
  run haltLateTest = pHaltLate.expect(fresh and ref.checked and ref.c == 25 and haltAt == 20 and inv)
  run restartInLateHaltTest = pRestartInLateHalt.expect(fresh and freshUntil == ref.c + TTL and now == 36 and inv)
    .then(round(false)).then(haltTick).expect(not(fresh) and now < haltAt + HALF + TTL and inv)
  run restartSameHeadPastSlackTest = pStart.then(haltN(EPS + 1)).then(restart).then(round(false))
    .expect(not(fresh) and lastFailed and failedTime and inv)
  run restartLoopInHaltTest = pRestartLoopInHalt.expect(not(fresh) and inv)
  run rebootSameHeadTest = pStart.then(reboot).then(round(false)).expect(not(fresh) and lastFailed and inv)
    .then(honestLag(0)).then(round(false)).expect(fresh and ref.wall and inv)
  run restartSameHeadAfterWallTest = pReboot.then(restart).then(round(false))
    .expect(fresh and not(ref.checked) and freshUntil == ref.c + TTL and inv)
  run restartSameHeadUncheckedTest = pReboot.then(honestLag(0)).then(rebootRound).then(restart).then(round(false))
    .expect(not(fresh) and lastFailed and not(ref.elig) and inv)
  run wallSlackTest = pWallSlack.expect(fresh and wallAt == now and bt == wallBt and freshUntil == ref.c + TTL and inv)
    .then(stallBlock).then(round(false)).expect(fresh and ref.checked and wallAt < 0 and freshUntil == c + TTL and inv)
    .then(stallN(HALF)).then(round(false)).then(stallN(HALF - 1)).expect(fresh and now == 25 and lastFailed and inv)
    .then(stallBlock).expect(not(fresh) and inv)
  run creditRearmTest = pCreditGrant.expect(fresh and not(ref.checked) and credit == 5 and wallAt == 15 and inv)
    .then(stallN(3)).then(round(false)).expect(fresh and ref.checked and wallAt < 0 and freshUntil == c + TTL and inv)
    .then(stallN(2)).then(skew(-MAXERR)).then(rebootRound).expect(fresh and wallAt == 20 and bt == wallBt and inv)
    .then(stallN(HALF)).then(round(false)).then(stallN(HALF - 1)).expect(fresh and now == 31 and inv)
    .then(stallBlock).expect(not(fresh) and inv)
  run stallCrawlRebootTest = pStart.then(stallBlock).then(5.reps(_ => crawlBlock)).then(round(false))
    .then(crawled(2)).then(skew(-10)).then(rebootRound).then(haltN(HALF)).then(round(false)).then(haltN(4))
    .expect(now == 35 and fresh and wallWin and inv)
  run longCrawlRebootTest = pStart.then(crawled(4)).then(skew(-15)).then(rebootRound).then(haltN(HALF)).then(round(false))
    .then(haltN(5)).expect(now == 42 and fresh and wallWin and inv)
  run creditRearmNoGrantTest = pCreditRearmNoGrant.expect(fresh and wallAt == 20 and credit == 7 and inv)
    .then(stallN(HALF)).then(round(false)).then(stallN(HALF - 1)).expect(fresh and now == 31 and inv)
    .then(stallBlock).expect(not(fresh) and inv)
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
  run caughtTest = pReboot.expect(not(fresh))
}
module mWallAfterWall {
  import freshness(MUTANTS = Set("wallAfterWall")).*
  run caughtTest = pRebootLoopBack.expect(not(invWallFrozen))
}
module mNoHeightCheck {
  import freshness(MUTANTS = Set("noHeightCheck")).*
  run caughtTest = pRebootInHaltBack.expect(fresh)
}
module mNowFromUnchecked {
  import freshness(MUTANTS = Set("nowFromUnchecked")).*
  run caughtTest = pOldFirstBlock.then(honestLag(0)).then(round(false)).then(honest(3)).expect(not(invLive))
}
module mNoWallRetry {
  import freshness(MUTANTS = Set("noWallRetry")).*
  run caughtTest = pOldFirstBlock.expect(not(lastFailed) and not(fresh))
}
module mNoSameBootWall {
  import freshness(MUTANTS = Set("noSameBootWall")).*
  run caughtTest = pRestartAfterWall.expect(not(fresh))
}
module mSameWallNoCap {
  import freshness(MUTANTS = Set("sameWallNoCap")).*
  run caughtTest = pRestartInStallBackLate.expect(not(invWallFrozen))
}
module mSameWallAnyBoot {
  import freshness(MUTANTS = Set("sameWallAnyBoot")).*
  run caughtTest = pRebootLoopRestart.expect(not(invWallFrozen))
}
module mNowWallOnly {
  import freshness(MUTANTS = Set("nowWallOnly")).*
  run caughtTest = pRebootBehindDrift.expect(not(invLive))
}
module mNoSameHead {
  import freshness(MUTANTS = Set("noSameHead")).*
  run caughtTest = pRestartSameBlock.expect(not(invHonestRetry))
}
module mSameHeadAnyBoot {
  import freshness(MUTANTS = Set("sameHeadAnyBoot")).*
  run caughtTest = pRebootInHaltBack.expect(fresh)
}
module mSameHeadNoTime {
  import freshness(MUTANTS = Set("sameHeadNoTime")).*
  run caughtTest = pStart.then(halted(4)).expect(not(invHalt))
}
module mSameHeadNoCap {
  import freshness(MUTANTS = Set("sameHeadNoCap")).*
  run caughtTest = pHaltLate.then(haltN(EPS)).then(restart).then(round(false))
    .then(haltN(HALF)).then(round(false)).then(haltN(HALF - 1)).expect(not(invHalt))
}
module mDueIgnoresCap {
  import freshness(MUTANTS = Set("dueIgnoresCap")).*
  run caughtTest = pCappedGrant.expect(fresh and not(due))
}
