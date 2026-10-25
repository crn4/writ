// Freshness model: one node, the chain head as seen through a quorum of anchors,
// block time that may trail, stall or halt, process restarts and device reboots.
// Time unit: 10 s. Assumptions: honest block time trails real time by at most LAG <= EPS;
// rounds run every HALF and may be retried after a failure; a round is instant;
// a quorum reply carries the current head (fewer than a third of the anchors are faulty).
// Out of scope: the light client, anchor set changes, Regenesis, a constant clock offset.
module freshness {
  const MUTANTS: Set[str]
  def mut(x: str): bool = MUTANTS.contains(x)

  pure val TTL = 6
  pure val HALF = 3
  pure val EPS = 1
  pure val LAG = 1
  pure val MAXT = 40

  type Ref = { ok: bool, h: int, t: int, c: int, boot: int, proc: int, checked: bool }
  pure val NOREF: Ref = { ok: false, h: 0, t: 0, c: 0, boot: 0, proc: 0, checked: false }

  var now: int
  var h: int
  var bt: int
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

  def c: int = now - bootAt
  def eps: int = if (mut("bigSlack")) HALF else if (mut("zeroSlack")) 0 else EPS
  def fresh: bool = freshUntil >= 0 and c < freshUntil
  def due: bool = lastNonce < 0 or c >= lastNonce + HALF
  def sameClock: bool = ref.ok and ref.boot == boot and (not(mut("restartIsReboot")) or ref.proc == proc)
  def heightOk: bool = not(ref.ok) or h > ref.h
  def timeOk: bool = mut("noTimeCheck") or not(sameClock) or bt >= ref.t + (c - ref.c) - eps
  def replaces: bool = not(sameClock) or mut("alwaysReplace") or c >= ref.c + HALF
  def grants: bool = if (not(sameClock)) mut("rebootGrants") else if (replaces) true else ref.checked

  action keepChain = all { now' = now, h' = h, bt' = bt, stallAt' = stallAt, crawlAt' = crawlAt, haltAt' = haltAt }

  action init = all {
    now' = 1, h' = 1, bt' = 1, stallAt' = -1, crawlAt' = -1, haltAt' = -1, faulty' = false,
    boot' = 0, bootAt' = 0, proc' = 0, ref' = NOREF, credit' = 0, freshUntil' = -1,
    lastNonce' = -1, lastFailed' = false, failedTime' = false,
  }

  action tick(nh: int, nbt: int, nstall: int, ncrawl: int, nhalt: int, bad: bool): bool = all {
    now < MAXT,
    lastNonce >= 0 and c + 1 <= lastNonce + HALF,
    now' = now + 1, h' = nh, bt' = nbt, stallAt' = nstall, crawlAt' = ncrawl, haltAt' = nhalt, faulty' = (faulty or bad),
    boot' = boot, bootAt' = bootAt, proc' = proc, ref' = ref, credit' = credit, freshUntil' = freshUntil,
    lastNonce' = lastNonce, lastFailed' = lastFailed, failedTime' = failedTime,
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
    all {
      lastFailed' = not(pass),
      failedTime' = (not(deny) and not(timeOk)),
      if (pass and replaces) all {
        ref' = { ok: true, h: h, t: bt, c: c, boot: boot, proc: proc, checked: sameClock },
        credit' = if (not(sameClock)) now - bt else if (now - bt <= LAG) 0 else credit,
      } else all { ref' = ref, credit' = credit },
      freshUntil' = if ((pass and grants) or (deny and mut("denyRenews"))) c + TTL else freshUntil,
    },
    faulty' = (faulty or deny),
    boot' = boot, bootAt' = bootAt, proc' = proc,
    keepChain,
  }

  action restart = all {
    proc' = proc + 1, freshUntil' = -1, lastNonce' = -1, lastFailed' = false, failedTime' = false,
    boot' = boot, bootAt' = bootAt, ref' = ref, credit' = credit, faulty' = faulty, keepChain,
  }
  action reboot = all {
    boot' = boot + 1, bootAt' = now, proc' = proc + 1, freshUntil' = -1, lastNonce' = -1, lastFailed' = false,
    failedTime' = false, ref' = ref, credit' = credit, faulty' = faulty, keepChain,
  }

  action step = any {
    honestBlock, stallBlock, crawlBlock, haltTick,
    round(false), round(true),
    restart, reboot,
  }

  // A saved round taken after a reboot may trail real time by the stall in progress (credit);
  // a later stall or halt then goes unnoticed for that much longer, until a round on a running chain.
  // invChecked alone guards against freshness from the reboot round itself.
  val invStall: bool = (stallAt >= 0 and fresh) implies now < stallAt + TTL + EPS + LAG + credit
  val invCrawl: bool = (crawlAt >= 0 and fresh) implies now < crawlAt + TTL + HALF + credit
  val invHalt: bool = (haltAt >= 0 and fresh) implies now < haltAt + HALF + TTL + credit
  val invHonestTime: bool = not(faulty) implies not(failedTime)
  val invHonestFresh: bool = (not(faulty) and lastNonce >= 0 and not(lastFailed) and not(due) and c >= 2 * HALF) implies fresh
  val invChecked: bool = fresh implies ref.checked
  val inv: bool = invStall and invCrawl and invHalt and invChecked and invHonestTime and invHonestFresh

  action stalled(n: int): bool = n.reps(_ => stallBlock.then(stallBlock).then(stallBlock).then(round(false)))
  action halted(n: int): bool = n.reps(_ => haltTick.then(haltTick).then(haltTick).then(round(false)))
  action honest(n: int): bool = n.reps(_ => honestBlock.then(honestBlock).then(honestBlock).then(round(false)))
  run pStart = init.then(round(false)).then(honest(1))
  run pHonest = pStart.then(honest(5))
  run pLag = pStart.then(honestLag(0)).then(honestLag(0)).then(honestLag(1)).then(round(false))
  run pStall = pStart.then(stalled(4))
  run pRebootInStall = pStall.then(reboot).then(round(false)).then(stalled(3))
  run pRestartLoop = pStart.then(12.reps(_ => stallBlock.then(restart).then(round(false))))
  run pRestartAfterBoot = pStart.then(reboot).then(round(false)).then(honest(2)).then(honestBlock).then(restart).then(round(false))
  run pRestartInHalt = pStart.then(haltTick).then(restart).then(round(false))
    .then(haltTick).then(haltTick).then(haltTick).then(round(false)).then(haltTick).then(haltTick)
  run pHalt = pStart.then(halted(3))
  run pCrawl = pStart.then(4.reps(_ => crawlBlock.then(crawlBlock).then(crawlBlock).then(round(false))))
  run pRebootInHalt = pHalt.then(reboot).then(round(false)).then(halted(2))
  run pDenied = pStart.then(4.reps(_ => honestBlock.then(honestBlock).then(honestBlock).then(round(true))))
}

module cleanf {
  import freshness(MUTANTS = Set()).*
  run honestTest = pHonest.expect(fresh and inv)
  run lagTest = pLag.expect(fresh and inv)
  run firstRoundSavesOnlyTest = init.then(round(false)).expect(not(fresh) and ref.ok and inv)
  run stallTest = pStall.expect(not(fresh) and inv)
  run rebootInStallTest = pRebootInStall.expect(not(fresh) and inv)
  run restartLoopTest = pRestartLoop.expect(not(fresh) and inv)
  run restartKeepsCheckTest = pRestartAfterBoot.expect(fresh and inv)
  run haltTest = pHalt.expect(not(fresh) and inv)
  run crawlTest = pCrawl.expect(not(fresh) and inv)
  run creditHaltTest = pStall.then(reboot).then(round(false))
    .then(stallBlock).then(stallBlock).then(stallBlock).then(round(true))
    .then(honestLag(0)).then(haltTick).then(haltTick).then(round(true))
    .then(haltTick).then(haltTick).then(haltTick).then(round(false))
    .then(haltTick).then(haltTick).then(haltTick).then(round(false)).then(haltTick).expect(inv)
  run creditDecaysTest = pStall.then(reboot).then(round(false)).then(honest(2)).expect(credit == 0 and inv)
  run rebootInHaltTest = pRebootInHalt.expect(not(fresh) and inv)
  run deniedTest = pDenied.expect(not(fresh) and inv)
  run haltRecoversTest = pHalt
    .then(stallBlock).then(honestBlock).then(honestBlock).then(round(false))
    .then(honest(1)).expect(fresh and inv)
  run rebootRecoversTest = pStart.then(reboot).then(round(false)).then(honest(1)).expect(not(fresh) and inv)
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
  run caughtTest = pRestartLoop.expect(not(inv))
}
module mRebootGrants {
  import freshness(MUTANTS = Set("rebootGrants")).*
  run caughtTest = pStall.then(reboot).then(round(false)).expect(not(inv))
}
module mRestartIsReboot {
  import freshness(MUTANTS = Set("restartIsReboot")).*
  run caughtTest = pRestartAfterBoot.expect(not(inv))
}
module mDenyRenews {
  import freshness(MUTANTS = Set("denyRenews")).*
  run caughtTest = pHalt.then(2.reps(_ => haltTick.then(haltTick).then(haltTick).then(round(true)))).expect(not(inv))
}
