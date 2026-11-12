// Freshness by the anchors' heartbeat (pulse) instead of empty blocks: one node, the chain head and
// the pulse as seen through the one anchor it asks, process restarts, device reboots and a device wall
// clock with any error (the adversary may set it at any time). A pulse is a certificate of more than
// 2/3 of the anchors over [head height, head hash, time]; its time `pt` is the largest T that signers
// with more than 2/3 of the power reach (anchorpulse.qnt: never newer than the commit of the next head).
// The node keeps the best offset `pt - c` of the boot in its saved round and refuses a pulse more than
// EPS behind it (a re-based check would let one anchor serving ever older pulses lag without bound). The anchor signs the
// node's nonce with the pulse, so only an anchor can serve an old pulse: the stall and crawl steps are
// such an anchor (or a faulty quorum), the halt is a quorum that no longer forms.
// The chain makes blocks only with operations (and at deadlines): while it is quiet the head stays and
// the pulse time moves (quietLag). An honest anchor stops signing pulses while an operation that can be
// included has waited longer than XG uncommitted (the guard); an operation that can never be included
// (poison) does not count. Consensus may get stuck while the anchors still reach each other (stuck):
// then pulses go on until the guard. The trusting period PT counts from the saved pulse: the node
// walks to a newer head only if its saved pulse is younger than PT.
// The light client is modelled only by its `now` (lcNow) and the bound it puts on a pulse's time
// (headOk, DRIFT). Time unit: 5 s. Assumptions: an honest pulse time trails real time by at most
// LAG <= EPS; an honest wall clock errs by at most TOL = EPS - LAG; DRIFT = 4 units is below HALF;
// rounds run every HALF, earlier when freshness would end before the next one, and may be retried
// after a failure; a round is instant.
// Out of scope: signatures, anchor set changes, Regenesis, which anchor the node asks.
module pulse {
  const MUTANTS: Set[str]
  def mut(x: str): bool = MUTANTS.contains(x)

  pure val TTL = 12
  pure val HALF = 6
  pure val EPS = 2
  pure val LAG = 1
  pure val TOL = EPS - LAG
  pure val MAXERR = 60
  pure val DRIFT = 4
  pure val MAXT = 200
  pure val XG = 4
  pure val PT = 50
  pure val DL = 140
  pure val K = 20

  type Ref = { ok: bool, h: int, t: int, c: int, best: int, cb: int, conf: bool, boot: int, proc: int, checked: bool, elig: bool, wall: bool }
  pure val NOREF: Ref = { ok: false, h: 0, t: 0, c: 0, best: 0, cb: 0, conf: false, boot: 0, proc: 0, checked: false, elig: false, wall: false }

  var now: int
  var h: int
  var pt: int
  var ptSince: int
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
  var wallPt: int
  var wallAge: int
  var wallBad: bool
  var liveAt: int
  var startAt: int
  var byWall: bool
  var aheadBad: bool
  var behindBad: bool
  var pendingAt: int
  var stuckAt: int
  var poisonAt: int
  var blockAt: int
  var refAt: int
  var oldWalk: bool
  var wallEp: int
  var human: bool
  var top: int
  var grantPt: int
  var gained: int
  var driftC: int
  var slowC: int
  var slowNext: bool
  var slowed: int
  var grantC: int
  var grantCb: int
  var grantCredit: int

  def c: int = now - bootAt
  def eps: int = if (mut("bigSlack")) HALF else if (mut("zeroSlack")) 0 else EPS
  def fresh: bool = freshUntil >= 0 and c < freshUntil
  def dueAt(x: int): bool = x >= lastNonce + HALF or (not(mut("dueIgnoresCap")) and not(lastFailed) and freshUntil >= 0 and x < freshUntil and x + HALF >= freshUntil)
  def due: bool = lastNonce < 0 or dueAt(c)
  def sameClock: bool = ref.ok and ref.boot == boot and (not(mut("restartIsReboot")) or ref.proc == proc)
  def sameHead: bool = h == ref.h and pt == ref.t and not(mut("noSameHead")) and (sameClock or mut("sameHeadAnyBoot"))
  def quietOk: bool = h == ref.h and (pt > ref.t or mut("quietAnyTime")) and not(mut("noQuiet"))
  def heightOk: bool = mut("noHeightCheck") or not(ref.ok) or h > ref.h or quietOk or sameHead
  def guardOn: bool = (pendingAt >= 0 and now >= pendingAt + XG and not(mut("noGuard")))
    or (poisonAt >= 0 and now >= poisonAt + XG and mut("guardPoison"))
    or (blockAt < DL and now >= DL + XG and not(mut("noDeadlineGuard")))
  def deadlineDue: bool = blockAt < DL and now + 1 >= DL
  def pOld: bool = if (mut("pFromBlock")) lcNow - blockAt >= PT
    else not(mut("noP")) and ref.ok and h > ref.h and (if (mut("pWall")) now + clockErr else lcNow) - ref.t >= PT
  def timeOk: bool = mut("noTimeCheck") or not(sameClock) or (mut("sameHeadNoTime") and sameHead) or (mut("quietNoTime") and quietOk) or pt >= (if (mut("rebase")) ref.t - ref.c else ref.best) + c - eps - allow
  // The continuous clock may run fast by up to one unit per K (a ppm rate): the allowance grows with the
  // time since the best pulse, so an honest node is not starved by drift, and an anchor gains that much.
  def allow: int = if (mut("noDrift")) 0 else if (mut("allowTriple")) 3 * ((c - ref.cb) / K)
    else if (mut("allowFromBoot")) c / K else (c - ref.cb) / K
  def replaces: bool = not(sameClock) or mut("alwaysReplace") or c >= ref.c + HALF
  def wallFirst: bool = not(sameClock) and (mut("wallAfterWall") or not(ref.ok) or ref.checked)
  def wallSame: bool = sameClock and not(ref.checked) and not(mut("noSameBootWall")) and (mut("sameWallAnyBoot") or ref.elig)
  def wallOk: bool = mut("noWallCheck") or (pt >= now + clockErr - eps and (not(ref.ok) or pt >= ref.t))
  def walls: bool = not(mut("noWallPath")) and (wallFirst or wallSame) and wallOk
  def confirmed: bool = sameClock and (ref.conf or mut("noConf"))
  // A boot's base counts only once a round of the boot passed the wall check (conf): until then a round
  // grants only if it passes that check itself, so a stale first round cannot become the base that the
  // continuous-clock check then measures from.
  def grants: bool = (confirmed or wallOk) and (if (not(sameClock)) mut("rebootGrants") or walls else if (replaces) true else ref.checked or walls)
  // The cap on a same-head round (sameHead) is kept from freshness.qnt but is equivalent here: the
  // best-offset check already holds such a round within EPS of the boot's best pulse (no trace of
  // sameHeadNoCap breaks inv in 300k runs).
  def capped: bool = (not(ref.checked) and not(mut("sameWallNoCap"))) or (sameHead and not(mut("sameHeadNoCap")))
  def until: int = if (sameClock and not(replaces) and capped) ref.c + TTL else c + TTL
  // The light client's `now` runs from the boot's best pulse (not the last saved one, which an anchor may
  // have made trail by up to the allowance), plus the drift allowance for a slow continuous clock.
  def projected: int = if (mut("nowFromSaved")) ref.t + (c - ref.c) + (c - ref.c) / K
    else ref.best + c + (if (mut("noSlowNow")) 0 else if (mut("nowCbSaved")) (c - ref.c) / K else (c - ref.cb) / K)
  def wallNow: int = if (ref.ok and ref.t > now + clockErr) ref.t else now + clockErr
  // Requiring a checked saved round here is kept from freshness.qnt but equivalent under conf: a
  // confirmed base passed the wall check, so its projection is within EPS of the wall clock (no trace of
  // nowFromUnchecked breaks inv in 200k runs).
  def lcNow: int = if (sameClock and c >= ref.c and (ref.checked or mut("nowFromUnchecked")) and confirmed) projected
    else if (sameClock and c >= ref.c and not(mut("nowWallOnly"))) max2(projected, wallNow)
    else wallNow
  def headOk: bool = pt <= lcNow + DRIFT
  def abs(x: int): int = if (x < 0) -x else x

  action keepChain = all { now' = now, h' = h, pt' = pt, ptSince' = ptSince, stallAt' = stallAt, crawlAt' = crawlAt, haltAt' = haltAt }
  action keepNew = all { top' = top, grantPt' = grantPt, slowNext' = slowNext, pendingAt' = pendingAt, stuckAt' = stuckAt, poisonAt' = poisonAt, blockAt' = blockAt, refAt' = refAt, oldWalk' = oldWalk }
  action keepWall = all { wallEp' = wallEp, wallAt' = wallAt, wallPt' = wallPt, wallAge' = wallAge, wallBad' = wallBad, liveAt' = liveAt, startAt' = startAt, byWall' = byWall, aheadBad' = aheadBad, behindBad' = behindBad }

  action init = all {
    now' = 1, h' = 1, pt' = 1, ptSince' = 1, stallAt' = -1, crawlAt' = -1, haltAt' = -1, faulty' = false,
    boot' = 0, bootAt' = 0, proc' = 0, ref' = NOREF, credit' = 0, freshUntil' = -1,
    lastNonce' = -1, lastFailed' = false, failedTime' = false,
    clockErr' = 0, badClock' = false, firstOk' = true, wallAt' = -1, wallPt' = 0, wallAge' = 0, wallBad' = false,
    liveAt' = 1, startAt' = 1, byWall' = false, aheadBad' = false, behindBad' = false,
    pendingAt' = -1, stuckAt' = -1, poisonAt' = -1, blockAt' = 1, refAt' = 0, oldWalk' = false, wallEp' = -1, human' = false, top' = 1, grantPt' = 0, gained' = 0, driftC' = 0, slowC' = 0, slowNext' = false, slowed' = 0, grantC' = 0, grantCb' = 0, grantCredit' = 0,
  }

  action tick(nh: int, npt: int, ntop: int, nb: int, nstall: int, ncrawl: int, nhalt: int, bad: bool): bool = all {
    now < MAXT,
    top' = ntop, grantPt' = grantPt, gained' = gained, driftC' = driftC, slowC' = slowC, slowNext' = false,
    slowed' = if (slowNext) slowed + 1 else slowed, grantC' = grantC, grantCb' = grantCb, grantCredit' = grantCredit,
    pendingAt' = if (nb > blockAt and stuckAt < 0) -1 else pendingAt, stuckAt' = stuckAt, poisonAt' = poisonAt,
    blockAt' = nb, refAt' = refAt, oldWalk' = oldWalk,
    lastNonce >= 0 and not(dueAt(c)),
    now' = now + 1, h' = nh, pt' = npt, ptSince' = if (npt != pt) now + 1 else ptSince,
    stallAt' = nstall, crawlAt' = ncrawl, haltAt' = nhalt, faulty' = (faulty or bad),
    boot' = boot, bootAt' = if (slowNext) bootAt + 1 else bootAt, proc' = proc, ref' = ref, credit' = credit, freshUntil' = freshUntil,
    lastNonce' = lastNonce, lastFailed' = lastFailed, failedTime' = failedTime,
    clockErr' = clockErr, badClock' = badClock, firstOk' = firstOk,
    wallAt' = wallAt, wallPt' = wallPt, wallAge' = wallAge, wallBad' = wallBad, startAt' = startAt, byWall' = byWall, aheadBad' = aheadBad, behindBad' = behindBad,
    liveAt' = if (bad) -1 else if (liveAt < 0) now + 1 else liveAt, wallEp' = wallEp, human' = human,
  }
  def live(lag: int): int = if (guardOn) top else if (top > now + 1 - lag) top else now + 1 - lag
  def min2(a: int, b: int): int = if (a < b) a else b
  action honestLag(lag: int): bool = all { stuckAt < 0, tick(h + 1, live(lag), live(lag), now + 1 - lag, -1, -1, -1, false) }
  def made: bool = (pendingAt >= 0 or deadlineDue) and stuckAt < 0
  action quietLag(lag: int): bool = tick(if (made) h + 1 else h, live(lag), live(lag), if (made) now + 1 - lag else blockAt, -1, -1, -1, stuckAt >= 0)
  action quietCrawl = tick(h, min2(if (now % 3 == 0) pt + 1 else pt, live(0)), live(0), if (made) now + 1 else blockAt, stallAt, if (crawlAt < 0) now + 1 else crawlAt, -1, true)
  action crawl23 = tick(h + 1, min2(if (now % 3 != 0) pt + 1 else pt, live(0)), live(0), if (made) now + 1 else blockAt, stallAt, if (crawlAt < 0) now + 1 else crawlAt, -1, true)
  action quietCrawl23 = tick(h, min2(if (now % 3 != 0) pt + 1 else pt, live(0)), live(0), if (made) now + 1 else blockAt, stallAt, if (crawlAt < 0) now + 1 else crawlAt, -1, true)
  action honestBlock = nondet lag = 0.to(LAG).oneOf() any { honestLag(lag), quietLag(lag) }
  action replayBlock = tick(h + 1, min2(pt + 1, live(0)), live(0), if (made) now + 1 else blockAt, stallAt, crawlAt, -1, true)
  action quietReplay = tick(h, min2(pt + 1, live(0)), live(0), if (made) now + 1 else blockAt, stallAt, crawlAt, -1, true)
  action stallBlock = tick(h + 1, pt, live(0), if (made) now + 1 else blockAt, if (stallAt < 0) now + 1 else stallAt, crawlAt, -1, true)
  action crawlBlock = tick(h + 1, min2(if (now % 3 == 0) pt + 1 else pt, live(0)), live(0), if (made) now + 1 else blockAt, stallAt, if (crawlAt < 0) now + 1 else crawlAt, -1, true)
  action haltTick = tick(h, pt, top, blockAt, stallAt, crawlAt, if (haltAt < 0) now else haltAt, true)

  action round(deny: bool): bool = all {
    due or lastFailed,
    lastNonce' = c,
    val pass = not(deny) and heightOk and timeOk and headOk and not(pOld)
    val wallGrant = pass and grants and not(sameClock and (replaces or ref.checked))
    val saved = if (pass and replaces) { ok: true, h: h, t: pt, c: c, best: if (sameClock and ref.best > pt - c) ref.best else pt - c, cb: if (sameClock and ref.best > pt - c) ref.cb else c, conf: (sameClock and ref.conf) or wallOk, boot: boot, proc: proc, checked: sameClock,
      elig: not(sameClock) and wallFirst, wall: not(sameClock) and walls } else ref
    val pending = not(saved.checked) and saved.boot == boot
    val vouched = pass and replaces and sameClock and c >= ref.c + HALF and pt >= ref.best + c - EPS - allow
    all {
      lastFailed' = (not(pass) or (not(mut("noWallRetry")) and not(grants) and (pending or not(saved.conf)))),
      failedTime' = (not(deny) and not(timeOk)),
      ref' = saved,
      if (pass and replaces) credit' = (if (not(sameClock)) now - pt else if (now - pt - LAG < credit) max2(0, now - pt - LAG) else credit)
      else credit' = credit,
      freshUntil' = if (pass and grants) until else if (deny and mut("denyRenews")) c + TTL else freshUntil,
      if (wallGrant and now - pt > LAG and not(wallAt >= 0 and pt == wallPt)) all {
        wallAt' = now, wallPt' = pt, wallAge' = now - ptSince, wallBad' = abs(clockErr) > TOL,
      } else all { wallAt' = if (vouched) -1 else wallAt, wallPt' = wallPt, wallAge' = wallAge, wallBad' = wallBad },
      liveAt' = if (deny) -1 else liveAt,
      wallEp' = if (wallGrant and now - pt > LAG and wallEp < 0) now else if (vouched) -1 else wallEp,
      grantPt' = if (pass and grants) pt else grantPt,
      grantC' = if (pass and grants) c else grantC,
      grantCb' = if (pass and grants) (if (sameClock) ref.cb else c) else grantCb, slowed' = slowed,
      grantCredit' = if (pass and grants) (if (replaces) (if (not(sameClock)) now - pt else if (now - pt - LAG < credit) max2(0, now - pt - LAG) else credit) else credit) else grantCredit,
      human' = (human or (not(deny) and pOld and not(mut("pFromBlock")))),
      byWall' = if (pass and grants) (if (not(sameClock)) walls else not(replaces or ref.checked)) else byWall,
      aheadBad' = aheadBad,
      behindBad' = (behindBad or (clockErr < -TOL and (now - pt > LAG or (not(sameClock) and not(headOk))))),
      refAt' = if (pass and replaces) now else refAt,
      oldWalk' = (oldWalk or (pass and ref.ok and h > ref.h and now - refAt >= PT + TOL + 2 and (sameClock or not(badClock)))),
    },
    faulty' = (faulty or deny),
    boot' = boot, bootAt' = bootAt, proc' = proc, clockErr' = clockErr, badClock' = badClock, firstOk' = firstOk,
    startAt' = startAt, keepChain,
    pendingAt' = pendingAt, stuckAt' = stuckAt, poisonAt' = poisonAt, blockAt' = blockAt, top' = top, gained' = gained, driftC' = driftC, slowC' = slowC, slowNext' = slowNext,
  }

  action restart = all {
    proc' = proc + 1, freshUntil' = -1, lastNonce' = -1, lastFailed' = false, failedTime' = false,
    boot' = boot, bootAt' = bootAt, ref' = ref, credit' = credit, faulty' = faulty,
    clockErr' = clockErr, badClock' = badClock,
    firstOk' = (firstOk and (not(ref.ok) or ref.checked or (ref.elig and ref.boot == boot))),
    wallAt' = wallAt, wallPt' = wallPt, wallAge' = wallAge, wallBad' = wallBad, liveAt' = liveAt, startAt' = now, byWall' = false, aheadBad' = aheadBad, behindBad' = behindBad, keepChain, keepNew, wallEp' = wallEp, human' = human, gained' = gained, driftC' = driftC, slowC' = slowC, slowed' = slowed, grantC' = grantC, grantCb' = grantCb, grantCredit' = grantCredit,
  }
  action reboot = all {
    boot' = boot + 1, bootAt' = now, proc' = proc + 1, freshUntil' = -1, lastNonce' = -1, lastFailed' = false,
    failedTime' = false, ref' = ref, credit' = credit, faulty' = faulty,
    clockErr' = clockErr, badClock' = badClock, firstOk' = (not(ref.ok) or ref.checked),
    wallAt' = wallAt, wallPt' = wallPt, wallAge' = wallAge, wallBad' = wallBad, liveAt' = liveAt, startAt' = now, byWall' = false, aheadBad' = aheadBad, behindBad' = behindBad, keepChain, keepNew, wallEp' = wallEp, human' = human, gained' = 0, driftC' = 0, slowC' = 0, slowed' = 0, grantC' = grantC, grantCb' = grantCb, grantCredit' = grantCredit,
  }
  action skew(e: int): bool = all {
    clockErr' = e, badClock' = (badClock or abs(e) > TOL), aheadBad' = (aheadBad or e > TOL), behindBad' = behindBad,
    now' = now, h' = h, pt' = pt, ptSince' = ptSince, stallAt' = stallAt, crawlAt' = crawlAt, haltAt' = haltAt,
    faulty' = faulty, boot' = boot, bootAt' = bootAt, proc' = proc, ref' = ref, credit' = credit,
    freshUntil' = freshUntil, lastNonce' = lastNonce, lastFailed' = lastFailed, failedTime' = failedTime,
    firstOk' = firstOk, wallAt' = wallAt, wallPt' = wallPt, wallAge' = wallAge, wallBad' = wallBad, liveAt' = liveAt, startAt' = startAt, byWall' = byWall, keepNew, wallEp' = wallEp, human' = human, gained' = gained, driftC' = driftC, slowC' = slowC, slowed' = slowed, grantC' = grantC, grantCb' = grantCb, grantCredit' = grantCredit,
  }

  action world(p: int, s: int, q: int): bool = all {
    top' = top, grantPt' = grantPt, gained' = gained, driftC' = driftC, slowC' = slowC, slowNext' = slowNext, pendingAt' = p, stuckAt' = s, poisonAt' = q, blockAt' = blockAt, refAt' = refAt, oldWalk' = oldWalk,
    now' = now, h' = h, pt' = pt, ptSince' = ptSince, stallAt' = stallAt, crawlAt' = crawlAt, haltAt' = haltAt,
    faulty' = faulty, boot' = boot, bootAt' = bootAt, proc' = proc, ref' = ref, credit' = credit,
    freshUntil' = freshUntil, lastNonce' = lastNonce, lastFailed' = lastFailed, failedTime' = failedTime,
    clockErr' = clockErr, badClock' = badClock, firstOk' = firstOk, keepWall, human' = human, slowed' = slowed, grantC' = grantC, grantCb' = grantCb, grantCredit' = grantCredit,
  }
  action drift = all {
    driftC + K <= c, not(slowNext),
    bootAt' = bootAt - 1, gained' = gained + 1, driftC' = c + 1, slowC' = slowC, slowNext' = slowNext,
    top' = top, grantPt' = grantPt, pendingAt' = pendingAt, stuckAt' = stuckAt, poisonAt' = poisonAt, blockAt' = blockAt,
    refAt' = refAt, oldWalk' = oldWalk, now' = now, h' = h, pt' = pt, ptSince' = ptSince, stallAt' = stallAt,
    crawlAt' = crawlAt, haltAt' = haltAt, faulty' = faulty, boot' = boot, proc' = proc, ref' = ref, credit' = credit,
    freshUntil' = freshUntil, lastNonce' = lastNonce, lastFailed' = lastFailed, failedTime' = failedTime,
    clockErr' = clockErr, badClock' = badClock, firstOk' = firstOk, keepWall, human' = human, slowed' = slowed, grantC' = grantC, grantCb' = grantCb, grantCredit' = grantCredit,
  }
  action slow = all {
    slowC + K <= c, not(slowNext),
    slowNext' = true, slowC' = c, driftC' = driftC, gained' = gained,
    top' = top, grantPt' = grantPt, pendingAt' = pendingAt, stuckAt' = stuckAt, poisonAt' = poisonAt, blockAt' = blockAt,
    refAt' = refAt, oldWalk' = oldWalk, now' = now, h' = h, pt' = pt, ptSince' = ptSince, stallAt' = stallAt,
    crawlAt' = crawlAt, haltAt' = haltAt, faulty' = faulty, boot' = boot, bootAt' = bootAt, proc' = proc, ref' = ref,
    credit' = credit, freshUntil' = freshUntil, lastNonce' = lastNonce, lastFailed' = lastFailed, failedTime' = failedTime,
    clockErr' = clockErr, badClock' = badClock, firstOk' = firstOk, keepWall, human' = human, slowed' = slowed, grantC' = grantC, grantCb' = grantCb, grantCredit' = grantCredit,
  }
  action submit = all { pendingAt < 0, world(now, stuckAt, poisonAt) }
  action submitPoison = all { poisonAt < 0, world(pendingAt, stuckAt, now) }
  action stuck = all { stuckAt < 0, world(pendingAt, now, poisonAt) }

  action step = any {
    honestBlock, stallBlock, crawlBlock, quietCrawl, crawl23, quietCrawl23, replayBlock, quietReplay, haltTick, drift, slow, submit, submitPoison, stuck,
    nondet deny = Set(false, true).oneOf() round(deny),
    restart, reboot,
    nondet e = (-MAXERR).to(MAXERR).oneOf() skew(e),
  }

  // A saved round taken after a reboot may trail real time by the stall in progress (credit). The first round
  // after a reboot grants only against the wall clock (wallAt, wallPt: the latest such grant on a stale pulse
  // time, one that trails real time by more than LAG; a repeat on the marked pulse time does not move it, a
  // vouched replacement clears it): with an honest clock only on a pulse at most EPS + TOL old
  // (invWallHonest); with any clock, while the pulse time stays where it was, for at most TTL + 1 (one slowed
  // tick, see DT) until a replacing round passes the continuous-clock check (invWallFrozen). The first wall
  // grant of an episode (wallEp: from a wall grant on a stale time until a vouched round) may rest on a time
  // the adversary moved on during a stall or crawl; it lasts at most TTL + 1 (the residual of
  // docs/freshness.md), so each bound also admits that one window (wallWin).
  // Slack for drift charged to the grant: the allowance it used, the slowed ticks of the boot, one unit.
  // The allowance is recomputed from the grant's c and best's c (ghosts), not taken from `allow`, so a wrong
  // allowance shows. One slowed tick fits in a wall window at most, since K > TTL.
  def DT: int = (grantC - grantCb) / K + slowed + 1
  def wallWin: bool = wallEp >= 0 and now < wallEp + TTL + 1
  // The pulse a fresh node last relied on is at most EPS + LAG plus the credit behind real time at the
  // grant, so a block committed after it stays hidden at most that plus TTL, whatever pace an anchor
  // serves older pulses at (the stall and crawl steps; no anchor can serve a pulse newer than `top`, the
  // latest one the quorum signed). invStall and invCrawl of freshness.qnt measure from the adversary's
  // start, which a crawl at any pace below real time makes meaningless; invAge replaces them. invHalt
  // stays: a halt freezes `top`, and it bounds the node from the halt with the live credit.
  val invAge: bool = fresh implies (now < grantPt + TTL + EPS + LAG + grantCredit + DT or wallWin)
  // With an honest clock the relied-on pulse is never older than the wall check admits.
  val invAgeHonest: bool = (fresh and not(badClock)) implies (now < grantPt + TTL + 2 * EPS + LAG + TOL + DT or wallWin)
  val invHalt: bool = (haltAt >= 0 and fresh) implies (now < haltAt + HALF + TTL + credit + DT or wallWin)
  val invHonestTime: bool = not(faulty) implies not(failedTime)
  val invHonestFresh: bool = (not(faulty) and lastNonce >= 0 and not(lastFailed) and not(due) and c >= 2 * HALF) implies fresh
  val invHonestFirst: bool = (not(faulty) and not(badClock) and firstOk and lastNonce >= 0 and not(lastFailed)) implies fresh
  val invHonestRetry: bool = (not(faulty) and not(badClock) and firstOk and lastNonce >= 0 and ref.boot == boot) implies not(lastFailed)
  val invChecked: bool = fresh implies (ref.checked or (byWall and ref.elig))
  val invWallHonest: bool = (wallAt >= 0 and not(wallBad)) implies wallAge <= EPS + TOL
  val invWallFrozen: bool = (wallAt >= 0 and pt == wallPt and fresh) implies now < wallAt + TTL + 1
  val invLive: bool = (not(human) and not(aheadBad) and not(behindBad) and liveAt >= 0 and now >= max2(liveAt, startAt) + 2 * HALF + 2) implies fresh
  // An operation that can be included but waits on a stuck chain stops the pulses after XG; the node
  // is then stale as after a halt at that moment. A node never walks to a newer head from a saved
  // pulse older than the trusting period (with an honest clock; TOL covers the wall clock after a boot).
  val invPending: bool = (pendingAt >= 0 and stuckAt >= 0 and fresh) implies (now < pendingAt + XG + HALF + TTL + credit + DT or wallWin)
  val invP: bool = not(oldWalk)
  // A deadline of the state (DL) reaches the head's block time, or the node goes stale as after a halt at
  // DL + XG: on a stuck chain the anchors stop the pulses once the deadline is XG overdue.
  val invDeadline: bool = (blockAt < DL and fresh) implies (now < DL + XG + HALF + TTL + credit + DT or wallWin)
  val inv: bool = invAge and invAgeHonest and invHalt and invChecked and invHonestTime and invHonestFresh
    and invHonestFirst and invHonestRetry and invWallHonest and invWallFrozen and invLive and invPending and invP and invDeadline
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
  action quietN(k: int): bool = k.reps(_ => quietLag(0))
  action quietR(n: int): bool = n.reps(_ => quietN(HALF).then(round(false)))
  run pQuiet = pStart.then(quietR(24))
  action qcrawled(n: int): bool = n.reps(_ => HALF.reps(_ => quietCrawl).then(round(false)))
  run pStaleBase = pStart.then(stalled(4)).then(stallBlock).then(rebootRound).then(HALF.reps(_ => crawl23)).then(round(false))
  run pReplay = pStart.then(stalled(4)).then(stallBlock).then(rebootRound).then(12.reps(_ => HALF.reps(_ => replayBlock).then(round(false))))
  run pDrift = pStart.then(4.reps(_ => honest(3).then(drift).then(honestN(HALF - 1)).then(round(false)))).then(honest(2))
  run pSlowOffline = pStart.then(5.reps(_ => 4.reps(_ => quietN(HALF).then(round(true))).then(slow))).then(quietR(2))
  run pCrawl23 = pStart.then(15.reps(_ => HALF.reps(_ => crawl23).then(round(false))))
  run pQuietCrawl = pStart.then(quietR(1)).then(qcrawled(4))
  run pStuckDeadline = pStart.then(stuck).then(quietR(26))
  run pOfflineBack = pStart.then(9.reps(_ => honestN(HALF).then(round(true)))).then(skew(-MAXERR)).then(honestLag(0)).then(round(false))
  run pStuckPending = pStart.then(stuck).then(submit).then(quietR(5))
  run pPoison = pStart.then(submitPoison).then(quietR(6))
  run pOffline = pStart.then(9.reps(_ => honestN(HALF).then(round(true)))).then(honestLag(0)).then(round(false))
  run pQuietOffline = pStart.then(9.reps(_ => quietN(HALF).then(round(true)))).then(quietLag(0)).then(round(false))
  action lag1R(n: int): bool = n.reps(_ => HALF.reps(_ => honestLag(1)).then(round(false)))
  action repR(n: int): bool = n.reps(_ => HALF.reps(_ => replayBlock).then(round(false)))
  run pSlowTrail = pStart.then(stallN(2)).then(4.reps(_ => replayBlock)).then(round(false)).then(repR(2))
    .then(5.reps(_ => slow.then(stallBlock).then(repR(4))))
  run pSlowWall = pStart.then(stallBlock).then(reboot).then(round(true))
    .then(3.reps(_ => stallN(HALF).then(round(true)))).then(stallN(2)).then(slow).then(stallBlock)
    .then(stallN(4)).then(round(true)).then(stallN(HALF)).then(skew(-40)).then(round(false))
}

module cleanpu {
  import pulse(MUTANTS = Set()).*
  run honestTest = pHonest.expect(fresh and inv)
  run lagTest = pLag.expect(fresh and inv)
  run firstStartTest = init.then(round(false)).expect(fresh and ref.wall and not(ref.checked) and inv)
  run firstStartAheadTest = init.then(skew(EPS + 1)).then(round(false)).expect(not(fresh) and ref.ok and inv)
    .then(honest(1)).expect(not(fresh) and ref.checked and not(ref.conf) and aheadBad and inv)
    .then(skew(0)).then(honest(1)).expect(fresh and ref.conf and inv)
  run rebootTest = pReboot.expect(fresh and ref.wall and inv)
    .then(honest(1)).expect(fresh and ref.checked and inv)
  run rebootAheadTest = pRebootAhead.expect(not(fresh) and ref.ok and inv)
    .then(honest(1)).expect(not(fresh) and ref.checked and aheadBad and inv)
    .then(skew(0)).then(honest(1)).expect(fresh and ref.conf and inv)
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
  run haltLateTest = pHaltLate.expect(not(fresh) and lastFailed and failedTime and haltAt == 20 and inv)
  run restartInLateHaltTest = pRestartInLateHalt.expect(not(fresh) and now == 36 and inv)
    .then(round(false)).then(haltTick).expect(not(fresh) and inv)
  run restartSameHeadPastSlackTest = pStart.then(haltN(EPS + 1)).then(restart).then(round(false))
    .expect(not(fresh) and lastFailed and failedTime and inv)
  run restartLoopInHaltTest = pRestartLoopInHalt.expect(not(fresh) and inv)
  run rebootSameHeadTest = pStart.then(reboot).then(round(false)).expect(not(fresh) and lastFailed and inv)
    .then(honestLag(0)).then(round(false)).expect(fresh and ref.wall and inv)
  run restartSameHeadAfterWallTest = pReboot.then(restart).then(round(false))
    .expect(fresh and not(ref.checked) and freshUntil == ref.c + TTL and inv)
  run restartSameHeadUncheckedTest = pReboot.then(honestLag(0)).then(rebootRound).then(restart).then(round(false))
    .expect(not(fresh) and lastFailed and not(ref.elig) and inv)
  run wallSlackTest = pWallSlack.expect(fresh and wallAt == now and pt == wallPt and freshUntil == ref.c + TTL and inv)
    .then(stallBlock).then(round(false)).expect(fresh and ref.checked and wallAt < 0 and freshUntil == c + TTL and inv)
    .then(stallN(HALF)).then(round(false)).then(stallN(HALF - 1)).expect(fresh and now == 25 and lastFailed and inv)
    .then(stallBlock).expect(not(fresh) and inv)
  run creditRearmTest = pCreditGrant.expect(fresh and not(ref.checked) and credit == 5 and wallAt == 15 and inv)
    .then(stallN(3)).then(round(false)).expect(fresh and ref.checked and wallAt < 0 and not(ref.conf) and inv)
    .then(round(false)).then(stalled(2)).expect(not(fresh) and inv)
  run creditRearmNoGrantTest = pCreditRearmNoGrant.expect(fresh and wallAt == 20 and credit == 7 and inv)
    .then(stallN(HALF)).then(round(false)).then(stallN(HALF - 1)).expect(fresh and now == 31 and inv)
    .then(stallBlock).expect(not(fresh) and inv)
  run quietTest = pQuiet.expect(fresh and h == 8 and ref.h == 8 and blockAt >= DL and now > PT and inv)
  run stallCrawlRebootTest = pStart.then(stallBlock).then(5.reps(_ => crawlBlock)).then(round(false))
    .then(crawled(2)).then(skew(-10)).then(rebootRound).then(haltN(HALF)).then(round(false)).then(haltN(4))
    .expect(now == 35 and fresh and wallWin and inv)
  run crawlAfterGuardTest = pStart.then(stuck).then(submit).then(quietN(4)).then(crawlBlock).then(crawlBlock).then(round(false))
    .then(crawled(3)).then(skew(-11)).then(rebootRound).then(quietLag(0)).then(quietN(5)).then(round(false)).then(quietN(5))
    .expect(now == 42 and not(fresh) and inv)
  run staleBaseTest = pStaleBase.expect(not(fresh) and not(ref.conf) and inv).then(honest(2)).expect(fresh and ref.conf and inv)
  run replayTest = pReplay.expect(not(fresh) and inv)
  run driftTest = pDrift.expect(fresh and gained == 4 and inv)
  run slowOfflineTest = pSlowOffline.expect(fresh and h == ref.h and inv)
  run laggedSaveTest = pStart.then(10.reps(_ => HALF.reps(_ => honestLag(1)).then(round(false))))
    .then(honestLag(1)).then(honestLag(1)).then(stallN(4)).then(round(false))
    .then(honestN(HALF)).then(round(false)).expect(fresh and inv)
  run grantCreditTest = pStall.then(stallBlock).then(rebootRound).then(skew(-30)).then(round(false))
    .then(skew(3)).then(honestN(HALF)).then(round(false)).expect(inv)
  run slowTrailTest = pSlowTrail.expect(slowed == 5 and inv).then(honest(3)).expect(fresh and inv)
  run slowWallTest = pSlowWall.expect(fresh and wallAt == now and slowed == 1 and inv)
    .then(stallN(HALF)).then(round(true)).then(stallN(4)).then(slow).then(stallBlock).then(stallBlock)
    .expect(fresh and now == wallAt + TTL and inv).then(stallBlock).expect(not(fresh) and inv)
  run crawl23Test = pCrawl23.expect(not(fresh) and inv)
  run quietCrawl23Test = pStart.then(15.reps(_ => HALF.reps(_ => quietCrawl23).then(round(false)))).expect(not(fresh) and inv)
  run recoverAfterDeadlineTest = pStart.then(quietR(17)).then(halted(6)).then(haltTick).expect(guardOn)
    .then(quietN(5)).then(round(false)).then(quietR(3)).expect(fresh and blockAt >= DL and not(human) and inv)
  run quietCrawlTest = pQuietCrawl.expect(not(fresh) and inv)
  run stuckDeadlineTest = pStuckDeadline.expect(not(fresh) and blockAt < DL and inv)
  run offlineBackTest = pOfflineBack.expect(lastFailed and ref.h == 7 and inv)
  run quietRebootTest = pStart.then(quietR(2)).then(quietLag(0)).then(rebootRound).expect(fresh and ref.wall and inv)
    .then(quietR(1)).expect(fresh and ref.checked and inv)
  run quietRestartTest = pStart.then(quietR(1)).then(quietLag(0)).then(restart).then(round(false)).expect(fresh and inv)
  run pendingCommitTest = pStart.then(submit).then(quietR(3)).expect(fresh and pendingAt < 0 and h == 8 and inv)
  run stuckPulsesTest = pStart.then(stuck).then(quietR(4)).expect(fresh and inv)
  run stuckPendingTest = pStuckPending.expect(not(fresh) and pendingAt >= 0 and inv)
  run poisonTest = pPoison.expect(fresh and inv)
  run offlineTest = pOffline.expect(not(fresh) and lastFailed and not(oldWalk) and inv)
  run quietOfflineTest = pQuietOffline.expect(fresh and now > PT and inv)
}
module mNoTimeCheck {
  import pulse(MUTANTS = Set("noTimeCheck")).*
  run caughtTest = pStall.expect(not(inv))
  run caughtCrawlTest = pStart.then(crawled(6)).expect(not(invAge))
}
module mBigSlack {
  import pulse(MUTANTS = Set("bigSlack")).*
  run caughtTest = init.then(round(true))
    .then(quietLag(0))
    .then(submitPoison)
    .then(stallBlock)
    .then(crawl23)
    .then(crawlBlock)
    .then(haltTick)
    .then(quietCrawl23)
    .then(reboot)
    .then(stuck)
    .then(round(false))
    .expect(not(inv))
}
module mZeroSlack {
  import pulse(MUTANTS = Set("zeroSlack")).*
  run caughtTest = pLag.expect(not(inv))
}
module mAlwaysReplace {
  import pulse(MUTANTS = Set("alwaysReplace")).*
  run caughtTest = pRebootInStallBack.then(7.reps(_ => stallBlock.then(restart).then(round(false)).then(stallBlock).then(rebootRound))).expect(not(invWallFrozen))
}
module mRebootGrants {
  import pulse(MUTANTS = Set("rebootGrants")).*
  run caughtTest = pRebootLoopBack.expect(not(invWallFrozen))
}
module mRestartIsReboot {
  import pulse(MUTANTS = Set("restartIsReboot")).*
  run caughtTest = pRestartInStallBack.expect(fresh)
}
module mDenyRenews {
  import pulse(MUTANTS = Set("denyRenews")).*
  run caughtTest = pHalt.then(2.reps(_ => haltN(HALF).then(round(true)))).expect(not(inv))
}
module mNoWallCheck {
  import pulse(MUTANTS = Set("noWallCheck")).*
  run caughtTest = pStall.then(stallBlock).then(rebootRound).expect(not(invWallHonest))
}
module mNoWallPath {
  import pulse(MUTANTS = Set("noWallPath")).*
  run caughtTest = pReboot.expect(not(fresh))
}
module mWallAfterWall {
  import pulse(MUTANTS = Set("wallAfterWall")).*
  run caughtTest = pRebootLoopBack.expect(not(invWallFrozen))
}
module mNoHeightCheck {
  import pulse(MUTANTS = Set("noHeightCheck")).*
  run caughtTest = pRebootInHaltBack.expect(fresh)
}
module mNoWallRetry {
  import pulse(MUTANTS = Set("noWallRetry")).*
  run caughtTest = pOldFirstBlock.expect(not(lastFailed) and not(fresh))
}
module mNoSameBootWall {
  import pulse(MUTANTS = Set("noSameBootWall")).*
  run caughtTest = pRestartAfterWall.expect(not(fresh))
}
module mSameWallNoCap {
  import pulse(MUTANTS = Set("sameWallNoCap")).*
  // found by quint run (the earlier trace no longer reaches a violation)
  run caughtTest = init.then(stuck)
    .then(submit)
    .then(reboot)
    .then(round(true))
    .then(stallBlock)
    .then(skew(-42))
    .then(replayBlock)
    .then(haltTick)
    .then(submitPoison)
    .then(quietLag(0))
    .then(crawl23)
    .then(quietReplay)
    .then(restart)
    .then(skew(53))
    .then(skew(38))
    .then(reboot)
    .then(restart)
    .then(restart)
    .then(round(false))
    .then(skew(-16))
    .then(round(false))
    .then(skew(-36))
    .then(crawl23)
    .then(skew(-36))
    .then(quietCrawl23)
    .then(restart)
    .then(skew(-33))
    .then(round(false))
    .then(haltTick)
    .then(crawlBlock)
    .then(crawl23)
    .then(quietReplay)
    .then(quietCrawl)
    .then(crawl23)
    .then(round(true))
    .then(stallBlock)
    .then(haltTick)
    .then(quietCrawl)
    .then(replayBlock)
    .then(stallBlock)
    .expect(not(inv))
}
module mSameWallAnyBoot {
  import pulse(MUTANTS = Set("sameWallAnyBoot")).*
  run caughtTest = pRebootLoopRestart.expect(not(invWallFrozen))
}
module mNowWallOnly {
  import pulse(MUTANTS = Set("nowWallOnly")).*
  run caughtTest = pRebootBehindDrift.expect(not(invLive))
}
module mNoSameHead {
  import pulse(MUTANTS = Set("noSameHead")).*
  run caughtTest = pRestartSameBlock.expect(not(invHonestRetry))
}
module mSameHeadAnyBoot {
  import pulse(MUTANTS = Set("sameHeadAnyBoot")).*
  run caughtTest = pRebootInHaltBack.expect(fresh)
}
module mSameHeadNoTime {
  import pulse(MUTANTS = Set("sameHeadNoTime")).*
  run caughtTest = pStart.then(halted(4)).expect(not(invHalt))
}
module mDueIgnoresCap {
  import pulse(MUTANTS = Set("dueIgnoresCap")).*
  run caughtTest = pCappedGrant.expect(fresh and not(due))
}
module mNoGuard {
  import pulse(MUTANTS = Set("noGuard")).*
  run caughtTest = pStuckPending.expect(not(invPending))
}
module mGuardPoison {
  import pulse(MUTANTS = Set("guardPoison")).*
  run caughtTest = pPoison.expect(not(invLive))
}
module mNoP {
  import pulse(MUTANTS = Set("noP")).*
  run caughtTest = pOffline.expect(not(invP))
}
module mPFromBlock {
  import pulse(MUTANTS = Set("pFromBlock")).*
  run caughtTest = pStart.then(quietR(10)).expect(not(invLive))
}
module mNoQuiet {
  import pulse(MUTANTS = Set("noQuiet")).*
  run caughtTest = pStart.then(quietR(6)).expect(not(invLive))
}
module mQuietAnyTime {
  import pulse(MUTANTS = Set("quietAnyTime")).*
  run caughtTest = pRebootInHaltBack.expect(fresh)
}
module mQuietNoTime {
  import pulse(MUTANTS = Set("quietNoTime")).*
  run caughtTest = pStart.then(quietR(1)).then(qcrawled(6)).expect(not(invAge))
}
module mPWall {
  import pulse(MUTANTS = Set("pWall")).*
  run caughtTest = pOfflineBack.expect(not(invP))
}
module mNoDeadlineGuard {
  import pulse(MUTANTS = Set("noDeadlineGuard")).*
  run caughtTest = pStart.then(stuck).then(quietR(30)).expect(not(invDeadline))
}
module mRebase {
  import pulse(MUTANTS = Set("rebase")).*
  run caughtTest = pCrawl23.expect(fresh and not(invAge))
}
module mNoConf {
  import pulse(MUTANTS = Set("noConf")).*
  run caughtTest = pStaleBase.expect(fresh and not(invAgeHonest))
}
module mNoDrift {
  import pulse(MUTANTS = Set("noDrift")).*
  run caughtTest = pDrift.expect(not(fresh) and not(invLive))
}
module mNoSlowNow {
  import pulse(MUTANTS = Set("noSlowNow")).*
  run caughtTest = pSlowOffline.expect(not(fresh) and not(headOk))
}
module mNowFromSaved {
  import pulse(MUTANTS = Set("nowFromSaved")).*
  run caughtTest = pStart.then(10.reps(_ => HALF.reps(_ => honestLag(1)).then(round(false))))
    .then(honestLag(1)).then(honestLag(1)).then(stallN(4)).then(round(false))
    .then(honestN(HALF)).then(round(false)).then(9.reps(_ => honestLag(0).then(round(false))))
    .expect(not(fresh) and not(headOk) and not(invLive))
}
module mAllowTriple {
  import pulse(MUTANTS = Set("allowTriple")).*
  run caughtTest = pStart.then(lag1R(16)).then(stalled(2)).then(stallN(HALF)).then(round(false)).then(stallN(5))
    .expect(fresh and not(invAge))
}
module mAllowFromBoot {
  import pulse(MUTANTS = Set("allowFromBoot")).*
  run caughtTest = pStart.then(honest(16)).then(stalled(1)).then(stallN(HALF)).then(round(false)).then(stallN(5))
    .expect(fresh and not(invAge))
}
module mNowCbSaved {
  import pulse(MUTANTS = Set("nowCbSaved")).*
  run caughtTest = pSlowTrail.then(honest(3)).expect(not(fresh) and not(invLive))
}
