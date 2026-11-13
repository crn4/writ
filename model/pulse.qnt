// Freshness by the anchors' heartbeat (pulse) instead of empty blocks (private/docs/heartbeat-plan.md, the final
// node rule): one node, the chain head and the pulses it is served, process restarts, device reboots and a device
// wall clock with any error, which nothing uses any more (the adversary may still set it: skew). A pulse is a
// certificate of more than 2/3 of the anchors over [head height, head hash, time]; its time `pt` is the largest
// T that signers with more than 2/3 of the power reach (anchorpulse.qnt: never newer than the commit of the next
// head). Each answer is nonce-bound, so only an anchor can serve an old pulse: the stall, crawl, replay and
// rewind steps are such an anchor (or a faulty quorum); the halt is a quorum that no longer forms; `top` is the
// newest pulse the quorum signed. The set of anchors is abstracted to one served pulse per round: an answer
// carrying `top` that is fresh by its anchor's own clock (within LAG + DA) is an honest answer that counts toward
// coverage; a round grants only if such an answer came within the last W (covered). Weights: such an answer from
// an anchor with a third of the power or less (roundSmall) covers only with a counted answer of another anchor
// within W, and an answer without the newest pulse is a faulty anchor's, which never covers alone. A round that
// hears only a small anchor is, for liveness, a network that withholds the others (like a denied round). Every counted
// answer, covered or not, counts toward coverage and may move the reference (rb); only a grant saves the head and
// the pulse time (ref) with the reference it had. The reference decays at the drift rate (score); a pulse passes if
// pt - c is at least score - EPS. After a reboot the window is empty, so the first grant needs a fresh honest answer.
// The chain makes blocks only with operations and at deadlines: while it is quiet the head stays and the pulse
// time moves (quietLag). An honest anchor stops signing pulses while an operation that can be included has
// waited longer than XG uncommitted, or a deadline of the state is XG overdue (the guard); an operation that can
// never be included (poison) does not count. Consensus may get stuck while the anchors still reach each other
// (stuck). The trusting period PT counts from the saved pulse.
// The light client is modelled only by its `now` (lcNow: the reference of the boot's last grant projected by the
// continuous clock, or before the boot's first grant the pulse being checked) and the bound it puts on a pulse's
// time (headOk, DRIFT). Time unit: 5 s.
// Assumptions: an honest pulse trails real time by at most LAG; an honest anchor's clock by at most DA;
// EPS >= LAG + DA; the continuous clock runs fast or slow by at most one unit per K (drift, slow); DRIFT = 6
// units covers LAG + DA + 2 W / K plus the discrete worst case (W is not a multiple of K) and is at most HALF; rounds run every HALF, earlier when freshness would end before the next one, and may be
// retried after a failure; a round is instant.
// Out of scope: signatures, anchor set changes, Regenesis, which anchors the node asks, two small honest answers
// covering together.
module pulse {
  const MUTANTS: Set[str]
  def mut(x: str): bool = MUTANTS.contains(x)

  pure val TTL = 12
  pure val HALF = 6
  pure val EPS = 2
  pure val LAG = 1
  pure val MAXERR = 60
  pure val DRIFT = 6
  pure val MAXT = 220
  pure val XG = 4
  pure val PT = 50
  pure val DL = 140
  pure val K = 20
  pure val W = 24
  pure val DA = 1

  type Ref = { ok: bool, h: int, t: int, c: int, best: int, cb: int, boot: int, proc: int, checked: bool }
  type Rb = { ok: bool, best: int, cb: int, boot: int, proc: int }
  pure val NORB: Rb = { ok: false, best: 0, cb: 0, boot: 0, proc: 0 }
  pure val NOREF: Ref = { ok: false, h: 0, t: 0, c: 0, best: 0, cb: 0, boot: 0, proc: 0, checked: false }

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
  var liveAt: int
  var startAt: int
  var pendingAt: int
  var stuckAt: int
  var poisonAt: int
  var blockAt: int
  var refAt: int
  var oldWalk: bool
  var human: bool
  var top: int
  var grantPt: int
  var gained: int
  var driftC: int
  var slowC: int
  var slowNext: bool
  var slowed: int
  var lastHon: int
  var grantC: int
  var grantCb: int
  var grantCredit: int
  var rb: Rb
  var lastSmall: int
  var lastBad: int
  var covBoot: bool

  def c: int = now - bootAt
  def eps: int = if (mut("bigSlack")) HALF else if (mut("zeroSlack")) 0 else EPS
  def fresh: bool = freshUntil >= 0 and c < freshUntil
  def dueAt(x: int): bool = x >= lastNonce + HALF or (not(mut("dueIgnoresCap")) and not(lastFailed) and freshUntil >= 0 and x < freshUntil and x + HALF >= freshUntil)
  def due: bool = lastNonce < 0 or dueAt(c)
  def sameClock: bool = ref.ok and ref.boot == boot and (not(mut("restartIsReboot")) or ref.proc == proc)
  // The reference (rb) is the boot's time base; the saved record (ref) is the last granted head and pulse time.
  def rbClock: bool = rb.ok and rb.boot == boot and (not(mut("restartIsReboot")) or rb.proc == proc)
  def sameHead: bool = h == ref.h and pt == ref.t and not(mut("noSameHead")) and (sameClock or mut("sameHeadAnyBoot"))
  def quietOk: bool = h == ref.h and (pt > ref.t or mut("quietAnyTime")) and not(mut("noQuiet"))
  def heightOk: bool = mut("noHeightCheck") or not(ref.ok) or h > ref.h or quietOk or sameHead
  def guardOn: bool = (pendingAt >= 0 and now >= pendingAt + XG and not(mut("noGuard")))
    or (poisonAt >= 0 and now >= poisonAt + XG and mut("guardPoison"))
    or (blockAt < DL and now >= DL + XG and not(mut("noDeadlineGuard")))
  def deadlineDue: bool = blockAt < DL and now + 1 >= DL
  def pOld: bool = if (mut("pFromBlock")) lcNow - blockAt >= PT
    else not(mut("noP")) and ref.ok and h > ref.h and lcNow - ref.t >= PT
  def timeOk: bool = mut("noTimeCheck") or (mut("sameHeadNoTime") and sameHead) or (mut("quietNoTime") and quietOk)
    or (if (mut("rebase")) not(sameClock) or pt >= ref.t - ref.c + c - eps else not(rbClock) or pt >= score + c - eps)
  def replaces: bool = not(sameClock) or mut("alwaysReplace") or c >= ref.c + HALF
  // After a reboot the window is empty, so a boot's first grant needs an honest answer within W: alone, or a
  // small one with another anchor's (which may carry an older pulse, held to the reference by the time check).
  // Coverage (one anchor stands for the set in this model): a round grants only if an answer carrying the
  // quorum's newest pulse (`top`, which only an honest anchor is sure to serve) passed within the last W.
  // An answer counts toward coverage only if its pulse is fresh by its anchor's own signed clock, which for an
  // honest anchor may trail real time by up to DA: an honest anchor of a halted or guarded quorum says its
  // pulse is old, and a slow honest clock vouches for a pulse up to DA older (the declared assumption).
  def honNow: bool = pt == top and (now - pt <= LAG + DA or mut("staleCounts"))
  def within(x: int): bool = x >= 0 and c - x <= W
  // Weights: an answer carrying the newest pulse from an anchor with a third of the power or less (small)
  // covers only together with a counted answer of another anchor within W; an answer that does not carry
  // it comes from a faulty anchor, which holds less than a third and never covers alone.
  def coveredW(small: bool): bool = mut("noCover") or (honNow and not(small)) or within(lastHon)
    or (((honNow and small) or within(lastSmall)) and (not(honNow) or within(lastBad)))
  // The reference decays at the drift rate; any answer scoring at least as high replaces it.
  def score: int = if (mut("rawRecord")) rb.best else rb.best - (c - rb.cb) / K
  // Equivalent under coverage (no trace in 280 s quint run searches, 13.11): noHeightCheck, sameHeadAnyBoot,
  // quietAnyTime (vacuous here: the head never decreases and a covered round carries the newest pulse).
  // No wall clock: coverage alone admits a grant (after a reboot the window is empty, so the first grant
  // needs a fresh honest answer).
  // Also equivalent once the wall path is gone (no trace in 280 s searches): alwaysReplace (replacing the saved
  // round on every grant).
  def until: int = c + TTL
  // The light client's `now` runs from the reference saved with the boot's last grant (not the pulse of that
  // round, which an anchor may have made trail by up to eps, and not the current reference, which a faulty anchor
  // alone can keep replacing at its decayed score, so it would fall without bound), plus the drift for a slow
  // continuous clock.
  def projOf(b: int, cb: int): int = b + c + (if (mut("noSlowNow")) 0 else (c - cb) / K)
  def projected: int = projOf(ref.best, ref.cb)
  // Before the boot's first grant `now` is the pulse being checked (no wall clock), so a reference from a
  // faulty answer never holds honest heads back.
  def lcNow: int = if (mut("nowFromRb")) (if (rbClock and covBoot) projOf(rb.best, rb.cb) else pt)
    else if (mut("nowFromUncovered")) (if (rbClock) projOf(rb.best, rb.cb) else pt)
    else if (sameClock) projected else pt
  def headOk: bool = pt <= lcNow + DRIFT
  def abs(x: int): int = if (x < 0) -x else x

  action keepChain = all { now' = now, h' = h, pt' = pt, ptSince' = ptSince, stallAt' = stallAt, crawlAt' = crawlAt, haltAt' = haltAt }
  action keepNew = all { top' = top, grantPt' = grantPt, slowNext' = slowNext, pendingAt' = pendingAt, stuckAt' = stuckAt, poisonAt' = poisonAt, blockAt' = blockAt, refAt' = refAt, oldWalk' = oldWalk }
  action keepWall = all { liveAt' = liveAt, startAt' = startAt}

  action init = all {
    now' = 1, h' = 1, pt' = 1, ptSince' = 1, stallAt' = -1, crawlAt' = -1, haltAt' = -1, faulty' = false,
    boot' = 0, bootAt' = 0, proc' = 0, ref' = NOREF, rb' = NORB, credit' = 0, freshUntil' = -1,
    lastNonce' = -1, lastFailed' = false, failedTime' = false,
    clockErr' = 0, 
    liveAt' = 1, startAt' = 1, 
    pendingAt' = -1, stuckAt' = -1, poisonAt' = -1, blockAt' = 1, refAt' = 0, oldWalk' = false, human' = false, top' = 1, grantPt' = 0, gained' = 0, driftC' = 0, slowC' = 0, slowNext' = false, slowed' = 0, lastHon' = -1, lastSmall' = -1, lastBad' = -1, covBoot' = false, grantC' = 0, grantCb' = 0, grantCredit' = 0,
  }

  action tick(nh: int, npt: int, ntop: int, nb: int, nstall: int, ncrawl: int, nhalt: int, bad: bool): bool = all {
    now < MAXT,
    top' = ntop, grantPt' = grantPt, gained' = gained, driftC' = driftC, slowC' = slowC, slowNext' = false,
    slowed' = if (slowNext) slowed + 1 else slowed, lastHon' = lastHon, lastSmall' = lastSmall, lastBad' = lastBad, covBoot' = covBoot, grantC' = grantC, grantCb' = grantCb, grantCredit' = grantCredit,
    pendingAt' = if (nb > blockAt and stuckAt < 0) -1 else pendingAt, stuckAt' = stuckAt, poisonAt' = poisonAt,
    blockAt' = nb, refAt' = refAt, oldWalk' = oldWalk,
    lastNonce >= 0 and not(dueAt(c)),
    now' = now + 1, h' = nh, pt' = npt, ptSince' = if (npt != pt) now + 1 else ptSince,
    stallAt' = nstall, crawlAt' = ncrawl, haltAt' = nhalt, faulty' = (faulty or bad),
    boot' = boot, bootAt' = if (slowNext) bootAt + 1 else bootAt, proc' = proc, ref' = ref, rb' = rb, credit' = credit, freshUntil' = freshUntil,
    lastNonce' = lastNonce, lastFailed' = lastFailed, failedTime' = failedTime,
    clockErr' = clockErr, 
    startAt' = startAt, 
    liveAt' = if (bad) -1 else if (liveAt < 0) now + 1 else liveAt, human' = human,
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
  action rewind(r: int): bool = all { r >= ref.t, r < pt, tick(h + 1, r, live(0), if (made) now + 1 else blockAt, if (stallAt < 0) now + 1 else stallAt, crawlAt, -1, true) }
  action stallBlock = tick(h + 1, pt, live(0), if (made) now + 1 else blockAt, if (stallAt < 0) now + 1 else stallAt, crawlAt, -1, true)
  action crawlBlock = tick(h + 1, min2(if (now % 3 == 0) pt + 1 else pt, live(0)), live(0), if (made) now + 1 else blockAt, stallAt, if (crawlAt < 0) now + 1 else crawlAt, -1, true)
  action haltTick = tick(h, pt, top, blockAt, stallAt, crawlAt, if (haltAt < 0) now else haltAt, true)

  action round(deny: bool): bool = roundW(deny, false)
  action roundSmall = roundW(false, true)
  action roundW(deny: bool, small: bool): bool = all {
    due or lastFailed,
    lastNonce' = c,
    val pass = not(deny) and heightOk and timeOk and headOk and not(pOld)
    val keepRef = rbClock and (if (mut("rawReplace")) rb.best > pt - c else score > pt - c)
    val nb = if (keepRef) rb.best else pt - c
    val ncb = if (keepRef) rb.cb else c
    // Every counted answer may move the reference (a higher score), covered or not; only a covered round (a
    // grant) moves the head and the saved pulse time.
    val cov = coveredW(small)
    val counts = pass and (cov or not(mut("refOnlyCovered")))
    val heads = pass and (cov or mut("headUncovered"))
    val saved = if (heads and replaces) { ok: true, h: h, t: pt, c: c, best: nb, cb: ncb, boot: boot, proc: proc, checked: sameClock } else ref
    all {
      lastFailed' = (not(pass) or not(cov)),
      failedTime' = (not(deny) and not(timeOk)),
      ref' = saved,
      rb' = if (counts) { ok: true, best: nb, cb: ncb, boot: boot, proc: proc } else rb,
      if (heads and replaces) credit' = (if (not(sameClock)) now - pt else if (now - pt - LAG < credit) max2(0, now - pt - LAG) else credit)
      else credit' = credit,
      freshUntil' = if (pass and cov) until else if (deny and mut("denyRenews")) c + TTL else freshUntil,
      liveAt' = if (deny or small) -1 else liveAt,
      
      grantPt' = if (pass and cov) pt else grantPt,
      lastHon' = if (pass and honNow and not(small)) c else lastHon,
      lastSmall' = if (pass and honNow and small) c else lastSmall,
      lastBad' = if (pass and not(honNow)) c else lastBad,
      covBoot' = (covBoot or (pass and cov)),
      grantC' = if (pass and cov) c else grantC,
      grantCb' = if (pass and cov) (if (rbClock) rb.cb else c) else grantCb, slowed' = slowed,
      grantCredit' = if (pass and cov) (if (replaces) (if (not(sameClock)) now - pt else if (now - pt - LAG < credit) max2(0, now - pt - LAG) else credit) else credit) else grantCredit,
      human' = (human or (not(deny) and pOld and not(mut("pFromBlock")))),
      
      
      
      refAt' = if (heads and replaces) now else refAt,
      oldWalk' = (oldWalk or (heads and ref.ok and h > ref.h and now - refAt >= PT + EPS + LAG + DA + 2 * (W / K) + 2)),
    },
    faulty' = (faulty or deny or small),
    boot' = boot, bootAt' = bootAt, proc' = proc, clockErr' = clockErr, 
    startAt' = startAt, keepChain,
    pendingAt' = pendingAt, stuckAt' = stuckAt, poisonAt' = poisonAt, blockAt' = blockAt, top' = top, gained' = gained, driftC' = driftC, slowC' = slowC, slowNext' = slowNext,
  }

  action restart = all {
    proc' = proc + 1, freshUntil' = -1, lastNonce' = -1, lastFailed' = false, failedTime' = false,
    boot' = boot, bootAt' = bootAt, ref' = ref, rb' = rb, credit' = credit, faulty' = faulty,
    clockErr' = clockErr, 
    
    liveAt' = liveAt, startAt' = now, keepChain, keepNew, human' = human, gained' = gained, driftC' = driftC, slowC' = slowC, slowed' = slowed, grantC' = grantC, grantCb' = grantCb, grantCredit' = grantCredit, lastHon' = lastHon, lastSmall' = lastSmall, lastBad' = lastBad, covBoot' = covBoot,
  }
  action reboot = all {
    boot' = boot + 1, bootAt' = now, proc' = proc + 1, freshUntil' = -1, lastNonce' = -1, lastFailed' = false,
    failedTime' = false, ref' = ref, rb' = rb, credit' = credit, faulty' = faulty,
    clockErr' = clockErr, 
    liveAt' = liveAt, startAt' = now, keepChain, keepNew, human' = human, gained' = 0, driftC' = 0, slowC' = 0, slowed' = 0, grantC' = grantC, grantCb' = grantCb, grantCredit' = grantCredit, lastHon' = -1, lastSmall' = -1, lastBad' = -1, covBoot' = false,
  }
  action skew(e: int): bool = all {
    clockErr' = e, 
    now' = now, h' = h, pt' = pt, ptSince' = ptSince, stallAt' = stallAt, crawlAt' = crawlAt, haltAt' = haltAt,
    faulty' = faulty, boot' = boot, bootAt' = bootAt, proc' = proc, ref' = ref, rb' = rb, credit' = credit,
    freshUntil' = freshUntil, lastNonce' = lastNonce, lastFailed' = lastFailed, failedTime' = failedTime,
    liveAt' = liveAt, startAt' = startAt, keepNew, human' = human, gained' = gained, driftC' = driftC, slowC' = slowC, slowed' = slowed, grantC' = grantC, grantCb' = grantCb, grantCredit' = grantCredit, lastHon' = lastHon, lastSmall' = lastSmall, lastBad' = lastBad, covBoot' = covBoot,
  }

  action world(p: int, s: int, q: int): bool = all {
    top' = top, grantPt' = grantPt, gained' = gained, driftC' = driftC, slowC' = slowC, slowNext' = slowNext, pendingAt' = p, stuckAt' = s, poisonAt' = q, blockAt' = blockAt, refAt' = refAt, oldWalk' = oldWalk,
    now' = now, h' = h, pt' = pt, ptSince' = ptSince, stallAt' = stallAt, crawlAt' = crawlAt, haltAt' = haltAt,
    faulty' = faulty, boot' = boot, bootAt' = bootAt, proc' = proc, ref' = ref, rb' = rb, credit' = credit,
    freshUntil' = freshUntil, lastNonce' = lastNonce, lastFailed' = lastFailed, failedTime' = failedTime,
    clockErr' = clockErr, keepWall, human' = human, slowed' = slowed, grantC' = grantC, grantCb' = grantCb, grantCredit' = grantCredit, lastHon' = lastHon, lastSmall' = lastSmall, lastBad' = lastBad, covBoot' = covBoot,
  }
  action drift = all {
    driftC + K <= c, not(slowNext),
    bootAt' = bootAt - 1, gained' = gained + 1, driftC' = c + 1, slowC' = slowC, slowNext' = slowNext,
    top' = top, grantPt' = grantPt, pendingAt' = pendingAt, stuckAt' = stuckAt, poisonAt' = poisonAt, blockAt' = blockAt,
    refAt' = refAt, oldWalk' = oldWalk, now' = now, h' = h, pt' = pt, ptSince' = ptSince, stallAt' = stallAt,
    crawlAt' = crawlAt, haltAt' = haltAt, faulty' = faulty, boot' = boot, proc' = proc, ref' = ref, rb' = rb, credit' = credit,
    freshUntil' = freshUntil, lastNonce' = lastNonce, lastFailed' = lastFailed, failedTime' = failedTime,
    clockErr' = clockErr, keepWall, human' = human, slowed' = slowed, grantC' = grantC, grantCb' = grantCb, grantCredit' = grantCredit, lastHon' = lastHon, lastSmall' = lastSmall, lastBad' = lastBad, covBoot' = covBoot,
  }
  action slow = all {
    slowC + K <= c, not(slowNext),
    slowNext' = true, slowC' = c, driftC' = driftC, gained' = gained,
    top' = top, grantPt' = grantPt, pendingAt' = pendingAt, stuckAt' = stuckAt, poisonAt' = poisonAt, blockAt' = blockAt,
    refAt' = refAt, oldWalk' = oldWalk, now' = now, h' = h, pt' = pt, ptSince' = ptSince, stallAt' = stallAt,
    crawlAt' = crawlAt, haltAt' = haltAt, faulty' = faulty, boot' = boot, bootAt' = bootAt, proc' = proc, ref' = ref, rb' = rb,
    credit' = credit, freshUntil' = freshUntil, lastNonce' = lastNonce, lastFailed' = lastFailed, failedTime' = failedTime,
    clockErr' = clockErr, keepWall, human' = human, slowed' = slowed, grantC' = grantC, grantCb' = grantCb, grantCredit' = grantCredit, lastHon' = lastHon, lastSmall' = lastSmall, lastBad' = lastBad, covBoot' = covBoot,
  }
  action submit = all { pendingAt < 0, world(now, stuckAt, poisonAt) }
  action submitPoison = all { poisonAt < 0, world(pendingAt, stuckAt, now) }
  action stuck = all { stuckAt < 0, world(pendingAt, now, poisonAt) }

  action step = any {
    honestBlock, nondet r = max2(ref.t, 0).to(max2(ref.t, pt)).oneOf() rewind(r), stallBlock, crawlBlock, quietCrawl, crawl23, quietCrawl23, replayBlock, quietReplay, haltTick, drift, slow, submit, submitPoison, stuck,
    nondet deny = Set(false, true).oneOf() round(deny), roundSmall,
    restart, reboot,
    nondet e = (-MAXERR).to(MAXERR).oneOf() skew(e),
  }

  // credit/grantCredit: how far a saved round trailed real time when saved (at most LAG + DA under coverage),
  // kept as slack in the bounds. DT: drift since the reference, recomputed from the grant's c and the
  // reference's c (ghosts), plus the slowed ticks of the boot and one unit.
  def DT: int = (grantC - grantCb) / K + slowed + 1
  // The pulse a fresh node last relied on is at most EPS + LAG plus the credit behind real time at the
  // grant, so a block committed after it stays hidden at most that plus TTL, whatever pace an anchor
  // serves older pulses at (the stall and crawl steps; no anchor can serve a pulse newer than `top`, the
  // latest one the quorum signed). invStall and invCrawl of freshness.qnt measure from the adversary's
  // start, which a crawl at any pace below real time makes meaningless; invAge replaces them. invHalt
  // stays: a halt freezes `top`, and it bounds the node from the halt with the live credit.
  val invAge: bool = fresh implies (now < grantPt + TTL + EPS + LAG + grantCredit + DT)
  // With coverage, the reference is renewed by an honest answer at least every W, so the relied-on pulse
  // trails by at most EPS + LAG + the drift of two windows, whatever the anchor serves in between.
  val invAgeW: bool = fresh implies (now < grantPt + TTL + EPS + LAG + grantCredit + 2 * (W / K) + slowed + 2)
  val invHalt: bool = (haltAt >= 0 and fresh) implies (now < haltAt + HALF + TTL + credit + DT)
  val invHonestTime: bool = not(faulty) implies not(failedTime)
  val invHonestFresh: bool = (not(faulty) and lastNonce >= 0 and not(lastFailed) and not(due) and c >= 2 * HALF) implies fresh
  val invHonestRetry: bool = (not(faulty) and lastNonce >= 0 and ref.boot == boot) implies not(lastFailed)
  val invLive: bool = (not(human) and liveAt >= 0 and now >= max2(liveAt, startAt) + 2 * HALF + 2) implies fresh
  // An operation that can be included but waits on a stuck chain stops the pulses after XG; the node
  // is then stale as after a halt at that moment. A node never walks to a newer head from a saved
  // pulse older than the trusting period plus the bound (see invP).
  val invPending: bool = (pendingAt >= 0 and stuckAt >= 0 and fresh) implies (now < pendingAt + XG + HALF + TTL + credit + DT)
  // P is read from pulse times, so a walk may come up to the bound after P of real time.
  val invP: bool = not(oldWalk)
  // An honest fresh pulse always passes the light client's bound on header time (the clock-drift condition).
  val invHonestHead: bool = (pt == top and now - pt <= LAG + DA) implies headOk
  // A deadline of the state (DL) reaches the head's block time, or the node goes stale as after a halt at
  // DL + XG: on a stuck chain the anchors stop the pulses once the deadline is XG overdue.
  val invDeadline: bool = (blockAt < DL and fresh) implies (now < DL + XG + HALF + TTL + credit + DT)
  // The plan's bound: the relied-on pulse trails real time by at most EPS + LAG + DA + the drift of two windows.
  val invTight: bool = fresh implies now < grantPt + TTL + EPS + LAG + DA + 2 * (W / K) + 2
  val inv: bool = invHonestHead and invTight and invAge and invAgeW and invHalt and invHonestTime and invHonestFresh
    and invHonestRetry and invLive and invPending and invP and invDeadline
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
  run pHalt = pStart.then(halted(3))
  run pHaltBack = pStart.then(honestN(2)).then(haltN(HALF - 2)).then(round(false)).then(halted(2))
    .then(skew(-MAXERR)).then(rebootRound)
  run pCrawl = pStart.then(crawled(4))
  run pRebootInHalt = pHalt.then(rebootRound).then(halted(2))
  run pRebootInHaltBack = pHalt.then(skew(-MAXERR)).then(rebootRound)
  run pDenied = pStart.then(4.reps(_ => honestN(HALF).then(round(true))))
  run pReboot = pStart.then(honestLag(0)).then(rebootRound)
  run pRestartInStallBackCap = pRebootInStallBack.then(stallBlock).then(restart).then(round(false))
    .then(stallN(HALF - 1)).then(round(false)).then(stallN(HALF))
  run pRebootBehindDrift = pStart.then(honestLag(0)).then(skew(-MAXERR)).then(rebootRound).then(honest(3))
  run pCappedGrant = pStall.then(stallBlock).then(reboot).then(round(false)).then(honestN(HALF - 1)).then(round(false)).then(honestLag(0))
  run pRebootLoopRestart = pRebootInStallBack.then(stalled(2)).then(stallBlock).then(rebootRound)
    .then(stallBlock).then(restart).then(round(false))
  run pRestartSameBlock = pStart.then(restart).then(round(false))
  run pRestartLoopInHalt = pStart.then(20.reps(_ => haltTick.then(restart).then(round(false))))
  run pBlockTrail = pStart
    .then(stallN(3)).then(honestLag(0)).then(stallN(2)).then(round(false))
    .then(stallBlock).then(honestLag(0)).then(stallN(4)).then(round(false))
  run pHaltLate = pBlockTrail.then(honestLag(0)).then(haltN(5)).then(round(false))
  run pRestartInLateHalt = pHaltLate.then(haltN(EPS)).then(restart).then(round(false))
    .then(haltN(HALF - EPS)).then(round(false)).then(haltN(HALF - 1))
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
  action slowOffline(n: int): bool = pStart.then(n.reps(_ => 4.reps(_ => quietN(HALF).then(round(true))).then(slow))).then(quietR(2))
  run pSlowOffline = slowOffline(5)
  action creep(n: int): bool = n.reps(_ => (HALF - 1).reps(_ => replayBlock).then(stallBlock).then(round(false))
    .then(3.reps(_ => HALF.reps(_ => replayBlock).then(round(false)))))
  run pCreep = pStart.then(creep(7))
  run pGuardRide = init.then(submit).then(stuck).then(round(true)).then(stallN(6)).then(round(true)).then(stallN(4))
    .then(rebootRound).then(4.reps(_ => replayBlock)).then(stallN(2)).then(round(false))
    .then(stallN(6)).then(round(true)).then(stallN(2))
  run pCrawl23 = pStart.then(15.reps(_ => HALF.reps(_ => crawl23).then(round(false))))
  run pQuietCrawl = pStart.then(quietR(1)).then(qcrawled(4))
  run pStuckDeadline = pStart.then(stuck).then(quietR(26))
  run pOfflineBack = pStart.then(9.reps(_ => honestN(HALF).then(round(true)))).then(skew(-MAXERR)).then(honestLag(0)).then(round(false))
  run pStuckPending = pStart.then(stuck).then(submit).then(quietR(5))
  run pPoison = pStart.then(submitPoison).then(quietR(6))
  action offline(n: int): bool = pStart.then(n.reps(_ => honestN(HALF).then(round(true)))).then(honestLag(0)).then(round(false))
  run pOffline = offline(9)
  run pQuietOffline = pStart.then(9.reps(_ => quietN(HALF).then(round(true)))).then(quietLag(0)).then(round(false))
  action lag1R(n: int): bool = n.reps(_ => HALF.reps(_ => honestLag(1)).then(round(false)))
  action repR(n: int): bool = n.reps(_ => HALF.reps(_ => replayBlock).then(round(false)))
  // A small honest answer after a reboot does not cover alone but becomes the reference; a faulty anchor that
  // later serves the old pulse within W completes coverage with it and must fail the time check.
  run pSmallThenOld = pStart.then(reboot).then(round(true)).then(honestLag(0)).then(roundSmall)
    .then(3.reps(_ => honestN(HALF).then(round(true)))).then(honestN(3))
    .then(nondet r = ref.t.to(ref.t).oneOf() rewind(r)).then(round(false))
  action qrp(n: int): bool = n.reps(_ => quietReplay)
  action dec = haltTick.then(qrp(5)).then(round(false)).then(qrp(6)).then(round(false)).then(qrp(6)).then(round(false))
    .then(qrp(2)).then(round(false))
  run pRatchet = pStart.then(haltTick).then(qrp(5)).then(round(false)).then(qrp(6)).then(round(false)).then(qrp(6)).then(round(false))
    .then(qrp(6)).then(round(false))
  run pSlowWall = pStart.then(stallBlock).then(reboot).then(round(true))
    .then(3.reps(_ => stallN(HALF).then(round(true)))).then(stallN(2)).then(slow).then(stallBlock)
    .then(stallN(4)).then(round(true)).then(stallN(HALF)).then(skew(-40)).then(round(false))
}

module cleanpu {
  import pulse(MUTANTS = Set()).*
  run honestTest = pHonest.expect(fresh and inv)
  run lagTest = pLag.expect(fresh and inv)
  run firstStartTest = init.then(round(false)).expect(fresh and not(ref.checked) and inv)
  run rebootTest = pReboot.expect(fresh and inv)
    .then(honest(1)).expect(fresh and ref.checked and inv)
  run rebootBehindTest = pStart.then(honestLag(0)).then(skew(-MAXERR)).then(rebootRound).expect(fresh and inv)
  run rebootTwiceTest = pReboot.then(honestLag(0)).then(rebootRound).expect(fresh and inv)
  run restartInStallBackCapTest = pRestartInStallBackCap.expect(not(fresh) and inv)
  run rebootTwiceRestartTest = pRebootLoopRestart.expect(not(fresh) and inv)
  run rebootBehindDriftTest = pRebootBehindDrift.expect(fresh and ref.checked and inv)
  run stallTest = pStall.expect(not(fresh) and inv)
  run rebootInStallTest = pRebootInStall.expect(not(fresh) and inv)
  run rebootInStallFirstTest = pStall.then(stallBlock).then(rebootRound).expect(not(fresh) and inv)
  run rebootInNewStallTest = pStart.then(stallBlock).then(rebootRound).expect(not(fresh) and inv)
    .then(stalled(3)).expect(not(fresh) and inv)
  run rebootInStallBackTest = pRebootInStallBack.expect(not(fresh) and inv)
    .then(stalled(1)).expect(not(fresh) and inv)
    .then(stalled(1)).expect(not(fresh) and inv)
  run rebootLoopBackTest = pRebootLoopBack.expect(not(fresh) and inv)
  run restartInStallBackTest = pRestartInStallBack.expect(not(fresh) and inv)
  run restartLoopTest = pRestartLoop.expect(not(fresh) and inv)
  run restartKeepsCheckTest = pRestartAfterBoot.expect(fresh and inv)
  run haltTest = pHalt.expect(not(fresh) and inv)
  run haltBackTest = pHaltBack.expect(not(fresh) and inv).then(halted(2)).expect(not(fresh) and inv)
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
  run restartInHaltTest = pStart.then(haltTick).then(restart).then(round(false)).expect(fresh and inv)
    .then(halted(3)).expect(not(fresh) and inv)
  run restartSameBlockTest = pRestartSameBlock.expect(fresh and not(lastFailed) and ref.checked and freshUntil == c + TTL and inv)
  run haltLateTest = pHaltLate.expect(not(fresh) and lastFailed and failedTime and haltAt == 20 and inv)
  run restartInLateHaltTest = pRestartInLateHalt.expect(not(fresh) and now == 36 and inv)
    .then(round(false)).then(haltTick).expect(not(fresh) and inv)
  run restartSameHeadPastSlackTest = pStart.then(haltN(EPS + 1)).then(restart).then(round(false))
    .expect(not(fresh) and lastFailed and failedTime and inv)
  run restartLoopInHaltTest = pRestartLoopInHalt.expect(not(fresh) and inv)
  run rebootSameHeadTest = pStart.then(reboot).then(round(false)).expect(not(fresh) and lastFailed and inv)
    .then(honestLag(0)).then(round(false)).expect(fresh and inv)
  run restartSameHeadAfterWallTest = pReboot.then(restart).then(round(false))
    .expect(fresh and not(ref.checked) and freshUntil == ref.c + TTL and inv)
  run creditRearmTest = pCreditGrant.expect(not(fresh) and inv)
  run creditRearmNoGrantTest = pCreditRearmNoGrant.expect(not(fresh) and inv)
  run quietTest = pQuiet.expect(fresh and h == 8 and ref.h == 8 and blockAt >= DL and now > PT and inv)
  run stallCrawlRebootTest = pStart.then(stallBlock).then(5.reps(_ => crawlBlock)).then(round(false))
    .then(crawled(2)).then(skew(-10)).then(rebootRound).then(haltN(HALF)).then(round(false)).then(haltN(4))
    .expect(now == 35 and not(fresh) and inv)
  run crawlAfterGuardTest = pStart.then(stuck).then(submit).then(quietN(4)).then(crawlBlock).then(crawlBlock).then(round(false))
    .then(crawled(3)).then(skew(-11)).then(rebootRound).then(quietLag(0)).then(quietN(5)).then(round(false)).then(quietN(5))
    .expect(now == 42 and not(fresh) and inv)
  run staleBaseTest = pStart.then(stalled(4)).then(stallBlock).then(rebootRound).expect(not(fresh) and lastHon < 0 and inv)
    .then(honest(2)).expect(fresh and inv)
  run replayTest = pReplay.expect(not(fresh) and inv)
  run driftTest = pDrift.expect(fresh and gained == 4 and inv)
  run slowOfflineTest = pSlowOffline.expect(fresh and h == ref.h and inv)
  run slowOfflineLongTest = slowOffline(7).expect(headOk and inv)
  run ratchetLongTest = pRatchet.then(6.reps(_ => dec)).then(quietN(6)).then(round(false)).then(quietN(6)).then(round(false)).then(quietN(3)).expect(fresh and inv)
  run laggedSaveTest = pStart.then(10.reps(_ => HALF.reps(_ => honestLag(1)).then(round(false))))
    .then(honestLag(1)).then(honestLag(1)).then(stallN(4)).then(round(false))
    .then(honestN(HALF)).then(round(false)).expect(fresh and inv)
  run grantCreditTest = pStall.then(stallBlock).then(rebootRound).then(skew(-30)).then(round(false))
    .then(skew(3)).then(honestN(HALF)).then(round(false)).expect(inv)
  // Coverage makes a wall grant on a frozen pulse impossible: the frozen pulse is not the newest one.
  run slowWallTest = pSlowWall.expect(not(fresh) and inv)
  run creepTest = pCreep.expect(not(fresh) and inv)
  run guardRideTest = pGuardRide.expect(not(fresh) and inv)
  run stallRebootTest = pStall.then(stallBlock).then(rebootRound).expect(not(fresh) and inv).then(honest(3)).expect(fresh and inv)
  run crawl23Test = pCrawl23.expect(not(fresh) and inv)
  run quietCrawl23Test = pStart.then(15.reps(_ => HALF.reps(_ => quietCrawl23).then(round(false)))).expect(not(fresh) and inv)
  run recoverAfterDeadlineTest = pStart.then(quietR(17)).then(halted(6)).then(haltTick).expect(guardOn)
    .then(quietN(5)).then(round(false)).then(quietR(3)).expect(fresh and blockAt >= DL and not(human) and inv)
  run quietCrawlTest = pQuietCrawl.expect(not(fresh) and inv)
  run stuckDeadlineTest = pStuckDeadline.expect(not(fresh) and blockAt < DL and inv)
  run offlineBackTest = pOfflineBack.expect(lastFailed and ref.h == 7 and inv)
  run quietRebootTest = pStart.then(quietR(2)).then(quietLag(0)).then(rebootRound).expect(fresh and inv)
    .then(quietR(1)).expect(fresh and ref.checked and inv)
  run quietRestartTest = pStart.then(quietR(1)).then(quietLag(0)).then(restart).then(round(false)).expect(fresh and inv)
  run pendingCommitTest = pStart.then(submit).then(quietR(3)).expect(fresh and pendingAt < 0 and h == 8 and inv)
  run stuckPulsesTest = pStart.then(stuck).then(quietR(4)).expect(fresh and inv)
  run stuckPendingTest = pStuckPending.expect(not(fresh) and pendingAt >= 0 and inv)
  run poisonTest = pPoison.expect(fresh and inv)
  run offlineTest = pOffline.expect(not(fresh) and lastFailed and not(oldWalk) and inv)
  // A small honest answer and a faulty anchor's frozen pulse for a newer head make the boot's first grant;
  // P counts from that pulse's time, so the walk comes at most the bound after P of real time.
  run walkTest = pStart.then(reboot).then(round(true)).then(8.reps(_ => honestN(6).then(round(true))))
    .then(honestN(1)).then(haltTick).then(haltTick).then(roundSmall).then(stallBlock).then(stallBlock).then(round(false))
    .expect(fresh and inv)
  run headUncoveredCleanTest = pStart.then(reboot).then(round(true)).then(10.reps(_ => stallN(6).then(round(true)))).then(round(false))
    .expect(not(fresh) and inv)
  run smallThenOldTest = pSmallThenOld.expect(not(fresh) and failedTime and inv)
  run smallAloneTest = pStart.then(reboot).then(round(true)).then(honestLag(0)).then(roundSmall).expect(not(fresh) and rbClock and ref.boot != boot and inv)
  run smallThenOtherTest = pStart.then(reboot).then(round(true)).then(honestLag(0)).then(roundSmall).then(stallBlock).then(round(false))
    .expect(fresh and lastHon < 0 and lastBad >= 0 and inv)
  run otherThenSmallTest = pStart.then(reboot).then(round(true)).then(stallBlock).then(round(false)).then(honestLag(0)).then(roundSmall)
    .expect(fresh and lastHon < 0 and inv)
  // A faulty anchor that alone answers keeps replacing the reference at its decayed score; `now` runs from the
  // reference of the last grant, so honest heads pass once they return.
  run ratchetTest = pStart.then(haltTick).then(qrp(5)).then(round(false)).then(qrp(6)).then(round(false)).then(qrp(6)).then(round(false))
    .then(qrp(6)).then(round(false)).then(dec).then(dec).then(dec).then(dec).expect(rb.best == -5 and now == 111 and inv)
    .then(quietN(6)).then(round(false)).expect(fresh and inv)
    .then(quietN(6)).then(round(false)).then(quietN(3)).expect(now == 126 and fresh and inv)
  // An honest reference trailing by LAG + DA, replaced within W by a covered faulty answer at its decayed score,
  // with a continuous clock slow at the bound: DRIFT covers LAG + DA + 2 W / K.
  run withinWTest = pStart.then(reboot).then(round(true))
    .then(honestN(6)).then(round(true)).then(honestN(6)).then(round(true)).then(honestN(6)).then(round(true))
    .then(honestN(1)).then(haltTick).then(haltTick).then(slow).then(round(false)).then(haltTick).then(haltTick)
    .then(qrp(5)).then(round(false)).then(qrp(6)).then(round(false)).then(qrp(6)).then(round(false)).then(qrp(2))
    .then(slow).then(haltTick).then(qrp(4)).then(round(false)).expect(fresh and rb.best == 4 and rb.cb == 45 and inv)
    .then(quietN(6)).then(round(false)).then(quietN(6)).then(round(false)).then(quietN(3)).expect(fresh and inv)
  run quietOfflineTest = pQuietOffline.expect(fresh and now > PT and inv)
}
module mNoTimeCheck {
  import pulse(MUTANTS = Set("noTimeCheck")).*
  // found by quint run under the coverage rule
  run caughtTest = init.then(stuck)
    .then(skew(-31))
    .then(submitPoison)
    .then(round(false))
    .then(reboot)
    .then(round(true))
    .then(reboot)
    .then(reboot)
    .then(restart)
    .then(skew(29))
    .then(reboot)
    .then(restart)
    .then(submit)
    .then(round(false))
    .then(crawl23)
    .then(crawl23)
    .then(crawlBlock)
    .then(replayBlock)
    .then(restart)
    .then(reboot)
    .then(round(false))
    .then(quietLag(0))
    .then(crawlBlock)
    .then(haltTick)
    .then(stallBlock)
    .then(crawl23)
    .then(crawlBlock)
    .then(skew(5))
    .then(round(true))
    .then(skew(-5))
    .then(skew(-40))
    .then(haltTick)
    .then(quietReplay)
    .then(quietReplay)
    .then(replayBlock)
    .then(round(false))
    .then(crawlBlock)
    .then(crawl23)
    .then(quietCrawl)
    .then(quietLag(1))
    .then(stallBlock)
    .then(quietLag(1))
    .expect(not(inv))
}
module mBigSlack {
  import pulse(MUTANTS = Set("bigSlack")).*
  // found by quint run under the coverage rule
  run caughtTest = init.then(skew(-45))
    .then(submit)
    .then(skew(6))
    .then(reboot)
    .then(round(false))
    .then(quietCrawl23)
    .then(haltTick)
    .then(quietCrawl)
    .then(rewind(1))
    .then(crawl23)
    .then(rewind(1))
    .then(submitPoison)
    .then(submit)
    .then(round(false))
    .then(skew(54))
    .then(crawl23)
    .then(quietCrawl)
    .then(replayBlock)
    .then(haltTick)
    .then(replayBlock)
    .then(quietReplay)
    .then(stuck)
    .then(submit)
    .then(round(true))
    .then(replayBlock)
    .then(crawlBlock)
    .then(stallBlock)
    .then(skew(56))
    .then(quietReplay)
    .expect(not(inv))
}
module mZeroSlack {
  import pulse(MUTANTS = Set("zeroSlack")).*
  run caughtTest = pLag.expect(not(inv))
}
module mRestartIsReboot {
  import pulse(MUTANTS = Set("restartIsReboot")).*
  run caughtTest = pRestartInStallBack.expect(fresh)
}
module mDenyRenews {
  import pulse(MUTANTS = Set("denyRenews")).*
  run caughtTest = pHalt.then(2.reps(_ => haltN(HALF).then(round(true)))).expect(not(inv))
}
module mNoSameHead {
  import pulse(MUTANTS = Set("noSameHead")).*
  run caughtTest = pRestartSameBlock.expect(not(invHonestRetry))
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
  run caughtTest = offline(10).expect(not(invP))
}
module mPFromBlock {
  import pulse(MUTANTS = Set("pFromBlock")).*
  run caughtTest = pStart.then(quietR(10)).expect(not(invLive))
}
module mNoQuiet {
  import pulse(MUTANTS = Set("noQuiet")).*
  run caughtTest = pStart.then(quietR(6)).expect(not(invLive))
}
module mQuietNoTime {
  import pulse(MUTANTS = Set("quietNoTime")).*
  // found by quint run under the coverage rule
  run caughtTest = init.then(reboot)
    .then(submit)
    .then(round(false))
    .then(submitPoison)
    .then(skew(5))
    .then(quietCrawl)
    .then(haltTick)
    .then(restart)
    .then(round(true))
    .then(haltTick)
    .then(quietCrawl)
    .then(round(true))
    .then(round(false))
    .then(restart)
    .then(round(false))
    .then(haltTick)
    .then(haltTick)
    .then(quietCrawl23)
    .then(quietReplay)
    .then(round(true))
    .then(quietReplay)
    .then(restart)
    .then(skew(-28))
    .then(skew(19))
    .then(restart)
    .then(submit)
    .then(stuck)
    .then(round(false))
    .then(quietLag(1))
    .then(quietCrawl)
    .then(haltTick)
    .then(stallBlock)
    .then(crawl23)
    .then(quietCrawl)
    .then(round(false))
    .then(replayBlock)
    .then(stallBlock)
    .then(quietCrawl23)
    .then(crawlBlock)
    .expect(not(inv))
}
module mNoDeadlineGuard {
  import pulse(MUTANTS = Set("noDeadlineGuard")).*
  run caughtTest = pStart.then(stuck).then(quietR(30)).expect(not(invDeadline))
}
module mRebase {
  import pulse(MUTANTS = Set("rebase")).*
  run caughtTest = pStart.then(4.reps(_ => HALF.reps(_ => crawl23).then(round(false))))
    .then(stallN(HALF)).then(round(false)).then(stallN(5)).expect(fresh and not(invAgeW))
}
module mNoSlowNow {
  import pulse(MUTANTS = Set("noSlowNow")).*
  run caughtTest = slowOffline(7).expect(not(fresh) and not(headOk))
}
module mNoCover {
  import pulse(MUTANTS = Set("noCover")).*
  run caughtTest = pStart.then(creep(8)).then(stallN(HALF)).then(round(true)).then(stallN(5)).expect(fresh and not(invAgeW))
}
module mRawRecord {
  import pulse(MUTANTS = Set("rawRecord")).*
  run caughtTest = pDrift.expect(not(fresh) and not(invLive))
}
module mStaleCounts {
  import pulse(MUTANTS = Set("staleCounts")).*
  run caughtTest = pGuardRide.expect(fresh and not(inv))
}
module mRawReplace {
  import pulse(MUTANTS = Set("rawReplace")).*
  run caughtTest = pStart.then(lag1R(24)).then(stallN(6)).then(round(true)).then(stallN(2)).then(round(false))
    .then(stallN(6)).then(round(true)).then(stallN(5)).expect(fresh and not(invTight))
}
module mNowFromUncovered {
  import pulse(MUTANTS = Set("nowFromUncovered")).*
  run caughtTest = pStall.then(stallBlock).then(rebootRound).then(honest(3)).expect(not(fresh) and not(invLive))
}
module mRefOnlyCovered {
  import pulse(MUTANTS = Set("refOnlyCovered")).*
  run caughtTest = pSmallThenOld.expect(fresh and not(invTight))
}
module mHeadUncovered {
  import pulse(MUTANTS = Set("headUncovered")).*
  run caughtTest = pStart.then(reboot).then(round(true)).then(10.reps(_ => stallN(6).then(round(true)))).then(round(false))
    .expect(oldWalk and not(inv))
}
module mNowFromRb {
  import pulse(MUTANTS = Set("nowFromRb")).*
  run caughtTest = pRatchet.then(6.reps(_ => dec))
    .then(quietN(6)).then(round(false)).then(quietN(6)).then(round(false)).then(quietN(3)).expect(not(fresh) and not(invLive))
}
