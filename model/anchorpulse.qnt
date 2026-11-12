// Anchor side of the pulse (pulse.qnt is the node side). Two parts.
// 1. The pulse time: a certificate holds the clocks of signers with more than 2/3 of the voting power;
//    its time is the largest T such that the signers with a clock at or above T hold more than 2/3 of all
//    power. An honest anchor stops signing pulses for H once it precommits H + 1, so its clocks on H are at
//    most the time C of that precommit; the commit of H + 1 holds more than 2/3, and so every certificate
//    for H shares an honest signer with it whose clock is at most C: a pulse for a superseded head is
//    never newer than the commit that superseded it (safeFor). The weights are those of the set that
//    commits H + 1 (NextValidatorsHash of header H), so an anchor removed at H + 1 counts for nothing.
//    Faulty clocks only lower T (fail-safe). A pulse carries every signature its anchor holds, the latest
//    of each anchor and one per anchor: with honest anchors above 2/3 of the power in it, T is never below
//    their lowest clock whatever the faulty ones sign (liveFor); a minimal certificate would let one faulty
//    low clock stale it. All are checked over every assignment of clocks, faulty sets, certificates and
//    commits.
// 2. Blocks without empty blocks: CometBFT v0.38 gives a block the time its predecessor was committed, so
//    after silence the first block is stale. The anchor proposes a block only for an operation or a
//    deadline from the state; it puts operations only into a block whose time is within WB of its clock
//    (else the block is empty and wakes the chain), and makes blocks while the head's time is below a
//    deadline that its clock has passed. An operation is then checked at a time at most WB behind the
//    real time of its block (invOpTime), a deadline reaches the state within DB (invDeadline), and every
//    empty block is a wake for an operation or a deadline block (invNoIdle). The pending-op guard counts
//    only an operation that can still be included by the anchor's clock, not one valid only at the head's
//    time (a poison), which would otherwise stop the pulses forever on a quiet chain (invGuard).
// Signatures carry the anchor id, so equal clocks of equal weights stay distinct in a set.
// Time unit: one block interval; a block is decided at once; one anchor's view (honest clocks).
module anchorpulse {
  const MUTANTS: Set[str]
  def mut(x: str): bool = MUTANTS.contains(x)

  type Sig = { id: int, w: int, t: int, bad: bool }

  pure def sum(s: Set[Sig]): int = s.fold(0, (a, x) => a + x.w)
  pure def attested(cert: Set[Sig], tot: int, ms: Set[str]): int =
    if (ms.contains("maxT")) cert.fold(0, (a, x) => if (x.t > a) x.t else a)
    else if (ms.contains("minT")) cert.fold(100, (a, x) => if (x.t < a) x.t else a)
    else cert.map(x => x.t).fold(-1, (best, cand) =>
      val above = cert.filter(x => x.t >= cand)
      val enough = if (ms.contains("byCount")) 3 * above.size() > 2 * cert.size()
        else if (ms.contains("oneThird")) 3 * sum(above) > tot else 3 * sum(above) > 2 * tot
      if (enough and cand > best) cand else best)

  pure val CLOCKS = 0.to(2)
  pure def lo(s: Set[Sig]): int = s.fold(100, (a, x) => if (x.t < a) x.t else a)
  pure def wsum(ws: List[int], s: Set[int]): int = s.fold(0, (a, i) => a + ws[i])
  pure def safeFor(weights: List[int], ms: Set[str]): bool =
    val tot = weights.foldl(0, (a, x) => a + x)
    val idx = 0.to(weights.length() - 1)
    val quorums = idx.powerset().filter(q => 3 * wsum(weights, q) > 2 * tot)
    idx.powerset().forall(badSet => 3 * wsum(weights, badSet) >= tot or quorums.forall(signers => quorums.forall(commit =>
      CLOCKS.forall(c => tuples(CLOCKS, CLOCKS, CLOCKS, CLOCKS, CLOCKS).forall(ts =>
        val tt = [ts._1, ts._2, ts._3, ts._4, ts._5]
        val obeys = mut0(ms, "noStop") or signers.forall(i => badSet.contains(i) or not(commit.contains(i)) or tt[i] <= c)
        val cert = signers.map(i => { id: i, w: weights[i], t: tt[i], bad: badSet.contains(i) })
        not(obeys) or attested(cert, tot, ms) <= c)))))
  pure def liveFor(weights: List[int], ms: Set[str]): bool =
    val tot = weights.foldl(0, (a, x) => a + x)
    val idx = 0.to(weights.length() - 1)
    idx.powerset().forall(badSet => 3 * wsum(weights, badSet) >= tot or 3 * wsum(weights, idx.exclude(badSet)) <= 2 * tot or
      idx.powerset().filter(extra => extra.subseteq(badSet)).forall(faultyIn =>
        val signers = idx.exclude(badSet).union(faultyIn)
        tuples(CLOCKS, CLOCKS, CLOCKS, CLOCKS, CLOCKS).forall(ts =>
          val tt = [ts._1, ts._2, ts._3, ts._4, ts._5]
          val cert = signers.map(i => { id: i, w: weights[i], t: tt[i], bad: badSet.contains(i) })
          attested(cert, tot, ms) >= lo(cert.filter(x => not(x.bad))))))
  pure def mut0(ms: Set[str], x: str): bool = ms.contains(x)

  pure val WB = 1
  pure val DB = 2
  pure val DEADLINE = 12
  pure val MAXNOW = 30

  var now: int
  var headTime: int
  var commitAt: int
  var pendingSince: int
  var poison: int
  var opLag: int
  var idle: int
  var guardHits: int
  var proofDue: bool
  var opWait: int

  def guardCounts(notAfter: int): bool = if (mut("guardAtHead")) notAfter >= headTime else notAfter >= now
  def wanted: bool = pendingSince >= 0 or proofDue or (headTime < DEADLINE and now >= DEADLINE and not(mut("noDeadline")))
  def opsFit: bool = not(mut("neverFits")) and (mut("noWake") or now - commitAt <= WB)
  def accepted: bool = mut("noProcess") or now - commitAt <= WB

  action init = all {
    now' = 1, headTime' = 0, commitAt' = 1, pendingSince' = -1, poison' = -1, opLag' = 0, idle' = 0, guardHits' = 0,
    proofDue' = false, opWait' = 0,
  }
  action block = all {
    now < MAXNOW,
    wanted or mut("emptyEvery"),
    val withOps = pendingSince >= 0 and opsFit
    all {
      headTime' = commitAt, commitAt' = now, now' = now + 1,
      pendingSince' = if (withOps) -1 else pendingSince,
      opLag' = if (withOps and now - commitAt > opLag) now - commitAt else opLag,
      idle' = if (not(withOps) and not(pendingSince >= 0) and not(proofDue) and not(headTime < DEADLINE and now >= DEADLINE)) idle + 1 else idle,
      poison' = poison, guardHits' = guardHits, proofDue' = withOps,
      opWait' = if (pendingSince >= 0 and not(withOps) and now + 1 - pendingSince > opWait) now + 1 - pendingSince else opWait,
    },
  }
  action faultyBlock = all {
    now < MAXNOW, pendingSince >= 0, accepted,
    headTime' = commitAt, commitAt' = now, now' = now + 1, pendingSince' = -1,
    opLag' = if (now - commitAt > opLag) now - commitAt else opLag,
    idle' = idle, poison' = poison, guardHits' = guardHits, proofDue' = true, opWait' = opWait,
  }
  action wait = all {
    now < MAXNOW, not(wanted) or mut("emptyEvery"),
    now' = now + 1, headTime' = headTime, commitAt' = commitAt, pendingSince' = pendingSince, opLag' = opLag, idle' = idle,
    poison' = poison, proofDue' = proofDue, opWait' = opWait,
    guardHits' = if (poison >= 0 and poison >= headTime and guardCounts(poison)) guardHits + 1 else guardHits,
  }
  action submit = all {
    pendingSince < 0,
    pendingSince' = now, now' = now, headTime' = headTime, commitAt' = commitAt, opLag' = opLag, idle' = idle,
    poison' = poison, guardHits' = guardHits, proofDue' = proofDue, opWait' = opWait,
  }
  action submitPoison = all {
    poison < 0, now > headTime + 1,
    poison' = now - 1, now' = now, headTime' = headTime, commitAt' = commitAt, pendingSince' = pendingSince,
    opLag' = opLag, idle' = idle, guardHits' = guardHits, proofDue' = proofDue, opWait' = opWait,
  }
  action step = any { block, wait, submit, submitPoison, faultyBlock }

  val invOpTime: bool = opLag <= WB
  val invDeadline: bool = now >= DEADLINE + DB implies headTime >= DEADLINE
  // Restates the guard on `block` (blocks only when wanted); kept to catch a return to periodic empty blocks.
  val invNoIdle: bool = idle == 0
  val invGuard: bool = guardHits == 0
  val invOpIn: bool = opWait <= 2
  val inv: bool = invOpTime and invDeadline and invNoIdle and invGuard and invOpIn

  action waitN(k: int): bool = k.reps(_ => any { block, wait })
  run pQuietOp = init.then(waitN(6)).then(submit).then(waitN(4))
  run pDeadline = init.then(waitN(DEADLINE + DB))
  run pPoison = init.then(waitN(4)).then(submitPoison).then(waitN(3))
  run pFaulty = init.then(waitN(6)).then(submit).then(faultyBlock)
}

module cleanap {
  import anchorpulse(MUTANTS = Set()).*
  run safeEqualTest = assert(safeFor([1, 1, 1, 1, 1], Set()))
  run safeWeightedTest = assert(safeFor([3, 3, 1, 1, 1], Set()))
  run safeSplitTest = assert(safeFor([2, 2, 1, 1, 1], Set()))
  run safeSkewedTest = assert(safeFor([4, 1, 1, 1, 1], Set()))
  run safeOneBigTest = assert(safeFor([3, 1, 1, 1, 1], Set()))
  run liveEqualTest = assert(liveFor([1, 1, 1, 1, 1], Set()))
  run liveWeightedTest = assert(liveFor([3, 3, 1, 1, 1], Set()))
  run liveSplitTest = assert(liveFor([2, 2, 1, 1, 1], Set()))
  run minimalCertTest = assert(attested(Set({ id: 0, w: 1, t: 0, bad: true }, { id: 1, w: 1, t: 2, bad: false },
    { id: 2, w: 1, t: 2, bad: false }, { id: 3, w: 1, t: 2, bad: false }), 5, Set()) == 0)
  run quietTest = init.then(waitN(10)).expect(now == 11 and commitAt == 1 and inv)
  run quietOpTest = pQuietOp.expect(pendingSince < 0 and opLag <= WB and idle == 0 and not(proofDue) and inv)
  run faultyRefusedTest = init.then(waitN(6)).then(submit).then(faultyBlock).fail()
  run deadlineTest = pDeadline.expect(headTime >= DEADLINE and inv)
  run poisonTest = pPoison.expect(guardHits == 0 and inv)
}
module mMaxT {
  import anchorpulse(MUTANTS = Set("maxT")).*
  run caughtTest = assert(not(safeFor([1, 1, 1, 1, 1], Set("maxT"))))
}
module mOneThird {
  import anchorpulse(MUTANTS = Set("oneThird")).*
  run caughtTest = assert(not(safeFor([1, 1, 1, 1, 1], Set("oneThird"))))
}
module mByCount {
  import anchorpulse(MUTANTS = Set("byCount")).*
  run caughtTest = assert(not(safeFor([3, 1, 1, 1, 1], Set("byCount"))))
}
module mNeverFits {
  import anchorpulse(MUTANTS = Set("neverFits")).*
  run caughtTest = pQuietOp.expect(not(invOpIn))
}
module mNoProcess {
  import anchorpulse(MUTANTS = Set("noProcess")).*
  run caughtTest = pFaulty.expect(not(invOpTime))
}
module mNoWake {
  import anchorpulse(MUTANTS = Set("noWake")).*
  run caughtTest = pQuietOp.expect(not(invOpTime))
}
module mNoDeadline {
  import anchorpulse(MUTANTS = Set("noDeadline")).*
  run caughtTest = pDeadline.expect(not(invDeadline))
}
module mEmptyEvery {
  import anchorpulse(MUTANTS = Set("emptyEvery")).*
  run caughtTest = init.then(3.reps(_ => block)).expect(not(invNoIdle))
}
module mGuardAtHead {
  import anchorpulse(MUTANTS = Set("guardAtHead")).*
  run caughtTest = pPoison.expect(not(invGuard))
}
module mNoStop {
  import anchorpulse(MUTANTS = Set("noStop")).*
  run caughtTest = assert(not(safeFor([1, 1, 1, 1, 1], Set("noStop"))))
}
module mMinT {
  import anchorpulse(MUTANTS = Set("minT")).*
  run caughtTest = assert(not(liveFor([1, 1, 1, 1, 1], Set("minT"))))
}
