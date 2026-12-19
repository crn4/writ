// Daily budget model (rules 2): a key's counted operations in a UTC day are bounded by DailyOps, and under rules 2
// an operation made in an era may use DailyOps + min(the era's own NodeLimit, MaxDailyBonus); an operation without an
// era keeps DailyOps. One counter per key, whatever the era. A Revoke is not counted. Rules 2 also refuse an
// operation over the size ceiling; before T both checks are those of rules 1 (no bonus, no ceiling).
// Abstractions: D, B, NodeLimit scaled down (D = 3, B = 2, N in {0, 1, 3}; D differs from B so that the two cannot
// stand in for each other); one top admin "top" with two eras from the root ("big", N = 3 above B; "small", N = 0),
// one sub-admin "sub" whose era "sub" (N = 1) is issued from "big", one node key "node" (Retire only, without an
// era); every counted operation is the same kind, "big" marks one over the size ceiling, which only a Grant reaches,
// so only in an era issued by the root; the day is DAY steps of the clock, rules 2 take effect at T.
// Out of scope (fold.qnt and the Go tables): rights, facts, counters of operations, signatures, and the bound over an
// era's whole tree, which is the per-key bound summed over the keys its counted Grants reach.
module budget {
  const MUTANTS: Set[str]
  def mut(x: str): bool = MUTANTS.contains(x)

  pure val D = 3
  pure val B = 2
  pure val DAY = 3
  pure val T = 4
  pure val MAXNOW = 9
  pure val KEYS = Set("top", "sub", "node")
  pure val ERAS = Set("big", "small", "sub", "")
  pure val SUBJECT = Map("big" -> "top", "small" -> "top", "sub" -> "sub", "" -> "node")
  pure val LIMIT = Map("big" -> 3, "small" -> 0, "sub" -> 1, "" -> 3)
  pure val ISSUER = Map("big" -> "", "small" -> "", "sub" -> "big", "" -> "")

  type Entry = { key: str, era: str, at: int, big: bool, counted: bool }

  var now: int
  var alive: Set[str]
  var cnt: (str, str) -> (int, int)
  var log: List[Entry]
  var last: Entry
  var spec: Set[(str, str, bool)]

  pure def version(t: int): int = if (t >= T) 2 else 1
  pure def dayOf(t: int): int = t / DAY
  pure def specBudget(v: int, e: str): int = if (v >= 2 and e != "") D + if (LIMIT.get(e) < B) LIMIT.get(e) else B else D
  pure def countedIn(l: List[Entry], k: str, d: int): int = l.select(r => r.key == k and r.counted and dayOf(r.at) == d).length()

  pure def authorIn(al: Set[str], k: str, e: str, big: bool): bool =
    if (e == "") k == "node" and not(big) else al.contains(e) and SUBJECT.get(e) == k and (not(big) or ISSUER.get(e) == "")
  pure def specIn(t: int, l: List[Entry], al: Set[str], k: str, e: str, big: bool): bool =
    authorIn(al, k, e, big) and countedIn(l, k, dayOf(t)) < specBudget(version(t), e) and (not(big) or version(t) < 2)
  pure def specSet(t: int, l: List[Entry], al: Set[str]): Set[(str, str, bool)] =
    tuples(KEYS, ERAS, Set(true, false)).filter(x => specIn(t, l, al, x._1, x._2, x._3))
  def authorOK(k: str, e: str, big: bool): bool = authorIn(alive, k, e, big)
  def slot(k: str, e: str): (str, str) = if (mut("perEraCounter")) (k, e) else (k, "*")
  def used(s: (str, str)): int = if (cnt.keys().contains(s) and cnt.get(s)._1 == dayOf(now)) cnt.get(s)._2 else 0
  def lim(e: str): int = if (mut("bonusFromIssuer") and ISSUER.get(e) != "") LIMIT.get(ISSUER.get(e)) else LIMIT.get(e)
  def bonus(e: str): int = if (mut("noCap") or lim(e) < B) lim(e) else B
  def budgetOf(e: str): int =
    if ((version(now) >= 2 or mut("bonusEarly")) and (e != "" or mut("bonusNoEra"))) D + bonus(e) else D
  def sizeOK(big: bool): bool = not(big) or if (mut("sizeAnyVersion")) false else if (mut("noSize")) true else version(now) < 2
  def admits(k: str, e: str, big: bool): bool = authorOK(k, e, big) and used(slot(k, e)) < budgetOf(e) and sizeOK(big)
  def specAdmits(k: str, e: str, big: bool): bool = specIn(now, log, alive, k, e, big)

  def bump(s: (str, str)): (str, str) -> (int, int) = cnt.put(s, (dayOf(now), used(s) + 1))

  action init = all {
    now' = 0, alive' = Set("big", "small"), cnt' = Map(), log' = List(), last' = { key: "", era: "init", at: 0, big: false, counted: false },
    spec' = specSet(0, List(), Set("big", "small")),
  }

  action act(k: str, e: str, big: bool): bool = all {
    admits(k, e, big),
    cnt' = bump(slot(k, e)),
    log' = log.append({ key: k, era: e, at: now, big: big, counted: true }),
    spec' = specSet(now, log.append({ key: k, era: e, at: now, big: big, counted: true }), alive),
    now' = now, alive' = alive,
    last' = { key: k, era: e, at: now, big: big, counted: true },
  }

  action grantSub = all {
    not(alive.contains("sub")), admits("top", "big", false),
    alive' = alive.union(Set("sub")),
    cnt' = bump(slot("top", "big")),
    log' = log.append({ key: "top", era: "big", at: now, big: false, counted: true }),
    spec' = specSet(now, log.append({ key: "top", era: "big", at: now, big: false, counted: true }), alive.union(Set("sub"))),
    now' = now, last' = { key: "top", era: "grant", at: now, big: false, counted: true },
  }

  action revokeSub = all {
    alive.contains("sub"),
    alive' = alive.exclude(Set("sub")),
    cnt' = if (mut("revokeCounted")) bump(slot("top", "big")) else cnt,
    log' = log.append({ key: "top", era: "big", at: now, big: false, counted: false }),
    spec' = specSet(now, log, alive.exclude(Set("sub"))),
    now' = now, last' = { key: "top", era: "revoke", at: now, big: false, counted: false },
  }

  action tick = all {
    now < MAXNOW, now' = now + 1,
    alive' = alive, cnt' = cnt, log' = log, last' = { key: "", era: "tick", at: now + 1, big: false, counted: false },
    spec' = specSet(now + 1, log, alive),
  }

  action step = any {
    nondet k = KEYS.oneOf()
    nondet e = ERAS.oneOf()
    nondet big = Set(true, false).oneOf()
    act(k, e, big),
    grantSub,
    revokeSub,
    tick,
  }

  def before(i: int): List[Entry] = log.slice(0, i)
  val invKeyBudget: bool = log.indices().forall(i => not(log[i].counted) or
    countedIn(before(i), log[i].key, dayOf(log[i].at)) < specBudget(version(log[i].at), log[i].era))
  val invRules1: bool = log.indices().forall(i => version(log[i].at) >= 2 or not(log[i].counted) or
    countedIn(before(i), log[i].key, dayOf(log[i].at)) < D)
  val invSize: bool = log.indices().forall(i => not(log[i].big) or version(log[i].at) < 2)
  val invAdmits: bool = KEYS.forall(k => ERAS.forall(e => Set(true, false).forall(big => admits(k, e, big) == specAdmits(k, e, big))))
  val invSpec: bool = spec == specSet(now, log, alive)
  val inv: bool = invSpec and invKeyBudget and invRules1 and invSize and invAdmits

  run atT = init.then(T.reps(_ => tick))
  run ops(k: str, e: str, n: int): bool = n.reps(_ => act(k, e, false))
  run pRules1 = init.then(ops("top", "big", 3))
  run pRules2 = atT.then(ops("top", "big", 5))
  run pSmall = atT.then(ops("top", "small", 3))
  run pNode = atT.then(ops("node", "", 3))
  run pSub = atT.then(grantSub).then(ops("sub", "sub", 4))
  run pOneCounter = atT.then(ops("top", "big", 3))
  run pBigBefore = init.then(act("top", "big", true))
  run pBigAfter = atT.then(act("top", "big", true))
  run pRevoke = atT.then(grantSub).then(revokeSub).then(ops("top", "big", 4))
  run pNextDay = atT.then(ops("top", "big", 5)).then(DAY.reps(_ => tick)).then(ops("top", "big", 5))
}

module cleanb {
  import budget(MUTANTS = Set()).*
  run rules1Test = pRules1.then(act("top", "big", false)).fail()
  run rules1ExactTest = pRules1.expect(inv and used(("top", "*")) == 3)
  run rules2Test = pRules2.expect(inv and used(("top", "*")) == 5)
  run rules2OverTest = pRules2.then(act("top", "big", false)).fail()
  run smallEraTest = pSmall.then(act("top", "small", false)).fail()
  run nodeTest = pNode.then(act("node", "", false)).fail()
  run subOwnLimitTest = pSub.expect(inv).then(act("sub", "sub", false)).fail()
  run oneCounterTest = pOneCounter.then(act("top", "small", false)).fail()
  run smallThenBigTest = atT.then(ops("top", "small", 3)).then(ops("top", "big", 2)).expect(inv and used(("top", "*")) == 5)
  run bigBeforeTest = pBigBefore.expect(inv)
  run bigAfterTest = pBigAfter.fail()
  run revokeFreeTest = pRevoke.expect(inv and used(("top", "*")) == 5)
  run nextDayTest = pNextDay.expect(inv and used(("top", "*")) == 5)
  run noEraOnlyNodeTest = init.then(act("top", "", false)).fail()
  run subDeadTest = atT.then(act("sub", "sub", false)).fail()
}

module mBonusFromIssuer {
  import budget(MUTANTS = Set("bonusFromIssuer")).*
  run caughtTest = pSub.then(act("sub", "sub", false)).expect(not(inv))
}
module mBonusNoEra {
  import budget(MUTANTS = Set("bonusNoEra")).*
  run caughtTest = pNode.then(act("node", "", false)).expect(not(inv))
}
module mNoCap {
  import budget(MUTANTS = Set("noCap")).*
  run caughtTest = pRules2.then(act("top", "big", false)).expect(not(inv))
}
module mPerEraCounter {
  import budget(MUTANTS = Set("perEraCounter")).*
  run caughtTest = pOneCounter.then(act("top", "small", false)).expect(not(inv))
}
module mBonusEarly {
  import budget(MUTANTS = Set("bonusEarly")).*
  run caughtTest = pRules1.then(act("top", "big", false)).expect(not(inv))
}
module mSizeAnyVersion {
  import budget(MUTANTS = Set("sizeAnyVersion")).*
  run caughtTest = init.expect(not(inv))
}
module mNoSize {
  import budget(MUTANTS = Set("noSize")).*
  run caughtTest = pBigAfter.expect(not(inv))
}
module mRevokeCounted {
  import budget(MUTANTS = Set("revokeCounted")).*
  run caughtTest = atT.then(grantSub).then(revokeSub).then(ops("top", "big", 3)).expect(not(inv))
}
