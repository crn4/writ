module seedcheck {
  import foldv(MUTANTS = Set()).* from "./foldv"
  run oTest = all { eras' = SEED_OWNER._1, facts' = SEED_OWNER._2, nextId' = 8, t' = 0, revoked' = Set(), deadSelf' = Set(), prevFlows' = Set(), narrowing' = false, lastOp' = "" }.expect(flows.size() > 0)
  run cTest = all { eras' = SEED_CHAIN._1, facts' = SEED_CHAIN._2, nextId' = 8, t' = 0, revoked' = Set(), deadSelf' = Set(), prevFlows' = Set(), narrowing' = false, lastOp' = "" }.expect(flows.size() > 0)
  run pTest = all { eras' = SEED_POOL._1, facts' = SEED_POOL._2, nextId' = 8, t' = 0, revoked' = Set(), deadSelf' = Set(), prevFlows' = Set(), narrowing' = false, lastOp' = "" }.expect(flows == Set((2, 5)))
  run gTest = all { eras' = SEED_GW._1, facts' = SEED_GW._2, nextId' = 9, t' = 0, revoked' = Set(), deadSelf' = Set(), prevFlows' = Set(), narrowing' = false, lastOp' = "" }.expect(allInvS and flows == Set())
}
