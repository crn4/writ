module seedcheck {
  import foldv(MUTANTS = Set()).* from "./foldv"
  run gTest = all { eras' = SEED_GUARD._1, facts' = SEED_GUARD._2, nextId' = 8, t' = 0, revoked' = Set(), deadSelf' = Set(), prevFlows' = Set(), narrowing' = false, lastOp' = "" }.expect(flows.size() > 0)
  run cTest = all { eras' = SEED_CHAIN._1, facts' = SEED_CHAIN._2, nextId' = 8, t' = 0, revoked' = Set(), deadSelf' = Set(), prevFlows' = Set(), narrowing' = false, lastOp' = "" }.expect(flows.size() > 0)
  run iTest = all { eras' = SEED_INVITE._1, facts' = SEED_INVITE._2, nextId' = 8, t' = 0, revoked' = Set(), deadSelf' = Set(), prevFlows' = Set(), narrowing' = false, lastOp' = "" }.expect(flows == Set((3, 6), (6, 3)))
}
