import fcntl
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = ROOT

MUTANTS = {
    "noCascade": [("state/time.go",
                   "return min(s.ownDeath(e), s.ownDeath(s.eras[e].Issuer))",
                   "return s.ownDeath(e)")],
    "orphanNodeFacts": [("state/time.go",
                         "return s.FactLive(f, t) && s.HolderInForce(s.attached[s.facts[f].Ext].Node, t)",
                         "return s.FactLive(f, t)")],
    "adoptRevokedEra": [("authz/eras.go", "era.Subject != a.Subject && subject.RevokedAt == 0", "era.Subject != a.Subject"), ("state/ops.go", "\t\tif s.eras[e].ClosedAt == 0 {\n\t\t\ts.CloseEra(e, t)", "\t\tif s.eras[e].ClosedAt == 0 && s.Alive(e, t) {\n\t\t\ts.CloseEra(e, t)")],
    "extendExpired": [("fold/kinds.go", "authz.ExtendTerm(f.s.Alive(e, x.t), era.Term, b.Term)", "authz.ExtendTerm(era.ClosedAt == 0, era.Term, b.Term)")],
    "enrollOwnRoute": [("authz/facts.go", "b.Kind == op.FactRoute && !c.Has(op.ActRouteOwn)", "b.Kind == op.FactRoute && !c.Has(op.ActEnrollOwn)")],
    "adoptNoRight": [("fold/facts.go", "\t\tif v := f.rules.AdoptFact(a, id); v != authz.OK {\n\t\t\treturn denied[v]\n\t\t}", "\t\t_ = f.rules.AdoptFact")],
    "adoptPersonalByOther": [("authz/facts.go", "if n.Subject != a.Subject || !c.Has(op.ActEnrollOwn) {", "if !c.Has(op.ActEnrollOwn) {")],
    "retireKeepsFacts": [("state/ops.go",
                          "\ts.Retract(f, t)\n\ts.retireNodeFacts(f, t)\n",
                          "\ts.Retract(f, t)\n")],
    "adoptEraNoLimit": [("fold/facts.go", "\t\t\tif !f.rules.Fits(x.era, x.t, authz.Need{Nodes: u.Nodes, Facts: u.Facts + 1}) {", "\t\t\tif false && !f.rules.Fits(x.era, x.t, authz.Need{Nodes: u.Nodes, Facts: u.Facts + 1}) {")],
    "ownerRetireAnyEra": [("authz/facts.go", "\treturn Entitled(a, basis, issuer)\n}", "\treturn Entitled(a, basis, issuer) || r.ownDevice(a, id)\n}")],
    "foreignEra": [("fold/fold.go",
                    "if f.s.Era(e).Subject != x.subject || !f.s.Alive(e, x.t) {",
                    "if !f.s.Alive(e, x.t) {")],
    "accessPersonalAnyAuthor": [("access/build.go",
                                 "if author != n.Subject ||",
                                 "if author == state.NoKey ||")],
    "accessOrphans": [("access/build.go",
                       "if fact.Kind == state.FactPool || !s.FactInForce(f, t) {",
                       "if fact.Kind == state.FactPool || fact.GoneAt != 0 {"),
                      ("access/build.go", "\tif !s.FactLive(f, t) {\n\t\treturn", "\tif s.Fact(f).GoneAt != 0 {\n\t\treturn")],
    "accessRevokedAllow": [("access/build.go",
                            "s.Fact(f).Kind == state.FactAllow && s.FactInForce(f, t)",
                            "s.Fact(f).Kind == state.FactAllow && s.Fact(f).GoneAt == 0")],
    "accessGatewayItself": [("access/build.go",
                             "r.prefixes.hi == r.prefixes.lo {\n\t\t\t\tcontinue\n\t\t\t}",
                             "false {\n\t\t\t}")],
    "accessNoIntersection": [("access/access.go",
                              "return *b, contains(a, &b.Addr)",
                              "return *b, true")],
    "accessPortsOfOtherAllow": [("access/build.go",
                                 "\tlo := uint32(len(tb.ports))",
                                 "\tlo := uint32(0)")],
    "accessUserAnySubject": [("access/build.go",
                              "return userGroup | uint32(subject), subject < userGroup",
                              "return userGroup, subject < userGroup")],
    "accessGatewayAnySource": [("access/build.go",
                                "if author != n.Subject || allowed.Len() > 0 && (!a.Source.User || a.Source.Subject != author) {",
                                "if author != n.Subject {")],
    "accessGatewayAnyUser": [("access/build.go",
                              "if author != n.Subject || allowed.Len() > 0 && (!a.Source.User || a.Source.Subject != author) {",
                              "if author != n.Subject || allowed.Len() > 0 && !a.Source.User {")],
    "gatewayOwnAnySource": [("authz/facts.go",
                             "b.Prefixes.Len() > 0 && (!c.Has(op.ActRouteOwn) || r.SubjectOf(b.Source) != subject) {",
                             "b.Prefixes.Len() > 0 && !c.Has(op.ActRouteOwn) {")],
    "snapshotSkipsChunkRoot": [("snapshot/snapshot.go",
                                "if d.Done() != nil || merkle.Collapse(r.leaves) != r.meta.Roots[i] {",
                                "if d.Done() != nil {")],
    "snapshotSkipsMeta": [("snapshot/snapshot.go", "\tif got != appHash {", "\tif got != appHash && false {")],
    "snapshotKeepsRejectedChunk": [("snapshot/snapshot.go", "\t\tr.loader.Truncate(mark)\n", "\t\t_ = mark\n")],
    "blockNoRevokeFirst": [("fold/block.go", "\t\tif !e.Op.Kind.IsRevoke() {", "\t\tif true {")],
    "blockTimeUnchecked": [("fold/block.go", "\tif t < f.last {", "\tif false {")],
    "proposeKeepsBlock": [("fold/check.go", "\tc.f.s.Rollback(c.base)\n\tc.f.last = last\n", "\tc.f.last = last\n")],
    "proposeDropsPool": [("fold/check.go", "\tc.replay()\n", "")],
    "chainSkipsPublish": [("fold/chain.go", "\t} else {\n\t\tc.table.Store(c.build.Build(c.f.s, c.at))\n\t}", "\t}")],
    "cacheIgnoresSignature": [("fold/cache.go", "\tc.h.Write(s[:])\n", "")],
    "cacheIgnoresKey": [("fold/cache.go", "\tc.h.Write(key)\n", "")],
    "cacheIgnoresMessage": [("fold/cache.go", "\tc.h.Write(msg)\n", "")],
    "cacheKeepsFailures": [("fold/cache.go", "\tif !c.v.Verify(alg, key, msg, s) {\n\t\treturn false",
                            "\tif !c.v.Verify(alg, key, msg, s) {\n\t\tslot.key, slot.used = c.sum, true\n\t\treturn false")],
    "proposeKeepsTime": [("fold/check.go", "\tc.f.last = last\n\tc.replay()", "\t_ = last\n\tc.replay()")],
    "blockAppliesUndecodable": [("fold/block.go", "\t\tif errs[i] = e.Decode(tx, &lim); errs[i] != nil {\n\t\t\tcontinue\n\t\t}\n\t\tif !e",
                                 "\t\terrs[i] = e.Decode(tx, &lim)\n\t\tif !e")],
    "chainIgnoresDivergence": [("fold/chain.go", "err != nil || ch != h {", "false && (err != nil || ch != h) {")],
    "capsCacheStale": [("authz/caps.go", "if c.raw != nil && bytes.Equal(c.raw, raw) {", "if c.raw != nil && bytes.Equal(c.raw, c.raw) {")],
    "nodeKeyIDSwapped": [("fold/facts.go", "KeyID: nodeID, WireGuard", "KeyID: wgID, WireGuard")],
    "nodeKeyIDZero": [("fold/facts.go", "KeyID: nodeID, WireGuard", "KeyID: op.KeyID{}, WireGuard")],
    "capsCacheKeepsActions": [("authz/caps.go", "\tc.has = [op.ActLast + 1]bool{}\n", "")],
    "capsCacheKeepsAreas": [("authz/caps.go", "\t\tc.areas[i] = c.areas[i][:0]\n", "\t\t_ = i\n")],
    "rulesScatterNoAdvance": [("access/build.go", "\t\tb.at[r.Dst]++\n", "")],
    "rulesScatterFromZero": [("access/build.go", "b.at = append(b.at[:0], tb.ruleAt[:n]...)", "b.at = append(b.at[:0], make([]uint32, n)...)")],
    "membersKeepDuplicates": [("access/build.go", "\tb.pairs = slices.Compact(b.pairs)\n", "")],
    "memberKeyTruncated": [("access/build.go", "return uint64(key)<<32 | uint64(node)", "return uint64(key)<<31 | uint64(node)")],
    "tableIgnoresDeadline": [("fold/chain.go", "c.head == c.built && c.at < old.ValidUntil()", "c.head == c.built")],
    "tableIgnoresDeath": [("access/build.go", "\t\ttb.until = min(tb.until, s.Death(fact.Basis))\n", "")],
    "tableIgnoresTagDeath": [("access/build.go", "\t\ttb.until = min(tb.until, s.Death(basis))\n", "")],
    "batchNoKeyFilter": [("sig/batch.go", "\t\tcase err != nil:\n\t\tcase e.alg == Ed25519:", "\t\tcase err != nil && e.alg != Ed25519:\n\t\tcase e.alg == Ed25519:")],
    "batchNoFallback": [("sig/batch.go", "\t\tif v.Verify() {", "\t\tif v.Verify() || true {")],
    "batchTrustsFailure": [("fold/cache.go", "\t\tif c.b.Valid(i) {", "\t\tif true {")],
    "batchAnyVerifier": [("fold/cache.go", "\tif _, plain := c.v.(Ed25519P256); !plain {\n\t\treturn\n\t}\n", "")],
    "primeNoBatch": [("fold/replay.go", "\tc.batch(f.buf, f.pend)\n", "\t_ = c\n")],
    "primeNoAuthor": [("fold/replay.go", "\t\t\t\tadd(s.Key(k).Alg, s.Key(k).Raw(), msg, sigs[0])\n", "\t\t\t\t_ = k\n")],
    "rollbackAcceptsForeignMark": [("state/journal.go", "\treturn m.gen == s.gen &&", "\treturn m.gen == m.gen &&")],
    "recentAnyAge": [("cli/cli.go", " && o.RevokedAt-o.Introduced.Time < e.Config.RecentIssue", "")],
    "orphanRevokedByRefAuthor": [("ledger/orphans.go", "RevokedAt: revokedAt(s, fact.Author)}", "RevokedAt: revokedAt(s, fact.RefAuthor)}")],
    "eraRevokedBySubject": [("ledger/orphans.go", "RevokedAt: revokedAt(s, era.Author)}", "RevokedAt: revokedAt(s, era.Subject)}")],
    "showNoAnchors": [("cli/dev.go", "\tfor _, a := range s.Control().Anchors {", "\tfor _, a := range s.Control().Anchors[:0] {")],
    "shortKeyNames": [("cli/cli.go", "return hex.EncodeToString(id[:])", "return hex.EncodeToString(id[:4])")],
    "retirePoolAnyFact": [("cli/ops.go", "if f, ok := st.FactByRef(r); !ok || st.Fact(f).Kind != state.FactPool {", "if _, ok := st.FactByRef(r); !ok {")],
    "retirePoolAnyKey": [("cli/ops.go", "if !ok || st.Key(k).Role != state.RolePool {", "if !ok {")],
    "sameSecondPrepare": [("anchor/app.go", "\tif t <= a.time || a.asleep(req.Time) || a.unknownRules(t) != nil {", "\tif t < a.time || a.asleep(req.Time) || a.unknownRules(t) != nil {")],
    "sameSecondProcess": [("anchor/app.go", "\tif len(req.Txs) > 0 && (t <= a.time || a.asleep(req.Time)) {", "\tif len(req.Txs) > 0 && (t < a.time || a.asleep(req.Time)) {")],
    "sameSecondEmptyRefused": [("anchor/app.go", "\tif len(req.Txs) > 0 && (t <= a.time || a.asleep(req.Time)) {", "\tif t <= a.time || len(req.Txs) > 0 && a.asleep(req.Time) {")],
    "wakePrepareIgnored": [("anchor/app.go", "\tif t <= a.time || a.asleep(req.Time) || a.unknownRules(t) != nil {", "\tif t <= a.time || a.unknownRules(t) != nil {")],
    "wakeProcessIgnored": [("anchor/app.go", "\tif len(req.Txs) > 0 && (t <= a.time || a.asleep(req.Time)) {", "\tif len(req.Txs) > 0 && t <= a.time {")],
    "wakeEmptyRefused": [("anchor/app.go", "\tif len(req.Txs) > 0 && (t <= a.time || a.asleep(req.Time)) {", "\tif len(req.Txs) > 0 && t <= a.time || a.asleep(req.Time) {")],
    "paceNoUpdateBlocks": [("anchor/app.go", "\tif a.update > 0 && a.height < a.update+2 || a.cfg.HaltHeight > a.height {", "\tif a.update > 0 && a.height < a.update+1 || a.cfg.HaltHeight > a.height {")],
    "paceNoRenewal": [("anchor/app.go", "\td := min(a.chain.Table().ValidUntil(), renew)", "\td := a.chain.Table().ValidUntil()")],
    "paceNotOnCommit": [("anchor/app.go", "\tif a.pace != nil {\n\t\ta.pace(a.nextBlock(a.clock()))\n\t}", "")],
    "checkNoTolerance": [("fold/check.go", "\tps := probes(t, tol, c.f.last)", "\tps := probes(t, 0, c.f.last)")],
    "checkAtHead": [("fold/check.go", "\tps := probes(t, tol, c.f.last)", "\tps := probes(c.f.last, tol, c.f.last)")],
    "guardIgnoresNotAfter": [("anchor/guard.go", "\t\tif w.notAfter >= t && now.Sub(w.seen) > x {", "\t\tif (w.notAfter >= t || t > 0) && now.Sub(w.seen) > x {")],
    "guardNoDeadline": [("anchor/app.go", "\treturn due > 0 && head < due && due < farFuture && now.Unix() >= int64(due)+a.cfg.GuardSeconds", "\treturn false && due > 0 && head < due")],
    "guardKeepsCommitted": [("anchor/app.go", "\tfor _, tx := range req.Txs {\n\t\ta.guard.drop(tx)\n\t}\n", "")],
    "guardKeepsEvicted": [("anchor/app.go", "\t\tif req.Type == abci.CheckTxType_Recheck {\n\t\t\ta.guard.drop(req.Tx)\n\t\t}\n", "")],
    "guardKeepsGone": [("anchor/guard.go", "\t\tif now.Sub(w.seen) > x && !inPool(h) {", "\t\tif false && now.Sub(w.seen) > x && !inPool(h) {")],
    "guardDropsEntering": [("anchor/guard.go", "\t\tif now.Sub(w.seen) > x && !inPool(h) {", "\t\tif (now.Sub(w.seen) > x || true) && !inPool(h) {")],
    "guardOnFollower": [("anchor/app.go", "\tif req.Type == abci.CheckTxType_New && a.guards {", "\tif req.Type == abci.CheckTxType_New {")],
    "pulseLaterRound": [("anchor/pulse.go", "s.Height == height+1 && (s.Step >= stepPrecommit || s.Round > 0) {", "s.Height == height+1 && s.Step >= stepPrecommit {")],
    "pulseAtHalt": [("anchor/pulse.go", "\tif p.halted(h + 1) {\n\t\treturn nil\n\t}", "")],
    "pulseClockLeaseAhead": [("anchor/pulse.go", "last: lease - leaseAhead, lease: lease}", "last: lease, lease: lease}")],
    "recentByBlockTime": [("anchor/endpoints.go", "\tif replaced, known := e.replacedAt(height); known {", "\tif replaced, known := e.replacedAt(height); false && known {")],
    "pulseUncheckedPeriod": [("anchor/node.go", "c.PulseSeconds > 3600 || 2*c.PulseSeconds+2*int64(c.App.ClockError) > fresh.DefaultLag {", "c.PulseSeconds > 3600 {")],
    "pulseOnePeriod": [("anchor/node.go", "2*c.PulseSeconds+2*int64(c.App.ClockError) > fresh.DefaultLag {", "c.PulseSeconds+2*int64(c.App.ClockError) > fresh.DefaultLag {")],
    "pulseLagStrict": [("anchor/node.go", "2*c.PulseSeconds+2*int64(c.App.ClockError) > fresh.DefaultLag {", "2*c.PulseSeconds+2*int64(c.App.ClockError) >= fresh.DefaultLag {")],
    "pulseAfterPrecommit": [("anchor/pulse.go", "s.Height == height+1 && (s.Step >= stepPrecommit || s.Round > 0) {", "s.Height == height+1 && s.Round > 0 {")],
    "pulseClockLeaseLong": [("anchor/pulse.go", "\tleaseAhead     = 1\n", "\tleaseAhead     = 60\n")],
    "txSyncInTheQuery": [("cli/chain/chain.go", "\treturn c.broadcast(ctx, \"broadcast_tx_sync\", tx, &r)", "\treturn c.call(ctx, \"broadcast_tx_sync\", url.Values{\"tx\": {\"0x\" + hex.EncodeToString(tx)}}, &r)")],
    "txCommitInTheQuery": [("cli/chain/chain.go", "\tif err := c.broadcast(ctx, \"broadcast_tx_commit\", tx, &r); err != nil {", "\tif err := c.call(ctx, \"broadcast_tx_commit\", url.Values{\"tx\": {\"0x\" + hex.EncodeToString(tx)}}, &r); err != nil {")],
    "largeBodyNoPlace": [("anchor/limit/limit.go", "\t\tif maxBody > LargeBody && (n < 0 || n > LargeBody) {", "\t\tif false {")],
    "largeBodyByLengthOnly": [("anchor/limit/limit.go", "(n < 0 || n > LargeBody) {", "(n > LargeBody) {")],
    "largeBodyKept": [("anchor/limit/limit.go", "\t\t\tdefer l.bodies.Release(src)\n", "")],
    "declaredLengthUnchecked": [("anchor/limit/limit.go", "\t\tif n > maxBody {\n\t\t\thttp.Error(w, \"bad request\", http.StatusBadRequest)", "\t\tif false {\n\t\t\thttp.Error(w, \"bad request\", http.StatusBadRequest)")],
    "bodyWaitFixed": [("anchor/limit/limit.go", "\treturn base + time.Duration(n)*time.Second/bodyRate", "\treturn base")],
    "readBytesUnbounded": [("anchor/limit/limit.go", "\t\tif int64(len(b.b)) > maxBody {", "\t\tif false {")],
    "rpcGetWithBody": [("anchor/node.go", "n.calls.Wrap(0, n.rpc.ServeHTTP)", "n.calls.Wrap(n.cfg.MaxRPCBody, n.rpc.ServeHTTP)")],
    "rpcBodyNoFloor": [("anchor/node.go", "\tif c.MaxRPCBody < rpcBodyMin || c.MaxRPCBody > maxRPCBody {", "\tif c.MaxRPCBody > maxRPCBody {")],
    "rpcBodyNoCeiling": [("anchor/node.go", "\tif c.MaxRPCBody < rpcBodyMin || c.MaxRPCBody > maxRPCBody {", "\tif c.MaxRPCBody < rpcBodyMin {")],
    "largeBodyReadFirst": [("anchor/limit/limit.go", "\t\tif maxBody > LargeBody && (n < 0 || n > LargeBody) {\n\t\t\tsrc := Source(req)\n\t\t\tif l.bodies == nil || !l.bodies.Take(src) {\n\t\t\t\thttp.Error(w, \"busy\", http.StatusTooManyRequests)\n\t\t\t\treturn\n\t\t\t}\n\t\t\tdefer l.bodies.Release(src)\n\t\t}\n\t\tb, ok := readBody(w, req, n, maxBody, l.bodyDeadline(n, maxBody))\n\t\tif !ok {\n\t\t\thttp.Error(w, \"bad request\", http.StatusBadRequest)\n\t\t\treturn\n\t\t}\n", "\t\tb, ok := readBody(w, req, n, maxBody, l.bodyDeadline(n, maxBody))\n\t\tif !ok {\n\t\t\thttp.Error(w, \"bad request\", http.StatusBadRequest)\n\t\t\treturn\n\t\t}\n\t\tif maxBody > LargeBody && (n < 0 || n > LargeBody) {\n\t\t\tsrc := Source(req)\n\t\t\tif l.bodies == nil || !l.bodies.Take(src) {\n\t\t\t\thttp.Error(w, \"busy\", http.StatusTooManyRequests)\n\t\t\t\treturn\n\t\t\t}\n\t\t\tdefer l.bodies.Release(src)\n\t\t}\n")],
    "largeBodyAnyRoute": [("anchor/limit/limit.go", "\t\tif maxBody > LargeBody && (n < 0 || n > LargeBody) {", "\t\tif n < 0 || n > LargeBody {")],
    "largeBodyPlacesSwapped": [("anchor/limit/limit.go", "l.bodyWait, l.bodyMost, l.bodies = bodyWait, bodyMost, New(total, perSource)", "l.bodyWait, l.bodyMost, l.bodies = bodyWait, bodyMost, New(perSource, total)")],
    "largeBodyNilPlaces": [("anchor/limit/limit.go", "\t\t\tif l.bodies == nil || !l.bodies.Take(src) {", "\t\t\tif l.bodies != nil && !l.bodies.Take(src) {")],
    "bodyDeadlineUncapped": [("anchor/limit/limit.go", "\treturn min(bodyWait(l.bodyWait, n, maxBody), l.bodyMost)", "\treturn bodyWait(l.bodyWait, n, maxBody)")],
    "bodyDeadlineNotFromConfig": [("anchor/node.go", "\tmost := time.Duration(c.ServiceTimeoutMS) * time.Millisecond\n", "\tmost := time.Hour\n")],
    "freshUnread": [("anchor/node.go", "n.calls.Read(maxFreshRequest, n.resp.ServeHTTP)", "n.resp.ServeHTTP")],
    "endpointUnread": [("anchor/node.go", "n.calls.Read(n.cfg.Endpoints.bodyLimit(false), func(w http.ResponseWriter, r *http.Request) { n.ends.serve(w, r, false) }))", "func(w http.ResponseWriter, r *http.Request) { n.ends.serve(w, r, false) })")],
    "endpointsUnread": [("anchor/node.go", "n.calls.Read(n.cfg.Endpoints.bodyLimit(true), func(w http.ResponseWriter, r *http.Request) { n.ends.serve(w, r, true) }))", "func(w http.ResponseWriter, r *http.Request) { n.ends.serve(w, r, true) })")],
    "memberUnread": [("anchor/node.go", "n.calls.Read(n.cfg.Endpoints.memberLimit(), n.ends.serveMember)", "n.ends.serveMember")],
    "invitesUnread": [("anchor/node.go", "\tn.boxes.routes(m, n.calls.Read)", "\tn.boxes.routes(m, func(_ int64, h http.HandlerFunc) http.HandlerFunc { return h })")],
    "rpcAnyMethodCallReadsBody": [("anchor/node.go", "if r.Method == http.MethodPost && r.URL.Path == \"/\" {", "if r.URL.Path == \"/\" {")],
    "rpcPathCallReadsBody": [("anchor/node.go", "if r.Method == http.MethodPost && r.URL.Path == \"/\" {", "if r.Method == http.MethodPost {")],
    "revokesTrustedByAnswer": [("cli/chain.go", "\t\tif revoked(l.State(), &p.d.Op, l.Time()) {\n\t\t\tcontinue", "\t\tif true {\n\t\t\tcontinue")],
    "revokeOfExpiredEraKept": [("cli/chain.go", "\t\tcase ok && !s.OwnAlive(x, head):", "\t\tcase false:")],
    "revokesFirstOnly": [("cli/chain.go", "\tfor _, p := range sent {\n\t\tif revoked(", "\tfor _, p := range sent[:1] {\n\t\tif revoked(")],
    "revokesLastOnly": [("cli/chain.go", "\tfor _, p := range sent {\n\t\tif revoked(", "\tfor _, p := range sent[len(sent)-1:] {\n\t\tif revoked(")],
    "revokeErrorHoldsCounters": [("cli/chain.go", "\t\t\tif unknown == \"\" && !p.d.Op.Kind.IsRevoke() {", "\t\t\tif unknown == \"\" {")],
    "revokeExpiryNotNamed": [("cli/chain.go", "\t\tif p.d.Op.NotAfter <= l.Time() {", "\t\tif false {")],
    "revokesNeverChecked": [("cli/chain.go", "\tchecked := false\n", "\tchecked := true\n")],
    "pulseClockBack": [("anchor/pulse.go", "\tt := max(uint64(max(now.Unix(), 0)), m.last)", "\tt := uint64(max(now.Unix(), 0))")],
    "pulseClockNoLease": [("anchor/pulse.go", "\treturn &mono{path: path, last: lease - leaseAhead, lease: lease}, nil", "\treturn &mono{path: path, lease: lease - lease}, nil")],
    "pulseWhileHeld": [("anchor/pulse.go", "\tif p.held(now) {\n\t\treturn nil\n\t}", "\t_ = now")],
    "pulseUnsynced": [("anchor/pulse.go", "\tif p.syncing() || !p.synced() {", "\tif p.syncing() {")],
    "pulseStaleServed": [("anchor/pulse.go", "\tif !peer && sp.time+p.stale < c {", "\tif false && !peer && sp.time+p.stale < c {")],
    "pulseStaleByMax": [("anchor/pulse.go", "\t\tif 3*(i+1) > 2*n {\n\t\t\treturn t", "\t\tif 3*(i+1) > 2*n || true {\n\t\t\treturn t")],
    "pulseStalePeers": [("anchor/pulse.go", "\tif !peer && sp.time+p.stale < c {", "\tif sp.time+p.stale < c {")],
    "pulseStaleAtLeast": [("anchor/pulse.go", "\t\tif 3*(i+1) > 2*n {\n\t\t\treturn t", "\t\tif 3*(i+1) >= 2*n {\n\t\t\treturn t")],
    "pulseStaleUnbound": [("anchor/node.go", "keys:    app.keysAt, stale: fresh.DefaultLag}", "keys:    app.keysAt}")],
    "pulseStaleBoundary": [("anchor/pulse.go", "\tif !peer && sp.time+p.stale < c {", "\tif !peer && sp.time+p.stale <= c {")],
    "pulseStaleNoTime": [("anchor/pulse.go", "\tsp.time, sp.complete = p.pulseTime(&sp.pulse), p.complete(&sp.pulse)\n", "\tsp.complete = p.complete(&sp.pulse)\n")],
    "answerUnsynced": [("anchor/pulse.go", "\tif !p.synced() {\n\t\treturn nil, ErrUnsynced\n\t}", "")],
    "memberWindowAtHead": [("anchor/member.go", "\tat := uint64(max(e.now().Unix(), 0))", "\tat := uint64(max(e.blocks.LoadBlockMeta(e.blocks.Height()).Header.Time.Unix(), 0))")],
    "paceNoValidUntil": [("anchor/app.go", "\td := min(a.chain.Table().ValidUntil(), renew)", "\td := renew")],
    "paceNoHalt": [("anchor/app.go", "\tif a.update > 0 && a.height < a.update+2 || a.cfg.HaltHeight > a.height {", "\tif a.update > 0 && a.height < a.update+2 {")],
    "paceRenewOverflow": [("anchor/app.go", "\tif renew < a.time {\n\t\trenew = ^uint64(0)\n\t}", "")],
    "paceUpdateLostOnStart": [("anchor/app.go", "\t\ta.update = a.height\n", "")],
    "paceWakeUnchecked": [("anchor/node.go", " || c.App.WakeBound*1000 <= c.CommitTimeoutMS+2000*int64(c.App.ClockError) ||", " ||")],
    "probesNoFloor": [("fold/check.go", "\treturn [3]uint64{max(t, floor), lo, hi}", "\treturn [3]uint64{t, lo, hi}")],
    "gateTimeOutsideLock": [("anchor/pulse.go", "\tg.mu.Lock()\n\tdefer g.mu.Unlock()\n\ts := g.pv.LastSignState", "\tg.mu.Lock()\n\ts := g.pv.LastSignState\n\tg.mu.Unlock()")],
    "pulseWhileSyncing": [("anchor/pulse.go", "\tif p.syncing() || !p.synced() {", "\tif !p.synced() {")],
    "movedWhileSyncing": [("anchor/endpoints.go", "\tif e.moves == nil || syncing {", "\tif e.moves == nil {")],
    "heldNoReconcile": [("anchor/app.go", "\t\ta.guard.keep(now, x, func(h [32]byte) bool { _, ok := in[h]; return ok })\n", "\t\t_ = in\n")],
    "zeroLeaseAccepted": [("anchor/pulse.go", "\tif lease < leaseAhead {\n\t\treturn nil, ErrPulseClock\n\t}\n", "")],
    "guardNoUpper": [("anchor/config.go", "c.GuardSeconds > 86400 || ", "")],
    "clockErrorZero": [("anchor/config.go", "c.ClockError < 1 || ", "")],
    "pulseNoUpper": [("anchor/node.go", "c.PulseSeconds > 3600 || ", "")],
    "ruleNoTimeCheck": [('fresh/rule.go', '|| !r.heightOK(h) || !r.timeOK(h, boot) {', '|| !r.heightOK(h) {')],
    "ruleNoLag": [('fresh/rule.go', 'if h.Time+r.p.Lag < anchorClock || ', 'if ')],
    "ruleNoHeadAge": [('fresh/rule.go', 'h.Time > h.HeadTime+r.p.Trust || ', '')],
    "ruleNoTrust": [('fresh/rule.go', '\t\tr.human = true\n\t\treturn false\n', '\t\tr.human = true\n')],
    "ruleRawReplace": [('fresh/rule.go', '|| o >= r.score(h.Clock) {', '|| o >= r.s.Ref.Offset {')],
    "ruleNowFromRef": [('fresh/rule.go', '\tb := r.s.Grant.Base\n', '\tb := r.s.Ref\n')],
    "ruleNoSlowNow": [('fresh/rule.go', '\tnow := b.Offset + int64(clock) + r.decay(b, clock)', '\tnow := b.Offset + int64(clock)')],
    "ruleRawScore": [('fresh/rule.go', '\treturn r.s.Ref.Offset - r.decay(r.s.Ref, clock)', '\treturn r.s.Ref.Offset')],
    "ruleCoverAny": [('fresh/rule.go', 'return total > 0 && 3*got > total', 'return total > 0 && got > 0')],
    "ruleCoverStale": [('fresh/rule.go', 'if c.Anchor == w.Anchor && c.Clock+r.p.Window >= clock {', 'if c.Anchor == w.Anchor {')],
    "ruleKeepsAcrossBoot": [('fresh/rule.go', '\t\tr.s.Boot, r.s.Counted, r.s.Ref = boot, nil, Base{}', '\t\tr.s.Boot = boot')],
    "ruleHeightAny": [('fresh/rule.go', '\treturn !g.OK || h.Height > g.Height || h.Height == g.Height && (h.Time > g.Time || h.Time == g.Time && g.Base.Boot == r.s.Boot)', '\treturn g.OK || true')],
    "ruleGrantUncovered": [('fresh/rule.go', '\tif newest == nil || !r.Covered(nonce, set) {', '\tif newest == nil {')],
    "pulseTimeAny": [('fresh/verify.go', '\t\tif 3*acc > 2*total {', '\t\tif acc > 0 {')],
    "pulseTimeNoSig": [('fresh/verify.go', '\t\tif !set[j].Anchor.Key.Verify(msg, &s.Sig) {', '\t\tif false {')],
    "gateNoAnswerSig": [('gate/gate.go', '\tif j < 0 || !fresh.VerifyAnswer(g.cfg.ChainID, &nonce, &a, &anchors[j].Key) || a.Pulse.Height < 1 {', '\tif j < 0 || a.Pulse.Height < 1 {')],
    "gateCountsAhead": [('gate/gate.go', '\t\tif height() < h.Height {', '\t\tif false {')],
    "gateAheadFails": [('gate/gate.go', '\t\t\tg.record(eps[i].Name, CodeAhead, 0)\n', '\t\t\tfailed[i] = true\n\t\t\tg.record(eps[i].Name, CodeAhead, 0)\n')],
    "chainClimbsUntimed": [('agent/chain/chain.go', '\tif err != nil || !timed {', '\tif err != nil || !timed && false {')],
    "chainNeverClimbs": [('gate/gate.go', '\treturn err == nil && g.rule.Granted(boot)', '\treturn false && err == nil && g.rule.Granted(boot)')],
    "gateTimedAnyBoot": [('gate/gate.go', '\treturn err == nil && g.rule.Granted(boot)', '\treturn err == nil && g.rule.State().Grant.OK && boot == boot')],
    "gateTimedAnyBootRelay": [('gate/gate.go', '\treturn err == nil && g.rule.Granted(boot)', '\treturn err == nil && g.rule.State().Grant.OK && boot == boot')],
    "chainSnapshotAtOne": [('agent/chain/chain.go', '\tif p.Light.Snapshot && root.Height >= 2 {', '\tif p.Light.Snapshot {')],
    "gateFailsOffline": [('gate/gate.go', '\tif online {', '\tif online || len(failed) > 0 {')],
    "gateSetsAhead": [('gate/gate.go', '\tknown, ok := g.sets(a.Pulse.Height - 1)\n\tif !ok {\n\t\treturn nil, nil, miss{code: CodeStale,', '\tknown, ok := g.sets(a.Pulse.Height - 1)\n\tif !ok {\n\t\treturn nil, nil, miss{code: CodeAhead,')],
    "gateRetriesEveryTick": [('gate/gate.go', 'g.rule.Failed() && (applied > g.failedAt || clock >= g.failedClock+max(retry, 1))', 'g.rule.Failed() && retry < 1<<62')],
    "gateHidesTrustExpiry": [('gate/gate.go', '\tif !passed && g.rule.Human() {', '\tif false && g.rule.Human() {')],
    "gateNeverSaves": [('gate/gate.go', '\t\tif err := save(g.cfg.SavePath, b); err != nil {', '\t\tif err := error(nil); err != nil {')],
    "gateKeepsOldGrant": [('gate/gate.go', '\tif saved.Grant.OK && saved.Grant.Height < cfg.Trusted {', '\tif false {')],
    "exchangeNoVerify": [('anchor/pulse.go', '\t\t\t\tif keys[j].Key.Verify(msg, &s.Sig) {', '\t\t\t\tif true {')],
    "exchangeOtherHash": [('anchor/pulse.go', '\tif height < p.at || height == p.at && hash != p.atHash {', '\tif height < p.at {')],
    "exchangeKeepsOld": [('anchor/pulse.go', '\t\tp.at, p.atHash, p.peerSigs = height, hash, map[op.KeyID]fresh.Signed{}', '\t\tp.at, p.atHash = height, hash')],
    "gateNowFromAnswer": [('gate/gate.go', '\tg.provisional = t0\n', '\tg.provisional = a.Clock\n')],
    "gateSetsAtHead": [('gate/gate.go', '\tset, ok := g.sets(a.Pulse.Height - 1)\n', '\tset, ok := g.sets(a.Pulse.Height)\n')],
    "gateKnownSetAtHead": [('gate/gate.go', '\tknown, ok := g.sets(a.Pulse.Height - 1)\n', '\tknown, ok := g.sets(a.Pulse.Height)\n')],
    "refusalSameBoot": [('fresh/refusal.go', '\tif r.s.Boot != boot {', '\tif false {')],
    "gateReferenceExempt": [('gate/gate.go', '\t\t\tm := refused(why)\n\t\t\tfailed[i] = true\n', '\t\t\tm := refused(why)\n\t\t\tfailed[i] = m.code != CodeReference\n')],
    "refusalOnLiveRule": [('fresh/refusal.go', '\t\tc := *r\n\t\tc.onBoot(boot)\n\t\treturn c.Refusal(h, boot, anchorClock)', '\t\tr.onBoot(boot)\n\t\treturn r.Refusal(h, boot, anchorClock)')],
    "refusalReferenceFirst": [('fresh/refusal.go', '\tcase !r.heightOK(h):\n\t\treturn RefusedHeight\n\tcase !r.timeOK(h, boot):\n\t\treturn RefusedReference\n', '\tcase !r.timeOK(h, boot):\n\t\treturn RefusedReference\n\tcase !r.heightOK(h):\n\t\treturn RefusedHeight\n')],
    "gateLateBlamesAnchor": [('gate/gate.go', ' && code != CodeLate }', ' }')],
    "gateNoLateDrop": [('gate/gate.go', '\tif g.late(clock, back) {', '\tif g.late(clock, back) && false {')],
    "gateLateAfterCheck": [('gate/gate.go', '\tback, err := g.clock.Seconds()\n\tif err != nil {\n\t\treturn nil, nil, miss{class: classOther, err: err}\n\t}\n\tif g.late(clock, back) {\n\t\treturn nil, nil, miss{code: CodeLate, class: classLate, err: errLate}\n\t}\n', ''), ('gate/gate.go', '\tif head.Height != a.Pulse.Height {\n\t\treturn nil, nil, invalid(errHead)\n\t}\n', '\tif head.Height != a.Pulse.Height {\n\t\treturn nil, nil, invalid(errHead)\n\t}\n\tback, err := g.clock.Seconds()\n\tif err != nil {\n\t\treturn nil, nil, miss{class: classOther, err: err}\n\t}\n\tif g.late(clock, back) {\n\t\treturn nil, nil, miss{code: CodeLate, class: classLate, err: errLate}\n\t}\n')],
    "gateSavesOnlyGrants": [('gate/gate.go', '\tif b := after.Append(nil); !bytes.Equal(b, before) {', '\tif b := after.Append(nil); passed && !bytes.Equal(b, before) {')],
    "ruleSameHeadAnyBoot": [('fresh/rule.go', 'h.Time == g.Time && g.Base.Boot == r.s.Boot)', 'h.Time == g.Time)')],
    "pinnedAgedFromLedger": [('follow/pinned.go', '\tif p.base != nil {\n\t\tbase = max(base, p.base())\n\t}\n', '\t_ = p.base\n')],
    "anchorNoMarkAtStart": [('anchor/app.go', '\ta.publish()\n\ta.mark()\n\treturn a, nil', '\ta.publish()\n\treturn a, nil')],
    "checkReplayAtHead": [("fold/check.go", "c.f.Apply(e, c.at[i]) != nil {", "c.f.Apply(e, c.f.last) != nil {"), ("fold/check.go", "\tfor i, end := range c.ends {", "\tfor _, end := range c.ends {")],
    "timeAheadAccepted": [("anchor/app.go", "\tif req.Time.After(a.clock().Add(time.Duration(a.cfg.TimeTolerance) * time.Second)) {", "\tif false {")],
    "haltIgnored": [("anchor/app.go", "return a.cfg.HaltHeight > 0 && height > a.cfg.HaltHeight }", "return false }")],
    "regenGenesisNotAnchors": [("anchor/node.go", "\t\tfor _, a := range st.Control().Anchors {\n\t\t\tif bytes.Equal(a.Validator[:], key) {\n\t\t\t\treturn true", "\t\tfor _, a := range st.Control().Anchors {\n\t\t\tif bytes.Equal(a.Validator[:], key) {\n\t\t\t\treturn false")],
    "exportUnlocked": [("anchor/regenesis.go", "\tcfg := nc.comet(home)\n\tdb, err := dbm.NewDB(", "\tif _, err := New(fold.Ed25519P256{}, nc.App); err != nil {\n\t\treturn nil, err\n\t}\n\tcfg := nc.comet(home)\n\tdb, err := dbm.NewDB(")],
    "dpNoOutbound": [("dataplane/dataplane.go", "\t\tif peer[f] || f == self || !t.InForce(f) {\n\t\t\tcontinue", "\t\tif true {\n\t\t\tcontinue")],
    "dpSelfNotInForce": [("dataplane/dataplane.go", "\tif !t.InForce(self) {\n\t\treturn nil, ErrNotInForce", "\tif false {\n\t\treturn nil, ErrNotInForce")],
    "dpAddressNoDomain": [("dataplane/dataplane.go", "\th.Write([]byte(addressDomain))\n", "")],
    "dpIndexNoIPv4": [("dataplane/dataplane.go", "\t\tif p.HasIPv4 {\n\t\t\tc.byAddr = append(c.byAddr, entry{Mapped(p.IPv4), p.Node, i})\n\t\t}\n", "")],
    "tunnelOutboundOpen": [("agent/tunnel/guard.go", "\t\tif sizes[i] > 0 && !g.f.Outbound(", "\t\tif sizes[i] > 0 && false && !g.f.Outbound(")],
    "tunnelReceivedOpen": [("agent/tunnel/guard.go", "\t\tif g.f.Received(bufs[i][offset:]) {", "\t\tif true || g.f.Received(bufs[i][offset:]) {")],
    "tunnelKeepsGone": [("agent/tunnel/tunnel.go", "\t\t\tt.dev.RemovePeer(device.NoisePublicKey(old[i].WireGuard))\n\t\t\ti++\n", "\t\t\ti++\n")],
    "tunnelStaleKeepsPeers": [("agent/tunnel/tunnel.go", "\tt.dev.RemoveAllPeers()\n", "")],
    "tunnelFailOpen": [("agent/tunnel/tunnel.go", "func (t *Tunnel) fail(err error) error {\n\tt.stale()\n", "func (t *Tunnel) fail(err error) error {\n")],
    "tunnelNoSortCheck": [("agent/tunnel/tunnel.go", "\tif !slices.IsSortedFunc(", "\tif false && !slices.IsSortedFunc(")],
    "daemonIgnoresFresh": [("agent/daemon/daemon.go", "\t\tif !d.g.Fresh() {\n", "\t\tif false {\n"), ("agent/daemon/daemon.go", "\tif !d.g.Fresh() {\n\t\td.down()\n\t\treturn nil", "\tif false {\n\t\td.down()\n\t\treturn nil")],
    "daemonNoCatchupGate": [("agent/daemon/daemon.go", "\t\tif !d.g.Fresh() {\n", "\t\tif false {\n")],
    "daemonNoFinalGate": [("agent/daemon/daemon.go", "\tif !d.g.Fresh() {\n\t\td.down()\n\t\treturn nil", "\tif false {\n\t\td.down()\n\t\treturn nil")],
    "daemonAppliesOnce": [("agent/daemon/daemon.go", "\tif d.seen && gen == d.gen {", "\tif d.seen && (gen == d.gen || d.up) {")],
    "daemonDownKeepsSeen": [("agent/daemon/daemon.go", "\td.stale()\n\td.seen = false\n", "\td.stale()\n")],
    "daemonOutKeepsTunnel": [("agent/daemon/daemon.go", "\t\t\td.log.Info(\"out of the data plane\", \"err\", err)\n\t\t}\n\t\td.stale()\n", "\t\t\td.log.Info(\"out of the data plane\", \"err\", err)\n\t\t}\n")],
    "daemonFatalIgnored": [("agent/daemon/daemon.go", "\t\tif follow.Fatal(err) {", "\t\tif false && follow.Fatal(err) {")],
    "daemonNoWatchdog": [("agent/daemon/daemon.go", "\tif d.live.Load() && !d.g.Fresh() {", "\tif false {")],
    "daemonDropIgnored": [("agent/daemon/daemon.go", "\tif d.drop.Swap(false) {\n\t\td.t.Stale()\n", "\tif d.drop.Swap(false) {\n")],
    "controlNoAuth": [("agent/control/control.go", "\tif err != nil || !s.allowed(uid) {", "\tif err != nil || false && !s.allowed(uid) {")],
    "controlNoLimit": [("agent/control/control.go", "\tif n > maxMessage {\n\t\treturn 0, nil, ErrTooLong", "\tif false {\n\t\treturn 0, nil, ErrTooLong")],
    "signAnyEnroll": [("agent/run/run.go", "\t\tif o.Body.Enroll.Node.ID() != own || o.Body.Enroll.WireGuard != a.keys.WireGuardPublic() {", "\t\tif false {")],
    "signAnyChain": [("agent/run/run.go", "\tif !bytes.Equal(o.ChainID, a.chainID) {\n\t\treturn nil, ErrForeign", "\tif len(o.ChainID) < 0 && !bytes.Equal(o.ChainID, a.chainID) {\n\t\treturn nil, ErrForeign")],
    "signAnyKind": [("agent/run/run.go", "\tdefault:\n\t\treturn nil, ErrForeign\n\t}\n\tif _, err := d.Sign(", "\tdefault:\n\t}\n\tif _, err := d.Sign(")],
    "runAnyGenesis": [("agent/chain/chain.go", "|| !bytes.Equal(have, want) {", "|| len(have) < 0 && !bytes.Equal(have, want) {")],
    "controlNoDirCheck": [("agent/control/control.go", "\tif err := CheckDir(dir); err != nil {", "\tif err := CheckDir(dir); false && err != nil {")],
    "controlNoCap": [("agent/control/control.go", "\t\tdefault:\n\t\t\tc.Close()\n", "\t\tdefault:\n\t\t\tgo s.serve(c)\n")],
    "runAllowAny": [("agent/run/run.go", "\treturn uid == 0 || uid == uint32(os.Getuid()) || slices.Contains(a.cfg.Control.Allow, uid)", "\treturn true || uid == 0 || uid == uint32(os.Getuid()) || slices.Contains(a.cfg.Control.Allow, uid)")],
    "signReenroll": [("agent/run/run.go", "\t\tif _, known := s.KeyByID(own); known {", "\t\tif _, known := s.KeyByID(own); false && known {")],
    "signerAcceptsOtherDraft": [("cmd/writ-agent/main.go", "|| count(back) != count(d)+1 {", "&& false {")],
    "privsepAnyIPv6": [("agent/privsep/privsep.go", "\t\tif [6]byte(b[:6]) != [6]byte(p.prefix) {", "\t\tif false && [6]byte(b[:6]) != [6]byte(p.prefix) {")],
    "privsepAnyIPv4": [("agent/privsep/privsep.go", "\t\tif !params.CarrierGrade.Contains(a) {", "\t\tif false && !params.CarrierGrade.Contains(a) {")],
    "privsepChangeable": [("agent/privsep/privsep.go", "\tif have.IsValid() && *have != a {", "\tif false && have.IsValid() && *have != a {")],
    "privsepPinAfterAdd": [("agent/privsep/privsep.go", "\t*have = a\n\tif *done {\n\t\treturn nil\n\t}\n\tif err := p.ops.Add(p.ifname, pfx); err != nil {\n\t\treturn err\n\t}\n", "\tif *done {\n\t\treturn nil\n\t}\n\tif err := p.ops.Add(p.ifname, pfx); err != nil {\n\t\treturn err\n\t}\n\t*have = a\n")],
    "privsepEmptyStops": [("agent/privsep/privsep.go", "\t\tcase n < headLen || n > maxRequest:", "\t\tcase n < headLen:\n\t\t\treturn nil\n\t\tcase n > maxRequest:")],
    "spawnGroupRoot": [("agent/privsep/spawn.go", "\tif uid == 0 || gid == 0 {", "\tif uid == 0 {")],
    "spawnAsRoot": [("agent/privsep/spawn.go", "\tif uid == 0 || gid == 0 {", "\tif gid == 0 {")],
    "spawnUnsealed": [("agent/privsep/spawn.go", "\tif err := seal(); err != nil {", "\tif err := error(nil); err != nil {")],
    "linkedOneWay": [("access/access.go", "(t.reaches(a, b) || t.reaches(b, a))", "t.reaches(a, b)")],
    "endpointNoChain": [("endpoint/endpoint.go", "\treturn r.appendBody(codec.AppendBytes(append(dst, recordDomain...), chainID))", "\treturn r.appendBody(append(dst, recordDomain...))")],
    "endpointAnyPort": [("endpoint/endpoint.go", " || ip.IsLinkLocalUnicast() || a.Port() == 0 {", " || ip.IsLinkLocalUnicast() {")],
    "endpointLinkLocal": [("endpoint/endpoint.go", " || ip.IsLinkLocalUnicast() || a.Port() == 0 {", " || a.Port() == 0 {")],
    "endpointReserved": [("endpoint/endpoint.go", "\t\treturn b[0] != 0 && b[0] < 240", "\t\treturn b[0] != 0")],
    "endpointUnorderedTargets": [("endpoint/member.go", " || t.IsRoot() || i > 0 && bytes.Compare(out[i-1][:], t[:]) >= 0 {", " || t.IsRoot() {")],
    "endpointDupAddrs": [("endpoint/endpoint.go", "\t\tif !Valid(a) || has(r.addrs[:i], a) {", "\t\tif !Valid(a) {")],
    "endpointUnsignedTargets": [("endpoint/member.go", "\tfor i := range targets {\n\t\tdst = codec.AppendBytes(dst, targets[i][:])\n\t}\n\treturn dst", "\treturn dst")],
    "endpointsAnyTarget": [("anchor/endpoints.go", "ok && d.Table.Linked(from, t.Fact) {", "ok {")],
    "endpointsAnyHeight": [("anchor/endpoints.go", "\tat, ok := e.blockTime(r.Height, &r.HeaderHash)\n\tif !ok {", "\tat, _ := e.blockTime(r.Height, &r.HeaderHash)\n\tif false {")],
    "endpointsAnyAge": [("anchor/endpoints.go", "\treturn head.Sub(at) <= ", "\treturn true || head.Sub(at) <= ")],
    "endpointsAnyHash": [("anchor/endpoints.go", "at == nil || !bytes.Equal(at.BlockID.Hash, hash[:])", "at == nil")],
    "endpointsUnsigned": [("anchor/endpoints.go", "\tif !r.Verify(&n.Key, e.chainID, nil) {", "\tif false {")],
    "endpointsQueryUnsigned": [("anchor/endpoints.go", "\tif !q.Verify(&n.Key, e.chainID, nil) {", "\tif false {")],
    "endpointsServeStale": [("anchor/member.go", "s.record != nil && e.within(int64(s.height), s.at, top, head.Header.Time) {", "s.record != nil {")],
    "endpointsAnswerRereads": [("anchor/member.go", "s.record != nil && e.within(int64(s.height), s.at, top, head.Header.Time) {", "s.record != nil && e.within(int64(s.height), s.at, top, e.blocks.LoadBlockMeta(top).Header.Time) {")],
    "endpointsSlotTimeUnset": [("anchor/endpoints.go", "bytes.Clone(b), at, now\n", "bytes.Clone(b), at.AddDate(-1, 0, 0), now\n")],
    "endpointsSameSeq": [("anchor/endpoints.go", "seq <= s.seq", "seq < s.seq")],
    "endpointsNoRate": [("anchor/endpoints.go", "now.Sub(s.published) < ", "false && now.Sub(s.published) < ")],
    "endpointsNoQueryRate": [("anchor/endpoints.go", "now.Sub(e.slots[f].queried) < ", "false && now.Sub(e.slots[f].queried) < ")],
    "reachAnyNode": [("agent/reach/reach.go", "\t\tif p.ID != id {\n\t\t\tcontinue", "\t\tif false && p.ID != id {\n\t\t\tcontinue")],
    "reachUnverified": [("agent/reach/reach.go", "ok && r.Seq <= b.seq || !r.Verify(&p.Key, w.cfg.ChainID, nil) {", "ok && r.Seq <= b.seq {")],
    "reachOlderSeq": [("agent/reach/reach.go", "ok && r.Seq <= b.seq || ", "false && ok && r.Seq <= b.seq || ")],
    "reachAnyAddr": [("agent/reach/reach.go", "\t\t\tif w.cfg.Policy.Usable(a) && a != p.Known {", "\t\t\tif a != p.Known {")],
    "reachLoopback": [("agent/reach/reach.go", " || ip.IsLoopback() && !p.Loopback || ", " || ")],
    "reachNetworkAddr": [("agent/reach/reach.go", "\treturn !ip.Is6() || [6]byte(ip.AsSlice()[:6]) != p.Network", "\treturn true")],
    "reachKeepsGone": [("agent/reach/reach.go", "\tw.best = keep\n", "\t_ = keep\n")],
    "reachOwnInterface": [("agent/reach/reach.go", "ifc.Up && ifc.Name != p.Own && ", "ifc.Up && ")],
    "reachNoRotation": [("agent/reach/reach.go", "\tw.cursor = (w.cursor + n) % len(snap.Peers)\n", "")],
    "probeNoPadding": [("probe/probe.go", "[4]byte(b[:4]) != requestMagic || !zero(b[4+NonceSize:])", "[4]byte(b[:4]) != requestMagic")],
    "probeNoMagic": [("probe/probe.go", "len(b) != Size || [4]byte(b[:4]) != requestMagic ||", "len(b) != Size ||")],
    "reflectNoRate": [("anchor/reflect.go", "\t\tif tokens < 1 {", "\t\tif false {")],
    "reflexPassesAnswers": [("agent/reflex/reflex.go", "\t\t\tcase len(m) > 0 && m[0] >= 1 && m[0] <= 4:\n", "\t\t\tcase len(m) > 0 && m[0] >= 1 && m[0] <= 4, probe.IsAnswer(m):\n")],
    "reflexAnySource": [("agent/reflex/reflex.go", "p.nonce == nonce && p.anchor == from &&", "p.nonce == nonce && (p.anchor == from || from.IsValid()) &&")],
    "reflexAnyNonce": [("agent/reflex/reflex.go", "p.nonce == nonce && p.anchor == from &&", "(p.nonce == nonce || len(nonce) > 0) && p.anchor == from &&")],
    "reflexNoCompact": [("agent/reflex/reflex.go", "\t\t\t\tcopy(bufs[j], bufs[i][:sizes[i]])\n", "")],
    "reflexAnyMajority": [("agent/reflex/reflex.go", "2*same > answered", "same > 0")],
    "reflexNoSymmetric": [("agent/reflex/reflex.go", "c.Addr() == a.Addr() && c.Port() != a.Port()", "false")],
    "reflexSendWaits": [("agent/reflex/reflex.go", "\t\t\tb.mu.Lock()\n\t\t\tb.finish()\n\t\t\tb.mu.Unlock()\n", "")],
    "reflexLastAnswerWins": [("agent/reflex/reflex.go", " && p.anchor == from && !p.got.IsValid() {", " && p.anchor == from {")],
    "reflexNoUnmap": [("agent/reflex/reflex.go", "\tfrom := unmap(source(ep))\n", "\tfrom := source(ep)\n")],
    "reflectorNameAllowed": [("agent/config/config.go", "if err != nil || !endpoint.Valid(a) || params.CarrierGrade", "if err != nil || !endpoint.Valid(netip.AddrPortFrom(a.Addr().WithZone(\"\"), a.Port())) || params.CarrierGrade")],
    "reachNoRotate": [("agent/reach/reach.go", "b.cur, b.trying, b.set = i, now, now", "b.trying, b.set = now, now")],
    "reachRotatesFresh": [("agent/reach/reach.go", "case !b.seen.Before(b.set) && now.Sub(b.seen) < w.cfg.Session:", "case false:")],
    "reachInheritsSession": [("agent/reach/reach.go", "case !b.seen.Before(b.set) && now.Sub(b.seen) < w.cfg.Session:", "case !b.seen.IsZero() && now.Sub(b.seen) < w.cfg.Session:")],
    "reachForgetsLast": [("agent/reach/reach.go", ", last: b.last, seen: b.seen, tick: b.tick}", "}")],
    "reachZeroIsHandshake": [("agent/reach/reach.go", "\t\t\tif st.Last.IsZero() {\n\t\t\t\tb.seen = time.Time{}\n\t\t\t}\n", "")],
    "reachWallClock": [("agent/reach/reach.go", "\t\t\t\tb.seen = now\n", "\t\t\t\tb.seen = st.Last\n")],
    "reachRotatesIdle": [("agent/reach/reach.go", "\t\tcase !sent:\n", "\t\tcase !sent && false:\n")],
    "reachRotatesEarly": [("agent/reach/reach.go", "now.Sub(b.trying) >= w.dead()", "true")],
    "reachSwitchExact": [("agent/reach/reach.go", "now.Sub(b.trying) >= w.dead()", "now.Sub(b.trying) >= w.cfg.Switch")],
    "reachAdvanceBlankTrying": [("agent/reach/reach.go", "b.cur, b.trying, b.set = i, now, now", "b.cur, b.trying, b.set = i, time.Time{}, now")],
    "reachDeadTooShort": [("agent/reach/reach.go", "return w.cfg.Switch - w.cfg.Switch/5", "return w.cfg.Switch / 2")],
    "reachResetsCursor": [("agent/reach/reach.go", "if ok && b.cur < b.n && a == b.addr() {", "if false && a == b.addr() {")],
    "reachKeepsFirstOnly": [("agent/reach/reach.go", "\t\t\ts.n++\n", "\t\t\ts.n = 1\n")],
    "tunnelHandshakeZero": [("agent/tunnel/tunnel.go", "len(dst) > 0 && (sec != 0 || n != 0)", "len(dst) > 0")],
    "tunnelNoCounters": [("agent/tunnel/tunnel.go", "\t\t\t\tdst[len(dst)-1].Tx, _ = strconv.ParseUint(v, 10, 64)\n", "")],
    "configSessionFloor": [("agent/config/config.go", "c.Endpoints.Session < Duration(190*time.Second)", "c.Endpoints.Session < 0")],
    "configSwitchFloor": [("agent/config/config.go", "c.Endpoints.Switch < Duration(8*time.Second)", "c.Endpoints.Switch < 0")],
    "tunnelNoKick": [("agent/tunnel/tunnel.go", "\t\tp.SendHandshakeInitiation(false)\n", "\t\t_ = p\n")],
    "tunnelNoSecondKick": [("agent/tunnel/tunnel.go", "\t\tk := e.WireGuard\n\t\ttime.AfterFunc(RepeatHandshake, func() { t.kick(&k) })\n", "")],
    "tunnelNoKeepalive": [("agent/tunnel/tunnel.go", "\\nendpoint=\" + e.Addr + \"\\n\" + t.keepalive); err != nil {", "\\nendpoint=\" + e.Addr + \"\\n\"); err != nil {")],
    "tunnelKeepaliveWithoutEndpoint": [("agent/tunnel/tunnel.go", "\t\treturn true\n\t}\n\treturn false\n", "\t\treturn true\n\t}\n\tb.WriteString(t.keepalive)\n\treturn false\n")],
    "relayAnySize": [("relay/relay.go", " || !wireGuardSize(p[0], len(p)) {", " || p[0] < 1 || p[0] > 4 {")],
    "relayAnyType": [("relay/relay.go", "\tcase 4:\n\t\treturn n%16 == 0\n\t}\n\treturn false", "\tcase 4:\n\t\treturn n%16 == 0\n\t}\n\treturn true")],
    "relayNoMax": [("relay/relay.go", " || len(b) > HeaderSize+max || ", " || ")],
    "relayNoMin": [("relay/relay.go", "len(b) < HeaderSize+MinPacket || ", "len(b) < HeaderSize+4 || ")],
    "relayNoDomain": [("relay/relay.go", "return r.appendBody(codec.AppendBytes(append(dst, domain...), chainID))", "return r.appendBody(append(dst, domain...))")],
    "relayNoNonce": [("relay/relay.go", "\treturn codec.AppendBytes(dst, r.Nonce[:])\n}", "\treturn codec.AppendBytes(dst, make([]byte, NonceSize))\n}")],
    "relayHelloPadding": [("relay/relay.go", "[4]byte(b[:4]) == helloMagic && zero(b[4:])", "[4]byte(b[:4]) == helloMagic")],
    "relaydNoLinked": [("agent/relayd/relayd.go", "if !ok || !d.Table.Linked(src, dn.Fact) {", "if !ok {")],
    "relaydAnyNonce": [("agent/relayd/relayd.go", "if !hmac.Equal(r.Nonce[:], cur[:]) && !hmac.Equal(r.Nonce[:], prev[:]) {", "if len(cur) < 0 && len(prev) < 0 {")],
    "relaydOldNonce": [("agent/relayd/relayd.go", "cur, prev := s.nonce(from, e), s.nonce(from, e-1)", "cur, prev := s.nonce(from, e), s.nonce(from, e-3)")],
    "relaydNoVerify": [("agent/relayd/relayd.go", "if !r.Verify(&n.Key, s.cfg.ChainID, s.msg) {", "if false {")],
    "relaydNoExpiry": [("agent/relayd/relayd.go", " || now.After(s.sessions[f].expires) {", " {")],
    "relaydNoPacketRate": [("agent/relayd/relayd.go", "!ss.packets.take(now, s.cfg.NodeRate, s.cfg.NodeRate, 1) || ", "")],
    "relaydNoReview": [("agent/relayd/relayd.go", "\t\t\tif !d.Table.InForce(state.FID(f)) {\n\t\t\t\ts.drop(state.FID(f))", "\t\t\tif false {\n\t\t\t\ts.drop(state.FID(f))")],
    "relaydKeepsTakenAddr": [("agent/relayd/relayd.go", "\tif other, ok := s.byAddr[from]; ok && other != n.Fact {\n\t\ts.drop(other)\n\t}\n", "")],
    "relaydKeepsOldAddr": [("agent/relayd/relayd.go", "\ts.drop(n.Fact)\n\tif ss.bytes.last.IsZero() {", "\tif ss.bytes.last.IsZero() {")],
    "relaydNoControlRate": [("agent/relayd/relayd.go", "\t\tif !s.hellos.hello(now, s.bucket(from), s.cfg.HelloRate, s.cfg.SourceFloor) {", "\t\tif false {")],
    "relaydNoRegisterRate": [("agent/relayd/relayd.go", "\tif !s.regs.register(now, s.bucket(from), s.cfg.RegisterRate, s.cfg.SourceShare) {", "\tif false {")],
    "relaydSharedBudget": [("agent/relayd/relayd.go", "\t\tif !s.hellos.hello(now, s.bucket(from), s.cfg.HelloRate, s.cfg.SourceFloor) {", "\t\tif !s.regs.register(now, s.bucket(from), s.cfg.HelloRate, 1) {")],
    "relaydHelloBucketGate": [("agent/relayd/relayd.go", "\treturn l.all.take(now, rate, rate, 1) || l.floor[i].take(now, floor, 1, 1)", "\treturn l.floor[i].take(now, rate, rate, 1) \u0026\u0026 (l.all.take(now, rate, rate, 1) || l.floor[i].take(now, floor, 1, 1))")],
    "relaydNoSourceShare": [("agent/relayd/relayd.go", "return l.share[i].take(now, rate*share, max(rate*share, 1), 1) && l.all", "return l.all")],
    "relaydShareIsWholeRate": [("agent/relayd/relayd.go", "l.share[i].take(now, rate*share, max(rate*share, 1), 1)", "l.share[i].take(now, rate, rate, 1)")],
    "relaydNoSourceFloor": [("agent/relayd/relayd.go", "\treturn l.all.take(now, rate, rate, 1) || l.floor[i].take(now, floor, 1, 1)", "\treturn l.all.take(now, rate, rate, 1)")],
    "relaydFloorBurst": [("agent/relayd/relayd.go", "l.floor[i].take(now, floor, 1, 1)", "l.floor[i].take(now, floor, rate, 1)")],
    "relaydRegisterFloor": [("agent/relayd/relayd.go", "limit{share: make([]bucket, s.cfg.Buckets)}", "limit{share: make([]bucket, s.cfg.Buckets), floor: make([]bucket, s.cfg.Buckets)}"), ("agent/relayd/relayd.go", "return l.share[i].take(now, rate*share, max(rate*share, 1), 1) && l.all.take(now, rate, rate, 1)", "return l.share[i].take(now, rate*share, max(rate*share, 1), 1) && (l.all.take(now, rate, rate, 1) || l.floor[i].take(now, 1, 1, 1))")],
    "relaydRegsOneBucket": [("agent/relayd/relayd.go", "\tif !s.regs.register(now, s.bucket(from),", "\tif !s.regs.register(now, 0,")],
    "relaydOneBucket": [("agent/relayd/relayd.go", "\treturn int(binary.LittleEndian.Uint64(sum[:]) % uint64(s.cfg.Buckets))", "\treturn int(binary.LittleEndian.Uint64(sum[:]) % 1)")],
    "relaydBucketByHost": [("agent/relayd/relayd.go", "\t\tcopy(in[33:], v[:6])\n", "\t\tcopy(in[33:], v[10:])\n")],
    "relaydNoByteRate": [("agent/relayd/relayd.go", " || !ss.bytes.take(now, s.cfg.NodeBytes, s.cfg.NodeBytes, float64(len(p))) {", " || len(p) < 0 {")],
    "relaydRefillsOnMove": [("agent/relayd/relayd.go", "\tif ss.bytes.last.IsZero() {\n\t\tss.packets = bucket", "\tif true {\n\t\tss.packets = bucket")],
    "relaydRegsBeforeNonce": [("agent/relayd/relayd.go", "\te := s.epoch(now)\n\tcur, prev := s.nonce(from, e), s.nonce(from, e-1)\n\tif !hmac.Equal(r.Nonce[:], cur[:]) && !hmac.Equal(r.Nonce[:], prev[:]) {\n\t\treturn nil, netip.AddrPort{}\n\t}\n\tif !s.regs.register(now, s.bucket(from), s.cfg.RegisterRate, s.cfg.SourceShare) {\n\t\treturn nil, netip.AddrPort{}\n\t}\n", "\tif !s.regs.register(now, s.bucket(from), s.cfg.RegisterRate, s.cfg.SourceShare) {\n\t\treturn nil, netip.AddrPort{}\n\t}\n\te := s.epoch(now)\n\tcur, prev := s.nonce(from, e), s.nonce(from, e-1)\n\tif !hmac.Equal(r.Nonce[:], cur[:]) && !hmac.Equal(r.Nonce[:], prev[:]) {\n\t\treturn nil, netip.AddrPort{}\n\t}\n")],
    "relaydNoUnmap": [("agent/relayd/relayd.go", "\tfrom = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())\n", "")],
    "relaydNoRewrite": [("agent/relayd/relayd.go", "\t*id = ss.id\n", "")],
    "relaydAnyChain": [("agent/relayd/relayd.go", "s.cfg.ChainID, s.msg) {", "nil, s.msg) {")],
    "reflexRelayAnySender": [("agent/reflex/relay.go", "\tif !ok {\n\t\treturn false\n\t}\n\t*size = copy(buf, p)", "\tif !ok {\n\t\tfor _, x := range *m {\n\t\t\te = x\n\t\t}\n\t}\n\t*size = copy(buf, p)")],
    "reflexRelayNoHeader": [("agent/reflex/relay.go", "append(relay.AppendHeader(bt.mem[i][:0], &e.peer), p...)", "append(bt.mem[i][:0], p...)")],
    "reflexRelayKeepsHeader": [("agent/reflex/relay.go", "\t*size = copy(buf, p)\n", "\t_ = p\n")],
    "reflexPassesJunk": [("agent/reflex/reflex.go", "\t\t\t\tb.control(m, eps[i])\n\t\t\t\tcontinue\n", "\t\t\t\tb.control(m, eps[i])\n")],
    "reflexRegisterAnyAck": [("agent/reflex/relay.go", "if got, _ := relay.ParseAck(m); got != n {", "if got, _ := relay.ParseAck(m); false && got != n {")],
    "pingAnyTarget": [("agent/reflex/ping.go", "if peers == nil || !ok || ping.To != peers.Self {", "if peers == nil || !ok {")],
    "pingNoVerify": [("agent/reflex/ping.go", "\tif valid {\n", "\tif valid || true {\n")],
    "pingNoRate": [("agent/reflex/ping.go", "if !ok || !b.pong.take(time.Now()) {", "if !ok {")],
    "reachDirectAnyAddr": [("agent/reach/reach.go", "\t\tif b.addrs[i] != a {\n\t\t\tcontinue", "\t\tif false {\n\t\t\tcontinue")],
    "reachNoRelayForSilent": [("agent/reach/reach.go", "if !ok && stubs && (p.Known.IsValid() || len(w.relays) > 0) {", "if !ok && stubs && p.Known.IsValid() {")],
    "reachEarlyApplyStubs": [("agent/reach/reach.go", "\t\tw.place(snap, false)\n", "\t\tw.place(snap, true)\n")],
    "reachRoamedToFirstAddr": [("agent/reach/reach.go", "if ok && b.roamed && !found && len(w.relays) > 0 {", "if ok && b.roamed && !found && false {")],
    "reachRoamedNoProbe": [("agent/reach/reach.go", "s.probe = b.probe || !kept && s.cur >= s.n && s.n > 0\n", "s.probe = b.probe || !kept && s.cur >= s.n && s.n > 0 && !b.roamed\n")],
    "reachRoamedFreshSet": [("agent/reach/reach.go", "\t\t\ts.cur, s.trying, s.set = s.n, b.trying, b.set\n", "\t\t\ts.cur, s.trying, s.set = s.n, b.trying, w.cfg.Now()\n")],
    "reachRelayLosesCursor": [("agent/reach/reach.go", "if ok && b.cur >= b.n {", "if false && ok && b.cur >= b.n {")],
    "reflexHoldNone": [("agent/run/reflexive.go", "\tif reflectors > 0 && h.addr.IsValid() && h.quiet < hold &&", "\tif false && h.addr.IsValid() && h.quiet < hold &&")],
    "reflexHoldForever": [("agent/run/reflexive.go", " && h.quiet < hold && ", " && ")],
    "reflexHoldOverAnswer": [("agent/run/reflexive.go", "slices.ContainsFunc(got, netip.AddrPort.IsValid) {", "slices.ContainsFunc(got, netip.AddrPort.IsValid) && !h.addr.IsValid() {")],
    "reflexHoldFirstInterfaces": [("agent/run/reflexive.go", "\t\th.ifcs = append(h.ifcs[:0], ifcs...)\n", "\t\tif len(h.ifcs) == 0 {\n\t\t\th.ifcs = append(h.ifcs[:0], ifcs...)\n\t\t}\n")],
    "reflexHoldNoMajorityKeeps": [("agent/run/reflexive.go", "\t\th.addr, h.quiet = refl, 0\n", "\t\tif refl.IsValid() || sym {\n\t\t\th.addr = refl\n\t\t}\n\t\th.quiet = 0\n")],
    "reflexHoldWithoutReflectors": [("agent/run/reflexive.go", "\tif reflectors > 0 && h.addr.IsValid()", "\tif h.addr.IsValid()")],
    "configReflexHoldOff": [("agent/config/config.go", "ReflexHold: 2,", "ReflexHold: 0,")],
    "configReflexHoldBounds": [("agent/config/config.go", "c.Endpoints.ReflexHold < 0, c.Endpoints.ReflexHold > 8,", "c.Endpoints.ReflexHold < 1, c.Endpoints.ReflexHold > 7,")],
    "reflexHoldAcrossInterfaces": [("agent/run/reflexive.go", " && slices.EqualFunc(h.ifcs, ifcs, sameInterface) {", " {")],
    "runReflexiveNoInterfaces": [("agent/run/run.go", "a.held.next(len(reflect), got, ifcs, a.cfg.Endpoints.ReflexHold)", "a.held.next(len(reflect), got, nil, a.cfg.Endpoints.ReflexHold)")],
    "runPacedNoMove": [("agent/run/run.go", "if next, wait = paced(next, last, gap, time.Now()); wait > 0 {\n\t\t\t\tsoon.Reset(wait)\n", "if next, wait = paced(next, last, gap, time.Now()); wait > 0 {\n\t\t\t\t_ = wait\n")],
    "reachRepublishSameSet": [("agent/reach/reach.go", "\tcase !slices.Equal(cands, w.took.addrs):\n", "\tcase true:\n")],
    "reachRepublishAfterGap": [("agent/reach/reach.go", "\treturn max(w.again.Sub(w.cfg.Now()), 0)\n", "\treturn max(w.again.Sub(w.cfg.Now()), time.Millisecond)\n")],
    "reachRepublishNeedsAll": [("agent/reach/reach.go", "\tcase slices.ContainsFunc(answers, func(a []byte) bool { return a != nil }):\n", "\tcase !slices.ContainsFunc(answers, func(a []byte) bool { return a == nil }):\n")],
    "reachRepublishRefusalMoves": [("agent/reach/reach.go", "\t\tw.again = w.took.at.Add(w.cfg.PublishGap)\n", "\t\tw.again = w.took.at.Add(w.cfg.PublishGap)\n\t\tw.took.at = now\n")],
    "runRepublishIgnored": [("agent/run/run.go", "\t\t\twait = nextRound(wait, a.reach.Republish(), gap)\n", "\t\t\twait = nextRound(wait, 0, gap)\n")],
    "runRepublishAtGap": [("agent/run/run.go", "\t\treturn max(again, gap)\n", "\t\treturn gap\n")],
    "runRepublishIgnoredOnBackoff": [("agent/run/run.go", "\tif again > 0 && (backoff == 0 || max(again, gap) < backoff) {\n", "\tif again > 0 && backoff == 0 {\n")],
    "runRepublishOverBackoff": [("agent/run/run.go", "\tif again > 0 && (backoff == 0 || max(again, gap) < backoff) {\n", "\tif again > 0 {\n")],
    "runRepublishNoGap": [("agent/run/run.go", "\t\treturn max(again, gap)\n", "\t\treturn again\n")],
    "runRoundReflexiveNoInterfaces": [("agent/run/run.go", "Reflexive: a.reflexive(ctx, ifcs)}", "Reflexive: a.reflexive(ctx, nil)}")],
    "runTickNoInterfaces": [("agent/run/run.go", "\t\t\tifcs, tick = a.interfaces(), false\n", "\t\t\ttick = false\n")],
    "runReflexiveHoldEight": [("agent/run/run.go", "a.held.next(len(reflect), got, ifcs, a.cfg.Endpoints.ReflexHold)", "a.held.next(len(reflect), got, ifcs, 8)")],
    "tunnelAnyEndpoint": [("agent/tunnel/tunnel.go", "\treturn err == nil && !strings.ContainsAny(e, \"\\n=\")\n", "\treturn len(e) >= 0 || err == nil\n")],
    "runNoRegister": [("agent/run/run.go", "\t\t\toffer(rounds, a.relayList())\n", "")],
    "runRegisterNoWake": [("agent/run/register.go", "\t\tcase <-wake.C:\n\t\t\tstart(r.due(time.Now()))\n", "\t\tcase <-wake.C:\n")],
    "runRegisterNoRearm": [("agent/run/register.go", "\t\t\twake.Reset(max(time.Until(at), 0))\n", "\t\t\t_ = at\n")],
    "runRoundIgnoresGap": [("agent/run/run.go", "next && !last.IsZero() && wait > 0 {", "false && next && !last.IsZero() && wait > 0 {")],
    "runGapDropsRound": [("agent/run/run.go", "\t\treturn false, wait\n", "\t\treturn false, 0\n")],
    "runNoRegisterRetry": [("agent/run/register.go", "\tg.next = now.Add(g.retry.next())\n", "\tg.next = time.Time{}\n")],
    "runRegisterRetryNoBackoff": [("agent/run/register.go", "\tg.next = now.Add(g.retry.next())\n", "\tg.next = now.Add(g.retry.base)\n")],
    "runRegisterAfterLeaving": [("agent/run/register.go", "\ti := r.index(via)\n\tif i < 0 {\n\t\treturn\n\t}\n\tg := &r.list[i]", "\ti := r.index(via)\n\tif i < 0 {\n\t\tr.list = append(r.list, registration{via: via, retry: backoff{base: r.gap, max: r.max}})\n\t\ti = len(r.list) - 1\n\t}\n\tg := &r.list[i]")],
    "runRegisterRestartsInFlight": [("agent/run/register.go", "if !g.busy && !g.next.IsZero() && !now.Before(g.next) {", "if !g.next.IsZero() && !now.Before(g.next) {")],
    "netwatchNoCoalesce": [("agent/netwatch/netwatch.go", "\t\tselect {\n\t\tcase ch <- struct{}{}:\n\t\tdefault:\n\t\t}\n", "\t\tch <- struct{}{}\n")],
    "netwatchNoClose": [("agent/netwatch/netwatch.go", "\t\t<-ctx.Done()\n\t\tf.Close()\n", "\t\t<-ctx.Done()\n")],
    "netwatchAnyMessage": [("agent/netwatch/netwatch.go", "\t\t\tif relevant(buf[:n]) {\n", "\t\t\tif n > 0 {\n")],
    "daemonRetryWhileBehind": [("agent/daemon/daemon.go", "\tapplied := uint64(0)\n\tif caught {", "\tapplied := d.src.Height()\n\tif caught {")],
    "configPerPeerAboveCapacity": [("agent/config/config.go", ", c.Filter.PerPeer > c.Filter.Capacity,", ",")],
    "configCapacityPow2": [("agent/config/config.go", ", c.Filter.Capacity&(c.Filter.Capacity-1) != 0,", ",")],
    "reflexKeepAll": [("agent/reflex/relay.go", "\t\tif _, ok := peers[k.peer]; ok {\n", "\t\tif true {\n")],
    "reflexNoHello": [("agent/reflex/relay.go", "\t\t\tb.Bind.Send([][]byte{hello}, dst)\n", "\t\t\t_, _ = dst, hello\n")],
    "reflexRelayOwnMax": [("agent/reflex/relay.go", "relay.ParseData(buf[:*size], len(buf)-relay.HeaderSize)", "relay.ParseData(buf[:*size], b.max)")],
    "pingNoTime": [("agent/reflex/ping.go", "d > peers.Window || d < -peers.Window {", "false && d > peers.Window {")],
    "reachIgnoresRoaming": [("agent/reach/reach.go", "b.tx, b.roamed = st.Tx, st.Relayed && b.cur < b.n", "b.tx, b.roamed = st.Tx, false && st.Relayed")],
    "reachDirectNoForce": [("agent/reach/reach.go", "\t\tif same {\n", "\t\tif false && same {\n")],
    "reachLeavesRelayPlaceholder": [("agent/reach/reach.go", "if ok && b.cur >= b.n {", "if ok && b.cur >= b.n && b.n > 0 {")],
    "reachNoRetryAfterRecord": [("agent/reach/reach.go", "\t\ts.probe = b.probe || !kept && s.cur >= s.n && s.n > 0\n", "\t\ts.probe = b.probe\n")],
    "reachRetryEveryRecord": [("agent/reach/reach.go", "s.probe = b.probe || !kept && s.cur", "s.probe = b.probe || s.cur")],
    "reachProbesEveryRelayed": [("agent/reach/reach.go", "if !ok || !b.probe {", "if !ok {")],
    "reachLearnedKeepsProbe": [("agent/reach/reach.go", "\t\tb.probe = false\n", "")],
    "reachKnownBornSwitched": [("agent/reach/reach.go", "\t\tif !ok && p.Known.IsValid() {\n\t\t\ts.set = time.Time{}\n\t\t}\n", "")],
    "reachKnownStubSwitched": [("agent/reach/reach.go", "b.addrs[0], b.n, b.set = p.Known, 1, time.Time{}", "b.addrs[0], b.n = p.Known, 1")],
    "reachSyncOwnClock": [("agent/reach/reach.go", "\tnow := w.cfg.Now()\n\tchanged := w.sync(now)\n", "\tchanged := w.sync(w.cfg.Now().Add(-time.Second))\n\tnow := w.cfg.Now()\n")],
    "reachRelayDropsTrying": [("agent/reach/reach.go", "s.cur, s.trying, s.set = s.n+b.cur-b.n, b.trying, b.set", "s.cur, s.set = s.n+b.cur-b.n, b.set")],
    "reachSyncNotAppliedRotate": [("agent/reach/reach.go", "\tchanged := w.sync(now)\n", "\tchanged := w.sync(now) && false\n")],
    "reachSyncNotAppliedRound": [("agent/reach/reach.go", "\tif w.sync(w.cfg.Now()) {\n\t\tw.place(snap, false)\n\t}\n\tclear(w.routes)", "\tw.sync(w.cfg.Now())\n\tclear(w.routes)")],
    "reachSyncNotAppliedRelayed": [("agent/reach/reach.go", "\tif w.sync(w.cfg.Now()) {\n\t\tw.apply(snap)\n\t}\n\tvar out []Retry", "\tw.sync(w.cfg.Now())\n\tvar out []Retry")],
    "reachSyncNotAppliedDirect": [("agent/reach/reach.go", "\tif w.sync(w.cfg.Now()) {\n\t\tw.apply(snap)\n\t}\n\tb, ok := w.best[id]", "\tw.sync(w.cfg.Now())\n\tb, ok := w.best[id]")],
    "runNoProbeAfterRound": [("agent/run/run.go", "\t\t\tif learned := a.reach.Learned(&snap); len(learned) > 0 {\n\t\t\t\ta.retryDirect(ctx, &snap, learned)\n\t\t\t}\n", "\t\t\ta.reach.Learned(&snap)\n")],
    "reachCountsEarlyHandshake": [("agent/reach/reach.go", "if b.tick.After(b.set) || !st.Last.Before(b.set) {", "if true {")],
    "reachFirstTickBlind": [("agent/reach/reach.go", "if b.tick.After(b.set) || !st.Last.Before(b.set) {", "if b.tick.After(b.set) {")],
    "reachWallClockEveryTick": [("agent/reach/reach.go", "if b.tick.After(b.set) || !st.Last.Before(b.set) {", "if !st.Last.Before(b.set) {")],
    "reachNoTick": [("agent/reach/reach.go", "\t\tb.tick = now\n", "")],
    "reflexRelayAnyVia": [("agent/reflex/relay.go", "\te, ok := (*m)[relayKey{unmap(source(*ep)), *id}]\n", "\tvar e *relayEndpoint\n\tok = false\n\tfor k, x := range *m {\n\t\tif k.peer == *id {\n\t\t\te, ok = x, true\n\t\t}\n\t}\n")],
    "reachReflexiveIgnored": [("agent/reach/reach.go", "\tif l.Reflexive.IsValid() {\n\t\tadd(l.Reflexive)", "\tif false {\n\t\tadd(l.Reflexive)")],
    "reachReflexiveUnchecked": [("agent/reach/reach.go", "\t\tadd(l.Reflexive)", "\t\tout = append(out, l.Reflexive)")],
    "runNoReflexive": [("agent/run/run.go", "local := reach.Local{Interfaces: ifcs, Reflexive: a.reflexive(ctx, ifcs)}", "local := reach.Local{Interfaces: ifcs}")],
    "reachPublishBlocks": [("agent/reach/reach.go", "\tb := r.Append(nil)\n\tctx, cancel := context.WithTimeout(ctx, w.cfg.Timeout)\n\tdefer cancel()\n", "\tb := r.Append(nil)\n")],
    "reachSeqVolatile": [("agent/reach/reach.go", "\tif err := osfile.WriteAtomic(s.path, []byte(strconv.FormatUint(s.next, 10)), 0o600); err != nil {", "\tif err := osfile.WriteAtomic(s.path+\".lost\", []byte(strconv.FormatUint(s.next, 10)), 0o600); err != nil {")],
    "assignSkipped": [("agent/run/run.go", "\tif t.assign != nil && !t.v6 {", "\tif false && t.assign != nil && !t.v6 {")],
    "assignErrorIgnored": [("agent/run/run.go", "\t\tif err := t.assign(netip.AddrFrom16(c.IPv6)); err != nil {\n\t\t\treturn 0, err", "\t\tif err := t.assign(netip.AddrFrom16(c.IPv6)); err != nil {\n\t\t\t_ = err")],
    "netcfgMaskShift": [("agent/netcfg/layout.go", "\t\t\tm[i] = byte(0xff << (8 - bits))", "\t\t\tm[i] = byte(0xff >> (8 - bits))")],
    "dpLookupAny": [("dataplane/dataplane.go", "\tif lo == len(c.byAddr) || c.byAddr[lo].addr != *addr {", "\tif lo == len(c.byAddr) {")],
    "genesisDefaultPrefix": [("genesis/genesis.go", "\tg.Params.NetworkPrefix = params.ULA{}\n", "")],
    "filterNoRecheck": [("filter/filter.go", "\t\tf.sh[i].keep(f.seed, valid)\n", "\t\t_, _ = valid, i\n")],
    "filterUnsolicitedReply": [("filter/filter.go", "\t\tif !v.Policy.Permitted(node, v.Self, p.proto, port(p.proto, p.dport)) {", "\t\tif !v.Policy.Permitted(node, v.Self, p.proto, port(p.proto, p.dport)) && !v.Policy.Permitted(v.Self, node, p.proto, p.sport) {")],
    "filterNotSelf": [("filter/filter.go", "\town := self(v, &p.dst)", "\town := true")],
    "filterStaleKeeps": [("filter/filter.go", "\t\tif v == nil {\n\t\t\treturn false\n\t\t}", "\t\tif v == nil {\n\t\t\treturn true\n\t\t}")],
    "filterV4Mapped": [("filter/packet.go", "\t\tif v4mapped(&p.src) || v4mapped(&p.dst) {\n\t\t\treturn false\n\t\t}\n", "")],
    "filterEchoAny": [("filter/filter.go", "\treturn p.request == (out == sending)", "\treturn true")],
    "filterNoPerPeer": [("filter/filter.go", "\tif c.Add(1) > int32(f.cfg.PerPeer) || !s.insert(fl, h) {", "\tif c.Add(1) < 0 || !s.insert(fl, h) {")],
    "filterSweepKeepsQuota": [("filter/filter.go", "\t\t\tf.counts[fl.slot].Add(-1)\n", "")],
    "anchorSetHalf": [("authz/bounds.go", "< len(start)\n", "< 2*len(start)\n")],
    "anchorSameValidator": [("fold/control.go", "\t\tif dupKey || dupValidator {", "\t\tif dupKey || dupValidator && false {")],
    "rootKeysMinority": [("state/genesis.go", "\treturn int(threshold)*2 > keys", "\treturn int(threshold) >= 1")],
    "rootKeysReuse": [("fold/control.go", "\t\tif !f.newKey(k) {\n\t\t\treturn ErrTaken\n\t\t}\n\t\tx.cosigner(k.Alg, k.Bytes)", "\t\tx.cosigner(k.Alg, k.Bytes)")],
    "anchorSetPerOp": [("authz/bounds.go", "3*(changed(start, cur)+removed+added)", "3*(removed+added)")],
    "anchorsNotReset": [("fold/block.go", "\terrs = errs[:len(txs)]\n\tf.startBlock()\n", "\terrs = errs[:len(txs)]\n")],
    "recheckKeepsPool": [("anchor/app.go", "\t\ta.chain.ResetPool()\n", "")],
    "appHashAliased": [("anchor/app.go", "AppHash:          slices.Clone(a.hash[:]),", "AppHash:          a.hash[:],")],
    "startIgnoresSnapshot": [("anchor/app.go", "\tif err := a.loadSnapshot(); err != nil {", "\tif err := error(nil); err != nil {")],
    "loadAnyHeight": [("anchor/snap.go", "\tif m.Height != uint64(height) || m.Regenesis != 0 {", "\tif m.Regenesis != 0 {")],
    "keepAll": [("anchor/store.go", "\tif window == 0 {\n\t\treturn slices.Clone(files[fresh:]), 0", "\tif window == 0 {\n\t\treturn slices.Clone(files), 0")],
    "snapRecordsRefused": [("anchor/snap.go", "\t\tif errs[i] != nil {\n\t\t\tcontinue", "\t\tif errs[i] != nil && false {\n\t\t\tcontinue")],
    "snapAnchorsAfter": [("anchor/snap.go", "snapshot.AnchorsOf(a.s, sn.before)", "snapshot.AnchorsOf(a.s, a.s.Control().Anchors)")],
    "snapWriteBeforeVerify": [("anchor/snap.go", "\tres, err := snapshot.Verify(b,", "\tif err := a.store.Save(a.height, b); err != nil {\n\t\treturn err\n\t}\n\tres, err := snapshot.Verify(b,")],
    "snapRetryEveryBlock": [("anchor/snap.go", "\tsn.ops, sn.triedAt, sn.tried = 0, a.time, true\n", "\tsn.tried = true\n")],
    "snapNoFloor": [("anchor/snap.go", "\treturn since >= cfg.SnapshotMinSeconds && (", "\treturn (")],
    "snapPanicEscapes": [("anchor/snap.go", "\t\tif r := recover(); r != nil {\n\t\t\tsn.b = snapshot.Builder{}", "\t\tif r := any(nil); r != nil {\n\t\t\tsn.b = snapshot.Builder{}")],
    "snapPruneBeforeState": [("anchor/snap.go", "\tsn.prev, sn.file, sn.applied, sn.arena = carried, b, sn.applied[:0], sn.arena[:0]\n\tsn.last, sn.lastAt = a.height, a.time\n\told, bytes, err := a.store.Prune(a.height, a.time, a.window(), a.checked.Load(), a.budget())\n\tif a.onBytes != nil && a.budget() > 0 {\n\t\ta.onBytes(old, bytes, a.budget())\n\t}\n\tif err != nil {\n\t\treturn fmt.Errorf(\"%w: %v\", ErrSnapshotPrune, err)\n\t}\n", "\told, bytes, err := a.store.Prune(a.height, a.time, a.window(), a.checked.Load(), a.budget())\n\tif a.onBytes != nil && a.budget() > 0 {\n\t\ta.onBytes(old, bytes, a.budget())\n\t}\n\tif err != nil {\n\t\treturn fmt.Errorf(\"%w: %v\", ErrSnapshotPrune, err)\n\t}\n\tsn.prev, sn.file, sn.applied, sn.arena = carried, b, sn.applied[:0], sn.arena[:0]\n\tsn.last, sn.lastAt = a.height, a.time\n")],
    "keepCountsOldFiles": [("anchor/store.go", "\t\tif m, err := s.head(h); err == nil && m.Height == uint64(h) && m.Regenesis == 0 {", "\t\tif m, _ := s.head(h); true {")],
    "snapRegenRecords": [("anchor/regenesis.go", "\ta.snaps.off = true\n", "")],
    "serveUncheckedFiles": [("anchor/store.go", "\ts.served.Store(&[]int64{height})\n", "\tall := make([]int64, len(s.good))\n\tfor i := range s.good {\n\t\tall[i] = s.good[i].height\n\t}\n\ts.served.Store(&all)\n")],
    "serveAtBelow": [("anchor/snapserve.go", "\t\tif uint64(served[i]) < below {", "\t\tif uint64(served[i]) <= below {")],
    "serveAnyHeight": [("anchor/snapserve.go", "\t\t\tif uint64(h) == height {", "\t\t\tif uint64(h) >= height {")],
    "servedKeepsPruned": [("anchor/store.go", "\tserved = slices.DeleteFunc(served, func(h int64) bool { return !heldHeight(h) })\n", "")],
    "servedSkipsNew": [("anchor/store.go", "\tserved := append(slices.Clone(s.Served()), height)", "\tserved := slices.Clone(s.Served())")],
    "heavyNoLimit": [("anchor/limit/limit.go", "\t\tif !l.Take(src) {", "\t\tif l.Take(src) && false {")],
    "heavyNoRelease": [("anchor/limit/limit.go", "\t\tdefer l.Release(src)\n", "")],
    "callsNotOnBlocks": [("anchor/node.go", "n.calls.Wrap(maxBlocksQuery, n.index.serve)", "n.index.serve")],
    "callsNotOnSnapshot": [("anchor/node.go", "n.calls.Wrap(maxSnapshotQuery, n.snaps.serve)", "n.snaps.serve")],
    "heavyPerAddress": [("anchor/limit/limit.go", "\treturn sourceNet(ip)\n", "\treturn ip\n")],
    "chunksIgnoreLimit": [("snapshot/file.go", "\t\tif fits || chunkLog == 0 {", "\t\tif true {")],
    "baseBeforeNow": [("ledger/ledger.go", "\tbefore, err := anchorsBefore(&f, s)\n", "\t_, err = anchorsBefore(&f, s)\n\tbefore := slices.Clone(s.Control().Anchors)\n")],
    "baseAnyGenesis": [("snapshot/control.go", "\tif sha256.Sum256(canon) != c.GenesisHash {", "\tif sha256.Sum256(canon) != c.GenesisHash && false {")],
    "factAsOpNoDNS": [("state/view.go", "Prefixes: p, DNS: s.RouteDNS(f)}", "Prefixes: p}")],
    "snapNoRouteDNS": [("snapshot/rights.go", " || !authz.RouteDNS(b.Prefixes, b.DNS, st.Params().NetworkPrefix)) {", ") {")],
    "pathAtFirst": [("snapshot/rights.go", "\t\tif p := c.Path(); n == i {\n\t\t\treturn p, true", "\t\tif n == i {\n\t\t\treturn c.Path(), true")],
    "snapNoLabelMatch": [("snapshot/index.go", "\t\tif !bytes.Equal(ix.st.Bytes(ix.st.Key(k).Label), g.Label) {", "\t\tif !bytes.Equal(ix.st.Bytes(ix.st.Key(k).Label), g.Label) && false {")],
    "introNoCarry": [("snapshot/closure.go", "\t\tif p := c.ix.Introduced(k); p != NoOp {", "\t\tif p := c.ix.Introduced(k); p != NoOp && false {")],
    "introUnchecked": [("snapshot/rights.go", "\t\tif st.Key(k).Role == state.RoleSubject && r.ix.Introduced(k) == NoOp {", "\t\tif st.Key(k).Role == state.RoleSubject && r.ix.Introduced(k) == NoOp && false {")],
    "introAnyOrder": [("snapshot/index.go", "\tif g.Label == nil && ix.introAt[k] == NoOp {", "\tif g.Label == nil && ix.introAt[k] == NoOp && false {")],
    "baseAnyRegenesis": [("ledger/ledger.go", "\tif m.Regenesis != 0 {", "\tif m.Regenesis != 0 && false {")],
    "baseGenesisChain": [("ledger/ledger.go", " || !bytes.Equal(s.ChainID(), []byte(g.ChainID)) {", " {")],
    "baseGenesisFileAny": [("ledger/ledger.go", "\t\tif !bytes.Equal(g, canon) {", "\t\tif !bytes.Equal(g, canon) && false {")],
    "initSnapshotFirst": [("ledger/ledger.go", "\tif err := writeNew(filepath.Join(dir, BlocksFile), nil); err != nil {\n\t\treturn err\n\t}\n\tif err := writeNew(filepath.Join(dir, GenesisFile), canon); err != nil {\n\t\treturn err\n\t}\n\tif err := writeNew(filepath.Join(dir, SnapshotFile), b); err != nil {\n\t\treturn err\n\t}\n", "\tif err := writeNew(filepath.Join(dir, SnapshotFile), b); err != nil {\n\t\treturn err\n\t}\n\tif err := writeNew(filepath.Join(dir, BlocksFile), nil); err != nil {\n\t\treturn err\n\t}\n\tif err := writeNew(filepath.Join(dir, GenesisFile), canon); err != nil {\n\t\treturn err\n\t}\n")],
    "baseAnyChain": [("ledger/ledger.go", "\tif !bytes.Equal(s.ChainID(), m.ChainID) || ", "\tif false || ")],
    "baseAnyAnchorKey": [("ledger/ledger.go", "\t\tif !ok {\n\t\t\treturn nil, ErrSnapshot", "\t\tif !ok && false {\n\t\t\treturn nil, ErrSnapshot")],
    "baseBesideOld": [("ledger/ledger.go", "\t\tif _, err := os.Stat(filepath.Join(dir, baseFile)); !errors.Is(err, os.ErrNotExist) {", "\t\tif false {")],
    "initSnapshotUnchecked": [("ledger/ledger.go", "\to, err := snapshotStart(b)\n\tif err != nil {\n\t\treturn err\n\t}\n\tcanon, err := genesis.Marshal(&o.genesis)", "\to, _ := snapshotStart(b)\n\tcanon, err := genesis.Marshal(&o.genesis)")],
    "installOverExisting": [("ledger/ledger.go", "\t\tif err == nil {\n\t\t\treturn ErrExists\n\t\t}\n\t\treturn err", "\t\t_ = err")],
    "bootAtOrAboveRoot": [("snapstart/snapstart.go", "\t\tif piece.Height >= below {", "\t\tif piece.Height > below {")],
    "bootNoSizeCap": [("snapstart/snapstart.go", "\t\tif piece.Size > max {", "\t\tif false {")],
    "bootNoMarker": [("follow/boot.go", "\treturn os.WriteFile(b.marker(), nil, 0o600)\n", "\treturn nil\n")],
    "bootMarkerDeferred": [("follow/boot.go", "\tsources := make([]Through, len(b.Sources))\n", "\tdefer os.Remove(b.marker())\n\tsources := make([]Through, len(b.Sources))\n")],
    "bootAnyAppHashLength": [("snapstart/snapstart.go", "\tif len(next.Header.AppHash) != sha256.Size {", "\tif len(next.Header.AppHash) != sha256.Size && false {")],
    "bootPieceHeight": [("snapstart/snapstart.go", "\tif piece.Height != height || ", "\tif ")],
    "bootPieceSize": [("snapstart/snapstart.go", " || piece.Size != p.Size || ", " || ")],
    "bootPieceOverrun": [("snapstart/snapstart.go", " || off+uint64(len(piece.Data)) > p.Size {", " {")],
    "bootFirstSourceOnly": [("follow/boot.go", "\t\tos.RemoveAll(b.staging())\n\t\tif ctx.Err() != nil {", "\t\tos.RemoveAll(b.staging())\n\t\tif true {")],
    "bootAnyNextSet": [("snapstart/snapstart.go", "\tif !ok || !after.Names(next.Header.NextValidators) {", "\tif !ok || false && !after.Names(next.Header.NextValidators) {")],
    "bootKeepsStaleHead": [("agent/chain/chain.go", "\tif err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {", "\tif err := error(nil); err != nil && !errors.Is(err, fs.ErrNotExist) {")],
    "phoneBootNoTrust": [("agent/mobile/mobile.go", "\t\tr.trust = trust\n\t\tif err := saveRoot(c.dir, r); err != nil {", "\t\tif err := saveRoot(c.dir, r); err != nil {")],
    "phoneBootOff": [("agent/mobile/mobile.go", "\tif set.Snapshot {\n\t\tif booted, err = c.boot(&r); err != nil {\n\t\t\treturn nil, err\n\t\t}\n\t}\n", "")],
    "phoneBootNoSave": [("agent/mobile/mobile.go", "\t\tr.trust = trust\n\t\tif err := saveRoot(c.dir, r); err != nil {", "\t\tr.trust = trust\n\t\tif err := error(nil); err != nil {")],
    "phoneSnapshotAlways": [("agent/mobile/mobile.go", "\tif set.Snapshot {\n\t\tif booted, err = c.boot(&r)", "\tif true || set.Snapshot {\n\t\tif booted, err = c.boot(&r)")],
    "bootIgnoresMarker": [("follow/boot.go", "\t\tif crashed(raw) {", "\t\tif false && crashed(raw) {")],
    "bootNoLastBlock": [("snapstart/snapstart.go", "\tif !ok || !bytes.Equal(next.Header.LastBlock.Hash, hash[:]) {", "\tif !ok || false && !bytes.Equal(next.Header.LastBlock.Hash, hash[:]) {")],
    "bootUnsigned": [("snapstart/snapstart.go", "\tif _, err := block.VerifySigned(chainID, &next.Header, &next.Commit, prev); err != nil {", "\tif _, err := block.VerifySigned(chainID, &next.Header, &next.Commit, prev); err != nil && false {")],
    "bootInstallBeforeRoot": [("follow/boot.go", "\tif err := pin.trusted(ctx); err != nil {\n\t\treturn 0, err\n\t}\n\tif int64(l.Height()) < b.Root.Height {\n\t\treturn 0, ErrPending\n\t}\n", "\t_ = pin\n")],
    "bootKeepsStaging": [("follow/boot.go", "\t\tos.RemoveAll(b.staging())\n\t\tif ctx.Err() != nil {", "\t\tif ctx.Err() != nil {")],
    "followIgnoresHash": [("ledger/ledger.go", "\tif h != want {\n\t\tl.broken = true\n\t\treturn ErrDiverged", "\tif false {\n\t\tl.broken = true\n\t\treturn ErrDiverged")],
    "followSwallowsAll": [("cli/cli.go", "\t\tif !errors.Is(err, ErrUnreachable) {\n\t\t\treturn nil, Head{}, err", "\t\tif false {\n\t\t\treturn nil, Head{}, err")],
    "submitTrustsAnchor": [("cli/chain.go", "\t\tcase !ok:\n", "\t\tcase false && !ok:\n")],
    "submitRevokeEraAnyState": [("cli/chain.go", "\t\tcase ok && s.Era(x).ClosedAt != 0:", "\t\tcase ok:")],
    "submitRevokeSubjectAnyState": [("cli/chain.go", "\t\tif ok && s.Key(k).RevokedAt != 0 {", "\t\tif ok && s.Key(k).RevokedAt >= 0 {")],
    "submitAnyOpAtCounter": [("cli/chain.go", "\treturn in.Height, ok && in.ID == opID(o)", "\treturn in.Height, ok")],
    "submitStopsOnAnswer": [("cli/chain.go", "\t\tif errors.Is(err, chain.ErrRPC) {", "\t\tif false {")],
    "submitCountersAfterUnknown": [("cli/chain.go", "\t\tif unknown != \"\" && !p.d.Op.Kind.IsRevoke() {", "\t\tif false {")],
    "queueListDrops": [("cli/dev.go", "\te.collect(l, q, false, false)\n\treturn nil", "\te.collect(l, q, false, true)\n\treturn nil")],
    "collectResendsApplied": [("cli/dev.go", "\t\t\tcase revoked(s, &d.Op, l.Time()):", "\t\t\tcase false && revoked(s, &d.Op, l.Time()):")],
    "collectKeepsTakenCounter": [("cli/dev.go", "\t\t\t\t\tif in, ok := l.Included(a, c); ok && in.ID == opID(&d.Op) {", "\t\t\t\t\tif in, ok := l.Included(a, c); false && ok && in.ID == opID(&d.Op) {")],
    "queueListDropsCounter": [("cli/dev.go", "\t\t\t\t\t\tif !drop {\n\t\t\t\t\t\t\tnote(a, name, \"is already applied %s", "\t\t\t\t\t\tif false {\n\t\t\t\t\t\t\tnote(a, name, \"is already applied %s")],
    "collectDropsAnyTakenCounter": [("cli/dev.go", "\t\t\t\t\tif in, ok := l.Included(a, c); ok && in.ID == opID(&d.Op) {", "\t\t\t\t\tif in, ok := l.Included(a, c); ok && (in.ID == opID(&d.Op) || true) {")],
    "rootSavedUnconfirmed": [("cli/chain.go", "\tif err != nil || !derived {", "\tif !derived {")],
    "submitFirstAnchorOnly": [("cli/chain.go", "\t\terrs = append(errs, err)\n\t}\n\treturn chain.Result{}, errors.Join(errs...)", "\t\treturn chain.Result{}, err\n\t}\n\treturn chain.Result{}, errors.Join(errs...)")],
    "submitNoWait": [("cli/chain.go", "\t_, err = e.sync(l, uint64(last))", "\t_, err = e.sync(l, 0)")],
    "rootEveryTime": [("cli/chain.go", "\tderived := k.TrustHeight == 0\n", "\tderived := true\n")],
    "rpcNoAnchor": [("cli/chain.go", "\tif len(rpc) < 1 {", "\tif len(rpc) < 0 {")],
    "configNoAnchor": [("agent/config/config.go", "!filepath.IsAbs(gen), len(anchors) < 1, l.TrustHeight < 1,", "!filepath.IsAbs(gen), l.TrustHeight < 1,")],
    "rpcDuplicates": [("cli/chain.go", " || slices.Contains(rpc[:i], u) {", " || slices.Contains(rpc[:i], u) && false {")],
    "trustHeightWithoutHash": [("cli/chain.go", " ||\n\t\tc.MaxAnswerBytes < 1 || (c.TrustHeight == 0) != (c.TrustHash == \"\") {", " ||\n\t\tc.MaxAnswerBytes < 1 {")],
    "anchorWithoutKey": [("anchor/node.go", "\tif !answers && isAnchor(app, pv, cfg) {", "\tif !answers && false {")],
    "regenAnySignatures": [("regen/regen.go", "\tif valid < int(threshold) {\n\t\treturn ErrSignature", "\tif valid < int(threshold)-int(threshold) {\n\t\treturn ErrSignature")],
    "regenAnyNumber": [("regen/regen.go", "\tif r.Number != prevNumber+1 {", "\tif r.Number == 0 {")],
    "regenAnyAppHash": [("regen/regen.go", "\tif r.AppHash != s.AppHash() {\n\t\treturn ErrAppHash", "\tif false {\n\t\treturn ErrAppHash")],
    "regenEarlyGenesis": [("regen/regen.go", "\tif r.GenesisTime < timeH {", "\tif r.GenesisTime+1000 < timeH {")],
    "regenAnyFreshness": [("regen/regen.go", "\t\tif !same {\n\t\t\treturn ErrAnchors", "\t\tif !same && false {\n\t\t\treturn ErrAnchors")],
    "regenInitAnyHeight": [("anchor/regenesis.go", "\tif initialHeight != int64(r.Height)+1 {", "\tif initialHeight < 0 {")],
    "switchNoVerify": [("cli/regen.go", "\tif err := r.Verify(s, l.Time()); err != nil {\n\t\treturn err\n\t}\n\tr.Apply(s)", "\tr.Apply(s)")],
    "switchTakesOldDir": [("cli/regen.go", "\tif _, err := os.Stat(old); !errors.Is(err, os.ErrNotExist) {", "\tif false {")],
    "joinAnyChainID": [("cli/chain.go", "\t\tif string(r.ChainID) != chainID {\n\t\t\treturn genesis.ErrInvalid", "\t\tif false {\n\t\t\treturn genesis.ErrInvalid")],
    "regenOldSignState": [("anchor/regenesis.go", "pv.LastSignState.Height != 0 {", "pv.LastSignState.Height < 0 {")],
    "regenForeignKeys": [("anchor/regenesis.go", "\t\tif !found {\n", "\t\tif !found && false {\n")],
    "regenAnyExport": [("anchor/regenesis.go", "\tif e.File.Height != r.Height || e.File.AppHash != r.AppHash || e.HeaderHash != r.HeaderHash {\n\t\treturn fmt.Errorf", "\tif e.File.Height != r.Height {\n\t\treturn fmt.Errorf")],
    "exportAtSnapshot": [("anchor/regenesis.go", "\tif top < app.height || top < 1 ||", "\tif top <= app.height || top < 1 ||")],
    'routeReservedIgnored': [("fold/facts.go", "if b.Kind == op.FactRoute && authz.ReservedRoute(b.Prefixes, f.s.Params().NetworkPrefix) {", "if false && b.Kind == op.FactRoute && authz.ReservedRoute(b.Prefixes, f.s.Params().NetworkPrefix) {")],
    'routeReservedPartialByte': [('authz/bounds.go', '\treturn rest == 0 || (p.Addr[full]^r.Addr[full])&^(0xff>>rest) == 0', '\treturn rest == 0 || true')],
    'routeReservedNoNetwork': [('authz/bounds.go', '\t\tif within(&p, &own) {\n\t\t\treturn true\n\t\t}\n', '')],
    'routeReservedContains': [('authz/bounds.go', '\tif p.Size != r.Size || p.Bits < r.Bits {', '\tif p.Size != r.Size {')],
    'tlsAnyChain': [('anchortls/anchortls.go', '\tif !bytes.Equal(b.ChainID, chainID) {', '\tif false && !bytes.Equal(b.ChainID, chainID) {')],
    'tlsNoSignature': [('anchortls/anchortls.go', '\t\tif !anchors[i].Key.Verify(b.message(nil), &b.Sig) {', '\t\tif false && !anchors[i].Key.Verify(b.message(nil), &b.Sig) {')],
    'tlsNoExpiry': [('anchortls/anchortls.go', '\t\tif uint64(now.Unix()) >= b.NotAfter {', '\t\tif false && uint64(now.Unix()) >= b.NotAfter {')],
    'tlsAnyKey': [('anchortls/anchortls.go', '\tif keyHash(cert.RawSubjectPublicKeyInfo) != b.Key {', '\tif false && keyHash(cert.RawSubjectPublicKeyInfo) != b.Key {')],
    'tlsAnyAnchor': [('anchortls/anchortls.go', '\t\treturn nil\n\t}\n\treturn ErrAnchor\n}', '\t\treturn nil\n\t}\n\treturn nil\n}')],
    'tlsNoDomain': [('anchortls/anchortls.go', '\tdst = append(dst, domain...)\n\tdst = codec.AppendBytes(dst, b.ChainID)', '\tdst = codec.AppendBytes(dst, b.ChainID)')],
    'tlsAnyCertKind': [('anchortls/anchortls.go', '\tif _, ok := cert.PublicKey.(ed25519.PublicKey); !ok {', '\tif _, ok := cert.PublicKey.(ed25519.PublicKey); false && !ok {')],
    'chainURLPlain': [('bundle/bundle.go', 'u.Scheme == "https"', '(u.Scheme == "https" || u.Scheme == "http")')],
    'anchorNoRenew': [('anchor/service.go', 'now.Before(c.Leaf.NotAfter.Add(-time.Duration(n.cfg.TLSRenewHours)*time.Hour))', 'true')],
    'anchorRenewEarly': [('anchor/service.go', 'if c := n.cert.Load(); c != nil && now.Before(', 'if c := n.cert.Load(); false && c != nil && now.Before(')],
    'anchorPlainService': [('anchor/node.go', 'serve(tls.NewListener(limit.Listen(l, n.cfg.ServiceMaxConns, n.cfg.ServiceSourceConns), anchortls.Server(n.cert.Load)), ', 'serve(limit.Listen(l, n.cfg.ServiceMaxConns, n.cfg.ServiceSourceConns), '), ('anchor/node.go', 'func (n *Node) handler() http.Handler {', 'var _ = anchortls.Server\n\nfunc (n *Node) handler() http.Handler {')],
    'proxyAnyMethod': [('anchor/service.go', 'allowed := func(m string) bool { return m != "" && slices.Contains(methods, m) }', 'allowed := func(m string) bool { return m != "" || slices.Contains(methods, m) }')],
    'proxyCaseKey': [('anchor/service.go', 'if strings.EqualFold(k, "method") && (k != "method" || json.Unmarshal(v, &m) != nil) {', 'if k == "method" && json.Unmarshal(v, &m) != nil {')],
    'proxyNoBodyLimit': [('anchor/service.go', 'body, err := limit.Bytes(r, maxBody)', 'body, err := limit.Bytes(r, 1<<30)')],
    'proxyUpgrade': [('anchor/service.go', '\t\tcase r.Header.Get("Upgrade") != "":\n', '')],
    'anchorLifetimeUncapped': [('anchor/node.go', ' || c.TLSLifetimeHours > 8760', '')],
    'pinIgnored': [('anchortls/anchortls.go', '\t\tif !slices.ContainsFunc(set, func(a fresh.Anchor) bool { return a.ID == p.ID }) {\n\t\t\tout = append(out, p)', '\t\tif false && !slices.ContainsFunc(set, func(a fresh.Anchor) bool { return a.ID == p.ID }) {\n\t\t\tout = append(out, p)')],
    'pinDuplicates': [('anchortls/anchortls.go', '\t\tif !slices.ContainsFunc(set, func(a fresh.Anchor) bool { return a.ID == p.ID }) {', '\t\tif true || !slices.ContainsFunc(set, func(a fresh.Anchor) bool { return a.ID == p.ID }) {')],
    "chainPinIgnored": [("agent/chain/live.go", "\t\tk = anchortls.With(k, l.Settings.Pins)\n", "")],
    'cliPinIgnored': [('cli/chain.go', 'anchortls.With(set, k.pinned)})', 'anchortls.With(set, k.pinned[:0])})')],
    'configPinUnchecked': [('agent/config/config.go', '\t\t\tif _, err := anchortls.Pinned([]genesis.Key{*a.Key}); err != nil {\n\t\t\t\treturn ErrInvalid', '\t\t\tif _, err := anchortls.Pinned([]genesis.Key{*a.Key}); false && err != nil {\n\t\t\t\treturn ErrInvalid')],
}

PACKAGES = {name: "./cli/" for name in ("recentAnyAge", "orphanRevokedByRefAuthor", "eraRevokedBySubject",
                                         "showNoAnchors", "shortKeyNames", "retirePoolAnyFact", "retirePoolAnyKey")}
PACKAGES["followIgnoresHash"] = "./ledger/"
PACKAGES["factAsOpNoDNS"] = "./snapshot/"
PACKAGES.update({name: "./snapshot/" for name in ("snapNoRouteDNS", "pathAtFirst", "snapNoLabelMatch", "introNoCarry", "introUnchecked",
                                                  "introAnyOrder")})
PACKAGES.update({name: "follow:TestBoot.*" for name in ("bootAtOrAboveRoot", "bootNoSizeCap", "bootNoMarker", "bootIgnoresMarker",
                                                            "bootNoLastBlock", "bootUnsigned", "bootInstallBeforeRoot", "bootKeepsStaging",
                                                            "bootMarkerDeferred", "bootAnyAppHashLength", "bootPieceHeight", "bootPieceSize",
                                                            "bootPieceOverrun", "bootFirstSourceOnly", "bootAnyNextSet")})
PACKAGES.update({name: "anchor:TestNoOpsInASecondTaken" for name in ("sameSecondPrepare", "sameSecondProcess", "sameSecondEmptyRefused")})
PACKAGES["bootKeepsStaleHead"] = "agent/relayd:TestRelayStartsFromASnapshot"
PACKAGES["chainClimbsUntimed"] = "agent/relayd:TestFirstStartAtBlockOneClimbsOnlyAfterTheFirstRound"
PACKAGES["chainNeverClimbs"] = "agent/relayd:TestFirstStartAtBlockOneClimbsOnlyAfterTheFirstRound"
PACKAGES["gateTimedAnyBoot"] = "gate:TestTimedPerBoot"
PACKAGES["gateTimedAnyBootRelay"] = "agent/relayd:TestRebootClimbsOnlyAfterTheBootsFirstRound"
PACKAGES["chainSnapshotAtOne"] = "agent/relayd:TestFirstStartAtBlockOneClimbsOnlyAfterTheFirstRound"
PACKAGES.update({name: "agent/mobile:TestPhoneStartsFromASnapshot" for name in ("phoneBootNoTrust", "phoneBootOff", "phoneBootNoSave", "phoneSnapshotAlways")})
PACKAGES.update({name: "./ledger/" for name in ("baseBeforeNow", "baseAnyGenesis", "baseAnyChain", "baseAnyAnchorKey", "baseBesideOld",
                                                "initSnapshotUnchecked", "installOverExisting", "baseAnyRegenesis", "baseGenesisChain",
                                                "baseGenesisFileAny", "initSnapshotFirst")})
PACKAGES.update({name: "./regen/" for name in ("regenAnySignatures", "regenAnyNumber", "regenAnyAppHash", "regenEarlyGenesis", "regenAnyFreshness")})

MUTANTS.update({
    "upgradeSwitchEarly": [("state/state.go", "\tif c.At != 0 && t >= c.At {\n\t\treturn c.Next", "\tif c.At != 0 && t+1 >= c.At {\n\t\treturn c.Next")],
    "upgradeVersionSkip": [("authz/bounds.go", "version == c.Version(t)+1", "version > c.Version(t)")],
    "upgradeAnyone": [("fold/control.go", "\tif !x.actor().Root {\n\t\treturn ErrRight\n\t}\n\tif !authz.Upgrade(", "\tif !authz.Upgrade(")],
    "anchorSetAnyone": [("fold/control.go", "b *op.AnchorSet) error {\n\tif !x.actor().Root {\n\t\treturn ErrRight\n\t}\n", "b *op.AnchorSet) error {\n")],
    "assertHolderAnyFact": [("fold/facts.go", "if node != state.NoFact && !f.s.HolderInForce(node, x.t) {", "if node != state.NoFact && !f.s.FactLive(node, x.t) {")],
    "snapAssertDeadHolder": [("snapshot/rights.go", "; !ok || !r.aliveAt(basis, tau, p) {", "; !ok || basis < 0 {")],
    "snapAssertHolderNoBasis": [("snapshot/rights.go", "; !ok || !r.aliveAt(basis, tau, p) {", "; !ok && false || !r.aliveAt(basis, tau, p) {")],
    "snapAssertHolderIssuerNow": [("snapshot/rights.go", "; !ok || !r.aliveAt(basis, tau, p) {", "; !ok || !r.aliveAt(basis, tau, uint32(r.ix.Len())) {")],
    "snapAssertHolderBasisNow": [("snapshot/rights.go", "if basis, _, ok := r.ix.BasisAt(node, p); !ok ||", "if basis, _, ok := r.ix.BasisAt(node, uint32(r.ix.Len())); !ok ||")],
    "snapAssertHolderCurrentBasis": [("snapshot/rights.go", "if basis, _, ok := r.ix.BasisAt(node, p); !ok || !r.aliveAt(basis, tau, p) {", "if _, _, ok := r.ix.BasisAt(node, p); !ok || !r.aliveAt(st.Fact(node).Basis, tau, p) {")],
    "idxControlAnyAuthor": [("snapshot/index.go", "\tif control(o.Kind) && !root {\n\t\treturn ErrOpAuthor", "\tif false {\n\t\treturn ErrOpAuthor")],
    "upgradeTwicePending": [("authz/bounds.go", "return !c.Pending(t) && version", "return version")],
    "upgradeAtPast": [("authz/bounds.go", "&& at > t &&", "&& at >= t &&")],
    "upgradeFarT": [("authz/bounds.go", " && at-t <= UpgradeLead", "")],
    "upgradeNoHalt": [("fold/block.go", "\tif f.s.Version(t) > f.known {\n\t\treturn ErrUpgrade", "\tif false {\n\t\treturn ErrUpgrade")],
    "upgradeOpNoHalt": [("fold/fold.go", "\tif v > f.known {\n\t\treturn ErrUpgrade", "\tif false {\n\t\treturn ErrUpgrade")],
    "upgradePendingUnhashed": [("state/hash.go", "\tif c.At == 0 {\n\t\tdst = codec.AppendUint(dst, c.AppVersion)", "\tif true {\n\t\tdst = codec.AppendUint(dst, c.AppVersion)")],
    "upgradeRestoreAnyNext": [("state/restore.go", "c.Next == 0 || c.Next != c.AppVersion+1 {", "c.Next == 0 {")],
    "upgradeRestoreWrap": [("state/restore.go", "c.At == 0 || c.Next == 0 || c.Next", "c.At == 0 || c.Next")],
    "upgradeRegenKeepsPending": [("state/ops.go", "\tc.Next, c.At = 0, 0\n", "")],
    "regenVersionAtGenesis": [("regen/regen.go", "\tif r.AppVersion != c.Version(timeH) {", "\tif r.AppVersion != c.Version(r.GenesisTime) {")],
    "proposeRefusedNoReplay": [("fold/check.go", "\terr := c.f.Block(txs, t, errs)\n\tc.f.s.Rollback(c.base)\n", "\terr := c.f.Block(txs, t, errs)\n\tif err != nil {\n\t\treturn err\n\t}\n\tc.f.s.Rollback(c.base)\n")],
    "regenAnyVersion": [("regen/regen.go", "\tif r.AppVersion != c.Version(timeH) {\n\t\treturn ErrVersion", "\tif false {\n\t\treturn ErrVersion")],
})
PACKAGES.update({name: "./state/" for name in ("upgradePendingUnhashed", "upgradeRestoreAnyNext", "upgradeRestoreWrap", "upgradeRegenKeepsPending")})
PACKAGES["regenAnyVersion"] = "./regen/"
PACKAGES["regenVersionAtGenesis"] = "./regen/"
MUTANTS.update({
    "ledgerFollowBreaksOnRules": [("ledger/ledger.go", "\th, err := l.apply(l.height+1, txs, t, make([]error, len(txs)), true, l.caught)\n\tif errors.Is(err, fold.ErrUpgrade) {\n\t\treturn err\n\t}\n", "\th, err := l.apply(l.height+1, txs, t, make([]error, len(txs)), true, l.caught)\n")],
    "ledgerApplyAtBreaksOnRules": [("ledger/ledger.go", "\th, err := l.apply(height, txs, t, make([]error, len(txs)), true, l.caught)\n\tif errors.Is(err, fold.ErrUpgrade) {\n\t\treturn err\n\t}\n", "\th, err := l.apply(height, txs, t, make([]error, len(txs)), true, l.caught)\n")],
    "ledgerTickBreaksOnRules": [("ledger/ledger.go", "\th, err := l.chain.Tick(t)\n\tif errors.Is(err, fold.ErrUpgrade) {\n\t\treturn err\n\t}\n", "\th, err := l.chain.Tick(t)\n")],
    "followApplyAsDiverged": [("follow/follow.go", "\t\t\t\tif errors.Is(err, fold.ErrUpgrade) {\n\t\t\t\t\treturn ErrUpgrade\n\t\t\t\t}\n", "")],
    "followTickRaw": [("follow/follow.go", "\tif errors.Is(err, fold.ErrUpgrade) {\n\t\treturn ErrUpgrade\n\t}\n\treturn err\n", "\treturn err\n")],
    'bootTriesEveryAnchorOnRules': [('follow/boot.go', '\t\t\treturn replySettled\n\t\t}\n\t\treturn replyStop\n\tcase errors.Is(err, ErrRoot)', '\t\t\treturn replySettled\n\t\t}\n\t\treturn replyFault\n\tcase errors.Is(err, ErrRoot)')],
    "cliGateAnyAnchor": [("cli/chain.go", "\t\tif !ready[a.ID] {", "\t\tif false {")],
    "cliGateOldAnchor": [("cli/chain.go", "\t\tcase v < version:", "\t\tcase v < 0:")],
    "cliNoAnchorGate": [("cli/ops.go", "\t\tif err := b.e.anchorsImplement(b.l, *version); err != nil {", "\t\tif false {")],
    "cliGateNoVerify": [("anchortls/client.go", "\t\tif err := verify(cs); err != nil {\n\t\t\treturn err\n\t\t}\n\t\tb, err := Bound(", "\t\t_ = verify\n\t\tb, err := Bound(")],
    "cliGateAnyBound": [("cli/chain.go", "\t\tdefault:\n\t\t\tready[bound] = true\n", "\t\tdefault:\n\t\t\t_ = bound\n\t\t\tfor _, a := range set {\n\t\t\t\tready[a.ID] = true\n\t\t\t}\n")],
    "cliUpgradeOpAt": [("cli/ops.go", "op.Upgrade{Version: *version, At: t}", "op.Upgrade{Version: *version, At: t + 1}")],
    "cliSubmitNoRegate": [("cli/chain.go", "\t\t\t\terr = e.anchorsImplement(l, p.d.Op.Body.Upgrade.Version)", "\t\t\t\terr = nil")],
    "cliUpgradeNoLead": [("cli/ops.go", "\t\tif t < now+upgradeMinLead || t > now+upgradeMaxLead {", "\t\tif t > now+upgradeMaxLead {")],
    "cliSubmitNoLead": [("cli/chain.go", "\t\t\tif p.d.Op.Body.Upgrade.At >= e.Now()+upgradeMinLead {", "\t\t\tif p.d.Op.Body.Upgrade.At >= e.Now() {")],
    "agentNoHoldOnRules": [("agent/run/run.go", "\tif follow.Holds(err) {\n\t\ta.log.Error(", "\tif follow.Holds(err) && false {\n\t\ta.log.Error(")],
    "relayNoHoldOnRules": [("agent/relayd/run.go", "\tif follow.Holds(err) {\n\t\tr.log.Error(", "\tif follow.Holds(err) && false {\n\t\tr.log.Error(")],
    "memberHoldPastNotAfter": [("agent/run/member.go", "\tfor m.wall().Before(m.notAfter) {\n", "\tfor m.wall().Before(m.notAfter.Add(time.Hour)) {\n")],
    "memberHoldReadsTheClockOnce": [("agent/run/member.go", "\tfor m.wall().Before(m.notAfter) {\n", "\tfor at := m.wall(); at.Before(m.notAfter); {\n")],
    "memberNoHoldOnRules": [("agent/run/member.go", "\t\tif follow.Holds(err) {\n\t\t\tm.log.Error(", "\t\tif follow.Holds(err) && false {\n\t\t\tm.log.Error(")],
    "holdsOnAnyFatal": [("follow/follow.go", "\tcase errors.Is(err, ErrStranded), errors.Is(err, ErrExpired), errors.Is(err, ErrRoot):\n\t\treturn false\n\t}\n\treturn errors.Is(err, ErrUpgrade)\n", "\t}\n\treturn Fatal(err)\n")],
    "holdsWhenStranded": [("follow/follow.go", "\tcase errors.Is(err, ErrStranded), errors.Is(err, ErrExpired), errors.Is(err, ErrRoot):\n", "\tcase errors.Is(err, ErrExpired), errors.Is(err, ErrRoot):\n")],
    "upgradeNotEvidence": [("agent/chain/chain.go", "\treturn c.below.Load() || c.upgrade.Load() || c.Gate.Unknown()\n", "\treturn c.below.Load() || c.Gate.Unknown()\n")],
    "upgradeNotNoted": [("agent/chain/live.go", "\tif errors.Is(err, follow.ErrPending) && errors.Is(err, follow.ErrUpgrade) && !l.upgrade.Swap(true) && l.Settings.Log != nil {\n", "\tif errors.Is(err, follow.ErrPending) && errors.Is(err, follow.ErrUpgrade) && false && !l.upgrade.Swap(true) && l.Settings.Log != nil {\n")],
    "upgradeNotChecked": [("agent/chain/live.go", "\th, err := l.Pinned.Head(ctx, height, hash)\n\tl.noteUpgrade(err)\n", "\th, err := l.Pinned.Head(ctx, height, hash)\n")],
    "upgradeNotShown": [("follow/code.go", "\tcase !upgrade:\n\t\treturn code, msg\n", "\tcase true:\n\t\treturn code, msg\n")],
    "upgradeHidesFatal": [("follow/code.go", "\tcase code != \"\" && code != \"failed\" && code != \"busy\":\n", "\tcase false:\n")],
    "upgradeNotedAboveT": [("agent/chain/live.go", "\tif errors.Is(err, follow.ErrPending) && errors.Is(err, follow.ErrUpgrade) && !l.upgrade.Swap(true)", "\tif errors.Is(err, follow.ErrUpgrade) && !l.upgrade.Swap(true)")],
    "updateShownWhenTrusted": [("agent/chain/live.go", "\treturn st == follow.Pending && l.upgrade.Load()\n", "\t_ = st\n\treturn l.upgrade.Load()\n")],
    "agentHoldsWhenStranded": [("agent/run/run.go", "\tif follow.Holds(err) {\n\t\ta.log.Error(", "\tif follow.Fatal(err) {\n\t\ta.log.Error(")],
    "memberHoldsWhenStranded": [("agent/run/member.go", "\t\tif follow.Holds(err) {\n\t\t\tm.log.Error(", "\t\tif follow.Fatal(err) {\n\t\t\tm.log.Error(")],
    "relayHoldsWhenStranded": [("agent/relayd/run.go", "\tif follow.Holds(err) {\n\t\tr.log.Error(", "\tif follow.Fatal(err) {\n\t\tr.log.Error(")],
    "agentStatusNoUpdate": [("agent/run/public.go", "a.chain.NeedsUpdate())", "false)")],
    "phoneStatusNoUpdate": [("agent/mobile/mobile.go", "\tst.Code, st.Error = follow.WithUpgrade(st.Code, st.Error, c.NeedsUpdate())\n", "")],
    "cliUpgradeWhilePending": [("cli/ops.go", "\t\tif c.Pending(b.now()) {", "\t\tif false {")],
})
PACKAGES.update({name: "./ledger/" for name in ("ledgerFollowBreaksOnRules", "ledgerApplyAtBreaksOnRules", "ledgerTickBreaksOnRules")})
PACKAGES.update({name: "follow:TestUpgrade.*|TestBootStops.*" for name in ("followApplyAsDiverged", "followTickRaw", "bootTriesEveryAnchorOnRules")})
PACKAGES.update({name: "./cli/" for name in ("cliGateNoVerify", "cliGateAnyBound", "cliUpgradeOpAt", "cliSubmitNoRegate", "cliSubmitNoLead", "cliUpgradeNoLead")})
PACKAGES["agentNoHoldOnRules"] = "agent/run:TestUpgradeHolds.*"
PACKAGES["relayNoHoldOnRules"] = "agent/relayd:TestUpgradeHolds.*"
PACKAGES["memberNoHoldOnRules"] = "agent/run:TestUpgradeHoldsAPoolMember.*"
PACKAGES.update({name: "agent/run:TestAMemberHoldEndsByTheWallClock$" for name in ("memberHoldPastNotAfter", "memberHoldReadsTheClockOnce")})
PACKAGES.update({name: "follow:TestHolds$" for name in ("holdsOnAnyFatal", "holdsWhenStranded")})
PACKAGES["upgradeNotEvidence"] = "agent/chain:Test(UnknownRulesBelowTheTrustedBlock|ANodeBelowUnknownRulesWhoseAnchorsKeepTheBlocksShowsItAndStops)$"
PACKAGES["upgradeNotNoted"] = "agent/chain:TestNoteUpgrade$"
PACKAGES.update({name: "follow:TestWithUpgrade$" for name in ("upgradeNotShown", "upgradeHidesFatal")})
PACKAGES["upgradeNotChecked"] = "agent/chain:TestANodeBelowUnknownRulesWhoseAnchorsKeepTheBlocksShowsItAndStops$"
PACKAGES["upgradeNotedAboveT"] = "agent/chain:TestNoteUpgrade$"
PACKAGES["updateShownWhenTrusted"] = "agent/chain:TestAnUpdateShowsOnlyWhilePending$"
PACKAGES["agentHoldsWhenStranded"] = "agent/run:TestAnAgentBelowUnknownRulesStopsForItsSupervisor$"
PACKAGES["memberHoldsWhenStranded"] = "agent/run:TestAPoolMemberBelowUnknownRulesStopsForItsSupervisor$"
PACKAGES["relayHoldsWhenStranded"] = "agent/relayd:TestARelayHoldsOnlyOnUnknownRules$"
PACKAGES["agentStatusNoUpdate"] = "agent/run:TestAnAgentBelowUnknownRulesShowsUpdate$"
PACKAGES["phoneStatusNoUpdate"] = "agent/mobile:TestAPhoneBelowUnknownRulesShowsUpdate$"
MUTANTS.update({
    "ledgerVersionFolded": [("ledger/ledger.go", "{ return l.s.Version(l.time) }", "{ return l.s.Control().AppVersion }")],
    "daemonGenerationIgnoresRules": [("agent/nodeplan/nodeplan.go", " || rules != s.rules {", " || false && rules != s.rules {")],
    "daemonProtocolFolded": [("agent/nodeplan/nodeplan.go", "Protocol: s.l.Version()}", "Protocol: st.Control().AppVersion}")],
    "mobileProtocolFolded": [("agent/mobile/mobile.go", "peerview.New(c, table, i.l.Version())", "peerview.New(c, table, s.Control().AppVersion)")],
})
PACKAGES["ledgerVersionFolded"] = "./ledger/"
PACKAGES["daemonGenerationIgnoresRules"] = "agent/nodeplan:TestLedgerGenerationFollowsTheRules"
PACKAGES["daemonProtocolFolded"] = "agent/run:TestUpgradeHolds.*"
PACKAGES["mobileProtocolFolded"] = "agent/mobile:TestPhoneStatusShowsTheRulesInForce"
PACKAGES.update({name: "./cli/" for name in ("cliGateAnyAnchor", "cliGateOldAnchor", "cliNoAnchorGate", "cliUpgradeWhilePending")})
MUTANTS.update({
    "snapUpgradeNotControl": [("snapshot/index.go", " || k == op.KindUpgrade\n", "\n")],
    "snapUpgradeNoRule": [("snapshot/timeline.go", "\tif !authz.Upgrade(*v, t, b.Version, b.At) {\n\t\treturn ErrTimeline", "\tif false {\n\t\treturn ErrTimeline")],
    "snapUpgradeEndUnchecked": [("snapshot/timeline.go", ", ix.tl.version.Next != c.Next, ix.tl.version.At != c.At,", ",")],
    "snapRegenAnyVersion": [("snapshot/timeline.go", "\tif r.AppVersion != tl.version.Version(ix.lastTime) && r.AppVersion != tl.version.Version(r.GenesisTime) {\n\t\treturn regen.ErrVersion", "\tif false {\n\t\treturn regen.ErrVersion")],
    "snapUpgradeEndAnyT": [("snapshot/timeline.go", ", ix.tl.version.At != c.At,", ",")],
    "snapRegenVersionNoLastTime": [("snapshot/timeline.go", "r.AppVersion != tl.version.Version(ix.lastTime) &&", "r.AppVersion != tl.version.AppVersion &&")],
    "snapUpgradeAtLastTime": [("snapshot/index.go", "return ix.upgrade(c.Time, &b.Upgrade)", "return ix.upgrade(ix.lastTime, &b.Upgrade)")],
    "snapRegenKeepsSwitch": [("snapshot/timeline.go", "\ttl.version = state.Control{AppVersion: r.AppVersion}\n", "\ttl.version.AppVersion = r.AppVersion\n")],
})
MUTANTS.update({
    "anchorCheckTxPastT": [("anchor/app.go", "\tif a.chain.Implemented(now) {\n\t\tnotAfter, err = a.chain.CheckAt", "\tif true {\n\t\tnotAfter, err = a.chain.CheckAt")],
    "anchorPrepareAtT": [("anchor/app.go",  " || a.unknownRules(t) != nil {\n\t\treturn &abci.ResponsePrepareProposal{}, nil", " {\n\t\treturn &abci.ResponsePrepareProposal{}, nil")],
    "anchorFinalizeAtT": [("anchor/app.go", "\tif err := a.unknownRules(t); err != nil {\n\t\treturn nil, err", "\tif false {\n\t\treturn nil, nil")],
    "anchorNoFatal": [("anchor/app.go", "\tselect {\n\tcase a.fatal <- err:\n\tdefault:\n\t}\n", "")],
    "anchorProcessAtT": [("anchor/app.go", "\tif err != nil || a.unknownRules(t) != nil {\n\t\treturn reject, nil", "\tif err != nil {\n\t\treturn reject, nil")],
    "anchorStartUnknownRules": [("anchor/app.go", "\tif a.s != nil && a.s.Version(a.time) > fold.Rules {", "\tif false {")],
    "anchorInitAnyApp": [("anchor/app.go", "\tif req.ConsensusParams.GetVersion().GetApp() != c.AppVersion {", "\tif false {")],
    "anchorNoWakeAtT": [("anchor/app.go", "\tif c := a.s.Control(); c.At > a.time {", "\tif c := a.s.Control(); false {")],
    "anchorInfoFolded": [("anchor/app.go", "\t\tr.AppVersion = a.chainApp", "\t\tr.AppVersion = a.s.Control().Version(a.time)")],
    "checkTxUnknownUpgrade": [("fold/check.go", "\tif e.Op.Kind == op.KindUpgrade && e.Op.Body.Upgrade.Version > c.f.known {", "\tif e.Op.Kind == op.KindUpgrade && false {")],
    "checkTxKnownRefused": [("fold/check.go", "e.Op.Body.Upgrade.Version > c.f.known {", "e.Op.Body.Upgrade.Version >= c.f.known {")],
})
PACKAGES.update({name: "anchor:TestUpgrade.*|TestCheckTxRefusesUnknownUpgrade" for name in ("anchorCheckTxPastT", "anchorPrepareAtT", "anchorFinalizeAtT", "anchorNoFatal", "anchorProcessAtT", "anchorStartUnknownRules", "anchorInitAnyApp", "anchorNoWakeAtT", "anchorInfoFolded", "checkTxUnknownUpgrade")})
MUTANTS.update({
    "appVersionDropped": [("anchor/app.go", "Version: &cmtproto.VersionParams{App: c.AppVersion}", "Version: &cmtproto.VersionParams{App: 0}")],
    "chainAppDropped": [("anchor/app.go", "\ta.chainApp = c.AppVersion\n", "\ta.chainApp = 0\n")],
})
PACKAGES.update({name: "anchor:TestInitChainFromRegenesisKeepsTheRulesVersion" for name in ("appVersionDropped", "chainAppDropped")})
MUTANTS["regenDocAppDropped"] = [("anchor/regenesis.go", "ConsensusParams: cometParams(r.AppVersion), AppState: state}", "ConsensusParams: cometParams(0), AppState: state}")]
PACKAGES["regenDocAppDropped"] = "anchor:Test(RegenesisHomes|InitChainFromRegenesisKeepsTheRulesVersion)"
PACKAGES.update({name: "./snapshot/" for name in ("snapUpgradeNotControl", "snapUpgradeNoRule", "snapUpgradeEndUnchecked", "snapRegenAnyVersion", "snapRegenKeepsSwitch", "snapUpgradeEndAnyT", "snapRegenVersionNoLastTime", "snapUpgradeAtLastTime")})
MUTANTS.update({
    "regenRootCountsTwice": [("regen/regen.go", "if int(rs.Index) >= n || seen(counted[:valid], rs.Index, key) {", "if int(rs.Index) >= n {")],
    "regenRootSameKeyTwice": [("regen/regen.go", "if c == index || a == alg && string(b) == string(raw) {", "if c == index || false && a == alg && string(b) == string(raw) {")],
    "regenRootKeysNoThreshold": [("regen/regen.go", "\tif threshold == 0 {\n\t\treturn ErrSignature\n\t}\n", "")],
})
MUTANTS.update({
    "snapNoUnique": [("state/unique.go", "\tfor f := range s.facts {", "\tfor f := range s.facts[:0] {"), ("state/unique.go", "\tfor k := range s.keys {", "\tfor k := range s.keys[:0] {")],
    "uniqueIgnoresRemoval": [("state/unique.go", "h == f || t >= s.NodeRemoval(f)", "h == f || f != h")],
    "uniqueByTaken": [("state/unique.go", "h == f || t >= s.NodeRemoval(f)", "h == f || !s.nameTaken(f, t)")],
    "uniqueNoIPv4": [("state/unique.go", "if n.HasIPv4 && !s.sole(", "if false && n.HasIPv4 && !s.sole(")],
    "uniqueNoLabel": [("state/unique.go", "holder != KID(k) && s.labelTaken(KID(k), t)", "false && holder != KID(k)")],
})
PACKAGES.update({name: "./state/" for name in ("snapNoUnique", "uniqueIgnoresRemoval", "uniqueByTaken", "uniqueNoIPv4", "uniqueNoLabel")})
PACKAGES.update({"regenRootSameKeyTwice": "./regen/", "regenRootCountsTwice": "./regen/", "regenRootKeysNoThreshold": "./regen/"})
PACKAGES["regenInitAnyHeight"] = "anchor"
PACKAGES["dpAddressNoDomain"] = "./dataplane/"
PACKAGES["dpIndexNoIPv4"] = "./fold/"
PACKAGES["idxControlAnyAuthor"] = "./snapshot/"
PACKAGES["snapAssertDeadHolder"] = "./snapshot/"
PACKAGES["snapAssertHolderNoBasis"] = "./snapshot/"
PACKAGES.update({name: "./snapshot/" for name in ("snapAssertHolderIssuerNow", "snapAssertHolderBasisNow", "snapAssertHolderCurrentBasis")})
PACKAGES["daemonIgnoresFresh"] = "agent/daemon:TestDaemon"
PACKAGES.update({"controlNoAuth": "agent", "controlNoLimit": "agent", "controlNoDirCheck": "agent", "controlNoCap": "agent", "runAllowAny": "agent", "signerAcceptsOtherDraft": "cmd/writ-agent"})
PACKAGES["signReenroll"] = "agent/run:TestAgentFromConfig"
PACKAGES.update({name: "agent" for name in ("privsepAnyIPv6", "privsepAnyIPv4", "privsepChangeable", "privsepPinAfterAdd", "privsepEmptyStops", "spawnGroupRoot", "spawnAsRoot", "spawnUnsealed", "assignSkipped", "assignErrorIgnored", "netcfgMaskShift")})
PACKAGES.update({name: "agent/run:TestAgentFromConfig" for name in ("signAnyEnroll", "signAnyChain", "signAnyKind", "runAnyGenesis")})
PACKAGES.update({name: "agent" for name in ("daemonNoCatchupGate", "daemonNoFinalGate", "daemonAppliesOnce", "daemonDownKeepsSeen", "daemonOutKeepsTunnel", "daemonFatalIgnored", "daemonNoWatchdog", "daemonDropIgnored")})
PACKAGES.update({name: "agent" for name in ("tunnelOutboundOpen", "tunnelReceivedOpen", "tunnelKeepsGone", "tunnelStaleKeepsPeers", "tunnelFailOpen", "tunnelAnyEndpoint", "tunnelNoSortCheck")})
PACKAGES.update({name: "./filter/" for name in ("filterV4Mapped", "filterSweepKeepsQuota", "filterNoPerPeer", "filterEchoAny", "filterNoRecheck", "filterRecheckReverse", "filterOutboundUnchecked", "filterUnsolicitedReply", "filterNotSelf", "filterStaleKeeps", "filterFragments", "filterReplyOpens")})
PACKAGES["genesisDefaultPrefix"] = "./genesis/"
PACKAGES.update({name: "agent/relayd:Test(Forwards|Refuses|Challenge|Session|Review|Rates|Hello|Mapped|NoAllocs|Registrations|Floor|Spoofed).*" for name in ("relaydRegsBeforeNonce", "relaydNoRegisterRate", "relaydSharedBudget", "relaydNoByteRate", "relaydRefillsOnMove", "relaydNoUnmap", "relaydNoLinked", "relaydAnyNonce", "relaydOldNonce", "relaydNoVerify", "relaydNoExpiry", "relaydNoPacketRate", "relaydNoReview", "relaydKeepsTakenAddr", "relaydKeepsOldAddr", "relaydNoControlRate", "relaydNoRewrite", "relaydAnyChain", "relaydNoSourceShare", "relaydNoSourceFloor", "relaydOneBucket", "relaydBucketByHost", "relaydShareIsWholeRate", "relaydFloorBurst", "relaydRegisterFloor", "relaydRegsOneBucket", "relaydHelloBucketGate")})
PACKAGES.update({name: "./relay/" for name in ("relayAnySize", "relayAnyType", "relayNoMax", "relayNoMin", "relayNoDomain", "relayNoNonce", "relayHelloPadding")})
PACKAGES.update({name: "./probe/" for name in ("probeNoPadding", "probeNoMagic")})
PACKAGES.update({name: "agent/reflex:Test.*" for name in ("reflexNoHello", "reflexRelayOwnMax", "pingNoTime", "reflexRelayAnyVia", "reflexRelayAnySender", "reflexRelayNoHeader", "reflexRelayKeepsHeader", "reflexPassesJunk", "reflexRegisterAnyAck", "pingAnyTarget", "pingNoVerify", "pingNoRate")})
PACKAGES.update({name: "agent/reach:Test.*" for name in ("reachIgnoresRoaming", "reachDirectNoForce", "reachLeavesRelayPlaceholder", "reachNoRetryAfterRecord", "reachRetryEveryRecord", "reachProbesEveryRelayed", "reachLearnedKeepsProbe", "reachRelayDropsTrying", "reachKnownBornSwitched", "reachKnownStubSwitched", "reachSyncOwnClock", "reachSyncNotAppliedRotate", "reachSyncNotAppliedRound", "reachSyncNotAppliedRelayed", "reachSyncNotAppliedDirect", "reachCountsEarlyHandshake", "reachFirstTickBlind", "reachWallClockEveryTick", "reachNoTick", "reachDirectAnyAddr", "reachNoRelayForSilent", "reachRelayLosesCursor", "reachSwitchExact", "reachAdvanceBlankTrying", "reachDeadTooShort", "reachEarlyApplyStubs", "reachRoamedToFirstAddr", "reachRoamedNoProbe", "reachRoamedFreshSet")})
PACKAGES.update({name: "agent/run:TestReflexiveHold" for name in ("reflexHoldNone", "reflexHoldForever", "reflexHoldOverAnswer", "reflexHoldAcrossInterfaces", "reflexHoldFirstInterfaces", "reflexHoldNoMajorityKeeps", "reflexHoldWithoutReflectors")})
PACKAGES.update({name: "agent/config:Test.*" for name in ("configReflexHoldOff", "configReflexHoldBounds")})
PACKAGES.update({name: "agent/run:TestReflexiveFollows.*" for name in ("runReflexiveNoInterfaces", "runReflexiveHoldEight")})
PACKAGES.update({name: "agent/reach:TestRepublish.*" for name in ("reachRepublishSameSet", "reachRepublishAfterGap", "reachRepublishNeedsAll", "reachRepublishRefusalMoves")})
PACKAGES.update({name: "agent/run:Test(AddressChangeRightAfter|SameAddressesRefused).*" for name in ("runRepublishIgnored",)})
PACKAGES.update({name: "agent/run:TestNextRound.*" for name in ("runRepublishAtGap", "runRepublishIgnoredOnBackoff", "runRepublishOverBackoff", "runRepublishNoGap")})
PACKAGES.update({name: "agent/run:TestEndpointRoundsFollow.*" for name in ("runPacedNoMove", "runTickNoInterfaces", "runRoundReflexiveNoInterfaces")})
PACKAGES.update({"tunnelAnyEndpoint": "agent/tunnel:TestForged.*", "runNoRegister": "agent/run:TestAgentsThroughRelay", "runNoRegisterRetry": "agent/run:Test(Registration|DeadRelay).*", "runRoundIgnoresGap": "agent/run:TestRoundWaits.*", "runRegisterNoWake": "agent/run:TestRegistration.*", "reachAdvanceBlankTrying": "agent/reach:TestCircleStep", "runRegisterNoRearm": "agent/run:TestRegistration.*", "runGapDropsRound": "agent/run:TestRoundWaits.*", "runRegisterRetryNoBackoff": "agent/run:Test(Registration|DeadRelay).*", "runRegisterAfterLeaving": "agent/run:Test(Registration|DeadRelay).*", "runRegisterRestartsInFlight": "agent/run:Test(Registration|DeadRelay).*", "runNoProbeAfterRound": "agent/run:TestAgentsThroughRelay"})
PACKAGES.update({name: "agent/netwatch:Test.*" for name in ("netwatchNoClose", "netwatchNoCoalesce", "netwatchAnyMessage", "netwatchAnyRoute")})
PACKAGES.update({"daemonRetryWhileBehind": "agent/daemon:TestDaemon", "configPerPeerAboveCapacity": "agent/config:Test.*", "gateRetriesEveryTick": "gate:Test.*", "configCapacityPow2": "agent/config:Test.*", "reflexKeepAll": "agent/reflex:Test.*"})
PACKAGES.update({"reflectorNameAllowed": "agent/config:Test.*", "tunnelNoKick": "agent/tunnel:TestSetEndpoint.*", "tunnelNoKeepalive": "agent/tunnel:TestSetEndpoint.*", "tunnelNoSecondKick": "agent/tunnel:TestSetEndpoint.*", "reachForgetsLast": "agent/reach:Test.*", "reachZeroIsHandshake": "agent/reach:Test.*", "tunnelKeepaliveWithoutEndpoint": "agent/tunnel:Test.*"})
PACKAGES.update({name: "agent/reach:Test.*" for name in ("reachNoRotate", "reachRotatesFresh", "reachInheritsSession", "reachWallClock", "reachRotatesIdle", "reachRotatesEarly", "reachResetsCursor", "reachKeepsFirstOnly")})
PACKAGES.update({"tunnelHandshakeZero": "agent/tunnel:TestSetEndpoint.*", "tunnelNoCounters": "agent/tunnel:TestSetEndpoint.*", "configSwitchFloor": "agent/config:Test.*", "configSessionFloor": "agent/config:Test.*"})
PACKAGES.update({name: "anchor:TestPulse.*|TestFreshnessDispatch|TestAnchorWithoutFreshnessKeyRefuses" for name in ("pulseStaleServed", "pulseStaleByMax", "pulseStalePeers", "pulseStaleNoTime", "pulseStaleAtLeast", "pulseStaleUnbound", "pulseStaleBoundary")})
PACKAGES.update({"reflectNoRate": "anchor:TestReflect.*", "runNoReflexive": "agent/run:TestAgentFromConfig"})
PACKAGES.update({name: "agent/reflex:Test.*" for name in ("reflexSendWaits", "reflexLastAnswerWins", "reflexNoUnmap", "reflexPassesAnswers", "reflexAnySource", "reflexAnyNonce", "reflexNoCompact", "reflexAnyMajority", "reflexNoSymmetric")})
PACKAGES.update({name: "agent/reach:Test.*" for name in ("reachReflexiveIgnored", "reachReflexiveUnchecked", "reachAnyNode", "reachUnverified", "reachOlderSeq", "reachAnyAddr", "reachLoopback", "reachNetworkAddr", "reachKeepsGone", "reachOwnInterface", "reachSeqVolatile", "reachNoRotation", "reachPublishBlocks")})
PACKAGES.update({name: "anchor:TestEndpoints.*" for name in ("endpointsAnyTarget", "endpointsAnyHeight", "endpointsAnyAge", "endpointsAnyHash", "endpointsUnsigned", "endpointsQueryUnsigned", "endpointsSameSeq", "endpointsServeStale", "endpointsAnswerRereads", "endpointsSlotTimeUnset", "endpointsNoRate", "endpointsNoQueryRate")})
PACKAGES.update({name: "./endpoint/" for name in ("endpointNoChain", "endpointLinkLocal", "endpointReserved", "endpointUnorderedTargets", "endpointAnyPort", "endpointDupAddrs", "endpointUnsignedTargets")})
FOLLOW_MUTANTS = {
    'followNoTopHash': [('follow/follow.go', '\tif k == top.Height && hash != *topHash {', '\tif k == top.Height && len(hash) < 0 {')],
    'followNoDataHash': [('follow/follow.go', '\tif data := block.DataHash(d.Txs); !bytes.Equal(data[:], h.Data) {', '\tif data := block.DataHash(d.Txs); len(data) < 0 {')],
    'followNoCommitCheck': [('follow/follow.go', '\thash, err := block.VerifySigned(f.chainID, h, c, vals)\n', '\thash, err := block.CheckSigned(f.chainID, h, c)\n\t_ = vals\n')],
    'followAppHashFirst': [('follow/follow.go', '\tvals, ok := f.validators(l, k-2)\n', '\tif own := l.State().AppHash(); !bytes.Equal(h.AppHash, own[:]) {\n\t\treturn ErrWithheld\n\t}\n\tvals, ok := f.validators(l, k-2)\n')],
    'followNoNextValidatorsHash': [('follow/follow.go', '\tif !ok || !next.Names(h.NextValidators) {', '\tif !ok || next == nil {')],
    'followSetCacheStale': [('follow/follow.go', '\t\tif c := &f.sets[i]; c.set != nil && sameKeys(c.keys, anchors) {', '\t\tif c := &f.sets[i]; c.set != nil {')],
    'followNoAppHashCheck': [('follow/follow.go', '\tif own := l.State().AppHash(); !bytes.Equal(h.AppHash, own[:]) {', '\tif own := l.State().AppHash(); len(own) < 0 {')],
    'followNoTimeFloor': [('follow/follow.go', '\tif t <= 0 || uint64(t) < l.Time() || !prev', '\tif t <= 0 || !prev')],
    'followNoTimeCeiling': [('follow/follow.go', ' || h.Time.After(top.Time) {\n\t\treturn ErrSource\n\t}\n\tif err := f.ahead(', ' {\n\t\treturn ErrSource\n\t}\n\tif err := f.ahead(')],
    'followTimeNotStrict': [('follow/follow.go', ' || !prev.IsZero() && !h.Time.After(prev)', '')],
    'followTimeInSeconds': [('follow/follow.go', ' || !prev.IsZero() && !h.Time.After(prev)', ' || !prev.IsZero() && uint64(t) == l.Time()')],
    'rootAnyHeight': [('follow/root.go', '\tif !ok || h.Height != k {', '\tif !ok {')],
    'rootNoLedgerAge': [('follow/root.go', '\tif now.Sub(time.Unix(int64(l.Time()), 0)) >= trust {', '\tif now.Sub(time.Unix(int64(l.Time()), 0)) > 2*trust {')],
    'rootNoCommitCheck': [('follow/root.go', '\tif _, err := block.VerifySigned(chainID, h, c, vals); err != nil {', '\tif _, err := block.CheckSigned(chainID, h, c); err != nil && vals != nil {')],
    'rootNoNextValidatorsHash': [('follow/root.go', '\tif !ok || !next.Names(h.NextValidators) {', '\tif !ok || next == nil {')],
    'rootNoTimeFloor': [('follow/root.go', '\tif t <= 0 || uint64(t) < l.Time() {', '\tif t <= 0 {')],
    'rootAnyFuture': [('follow/root.go', '\tif h.Time.After(timeOf(now.Add(drift))) {', '\tif false {')],
    'rootNoDrift': [('follow/root.go', '\tif h.Time.After(timeOf(now.Add(drift))) {', '\tif h.Time.After(timeOf(now)) {')],
    'rootNoAppHash': [('follow/root.go', '\tif own := l.State().AppHash(); !bytes.Equal(h.AppHash, own[:]) {', '\tif own := l.State().AppHash(); !bytes.Equal(own[:], own[:]) {')],
    'rootAppHashFirst': [('follow/root.go', '\tvals, ok := validators(l, k-2)\n', '\tif own := l.State().AppHash(); !bytes.Equal(h.AppHash, own[:]) {\n\t\treturn ErrDiverged\n\t}\n\tvals, ok := validators(l, k-2)\n')],
    'followBlockBelowLedger': [('follow/follow.go', '\tif k <= int64(l.Height()) || k > last {', '\tif k > last {')],
    'followBlockAbovePage': [('follow/follow.go', '\tif k <= int64(l.Height()) || k > last {', '\tif k <= int64(l.Height()) {')],
    'blocksPreallocates': [('snapstart/blocks.go', '\tp := Page{Last: int64(last)}\n', '\tp := Page{Last: int64(last), Blocks: make([]Delivered, 0, n)}\n')],
}
MUTANTS.update(FOLLOW_MUTANTS)
PACKAGES.update({name: "agent" for name in FOLLOW_MUTANTS})
PACKAGES.update({name: "anchor:TestWakeBound" for name in ("wakePrepareIgnored", "wakeProcessIgnored", "wakeEmptyRefused")})
PACKAGES.update({name: "anchor:TestNextBlock" for name in ("paceNoUpdateBlocks", "paceNoRenewal", "paceNotOnCommit")})
PACKAGES.update({name: "fold:TestCheckAtClockWithTolerance" for name in ("checkNoTolerance", "checkAtHead", "checkReplayAtHead")})
PACKAGES.update({name: "anchor:TestGuard.*" for name in ("guardIgnoresNotAfter", "guardNoDeadline", "guardKeepsCommitted", "guardKeepsEvicted", "guardKeepsGone")})
PACKAGES.update({name: "anchor:TestPulse.*|TestMonoClock" for name in ("pulseAfterPrecommit", "pulseClockBack", "pulseClockNoLease", "pulseWhileHeld", "pulseUnsynced", "answerUnsynced")})
PACKAGES["memberWindowAtHead"] = "anchor:TestMemberDelegationByClockOnAQuietChain"
PACKAGES.update({name: "anchor:TestNextBlock.*|TestRestartFromSnapshot|TestPaceConfig.*" for name in ("paceNoValidUntil", "paceNoHalt", "paceRenewOverflow", "paceUpdateLostOnStart", "paceWakeUnchecked")})
PACKAGES["probesNoFloor"] = "fold:TestProbes"
PACKAGES.update({name: "gate:Test.*" for name in ("gateNowFromAnswer", "gateSetsAtHead", "gateKnownSetAtHead", "gateSavesOnlyGrants")})
PACKAGES["ruleSameHeadAnyBoot"] = "./fresh/"
PACKAGES["refusalSameBoot"] = "./fresh/"
PACKAGES["refusalOnLiveRule"] = "./fresh/"
PACKAGES["refusalReferenceFirst"] = "./fresh/"
PACKAGES["pinnedAgedFromLedger"] = "follow:TestPinned.*"
PACKAGES["anchorNoMarkAtStart"] = "anchor:Test.*"
PACKAGES["gateKeepsOldGrant"] = "gate:Test.*"
PACKAGES["gateHidesTrustExpiry"] = "gate:Test.*"
PACKAGES.update({name: "anchor:TestPulseExchange" for name in ("exchangeNoVerify", "exchangeOtherHash", "exchangeKeepsOld")})
PACKAGES.update({name: "./fresh/" for name in ("ruleNoTimeCheck", "ruleNoLag", "ruleNoHeadAge", "ruleNoTrust", "ruleRawReplace", "ruleNowFromRef", "ruleNoSlowNow", "ruleRawScore", "ruleCoverAny", "ruleCoverStale", "ruleKeepsAcrossBoot", "ruleHeightAny", "ruleGrantUncovered", "pulseTimeAny", "pulseTimeNoSig")})
PACKAGES.update({name: "gate:Test.*" for name in ("gateNoAnswerSig", "gateRetriesEveryTick", "gateNeverSaves", "gateCountsAhead", "gateFailsOffline", "gateSetsAhead", "gateAheadFails", "gateNoLateDrop", "gateLateAfterCheck", "gateLateBlamesAnchor", "gateReferenceExempt")})
PACKAGES.update({name: "anchor:TestGuard.*" for name in ("guardDropsEntering", "guardOnFollower")})
PACKAGES.update({name: "anchor/limit" for name in ("largeBodyReadFirst", "largeBodyAnyRoute", "largeBodyPlacesSwapped", "largeBodyNilPlaces", "bodyDeadlineUncapped", "largeBodyNoPlace", "largeBodyByLengthOnly", "largeBodyKept", "declaredLengthUnchecked", "bodyWaitFixed", "readBytesUnbounded")})
PACKAGES.update({name: "cli:TestRefusedOrLiedRevokeHoldsTheCounterDrafts|TestEveryRevokeOfTheSubmissionHoldsTheCounterDrafts|TestSubmitHoldsCountersAfterAnUnknownOutcome" for name in ("revokesTrustedByAnswer", "revokesNeverChecked", "revokesFirstOnly", "revokesLastOnly")})
PACKAGES["revokeExpiryNotNamed"] = "cli:TestRevokePastItsNotAfterNamesItself"
PACKAGES["revokeErrorHoldsCounters"] = "cli:TestRevokeErrorDoesNotHoldCountersOnceVerified"
PACKAGES["submitCountersAfterUnknown"] = "cli:TestSubmitHoldsCountersAfterAnUnknownCounterOutcome"
PACKAGES["revokeOfExpiredEraKept"] = "cli:TestRevokeOfAnExpiredEraLeavesTheQueue"
PACKAGES.update({name: "anchor:TestRPCBodyOnlyOnACall" for name in ("rpcGetWithBody", "rpcAnyMethodCallReadsBody")})
PACKAGES["bodyDeadlineNotFromConfig"] = "anchor:TestRequestLimitsFromTheConfig"
PACKAGES.update({name: "anchor:TestEveryRouteBoundsItsBodyUnread" for name in ("freshUnread", "endpointUnread", "endpointsUnread", "memberUnread", "invitesUnread", "rpcPathCallReadsBody")})
PACKAGES.update({name: "anchor:TestRPCBodyBounds" for name in ("rpcBodyNoFloor", "rpcBodyNoCeiling")})
PACKAGES["txSyncInTheQuery"] = "cli/chain:TestLargeTransactionSentInTheBody"
PACKAGES["txCommitInTheQuery"] = "agent/clichain:TestLargeOperationOnChain"
PACKAGES.update({name: "anchor:TestPulse.*|TestMonoClock" for name in ("pulseLaterRound", "pulseAtHalt", "pulseClockLeaseAhead", "pulseClockLeaseLong")})
PACKAGES["recentByBlockTime"] = "anchor:TestRecentByTheAnchorsClock"
PACKAGES.update({name: "anchor:TestPaceConfig.*" for name in ("pulseUncheckedPeriod", "pulseOnePeriod", "pulseLagStrict")})
PACKAGES.update({name: "anchor:TestPulse.*|TestSignGate.*|TestMonoClock|TestFreshnessDispatch" for name in ("gateTimeOutsideLock", "pulseWhileSyncing", "zeroLeaseAccepted")})
PACKAGES["movedWhileSyncing"] = "anchor:TestRecentByTheAnchorsClock"
PACKAGES["heldNoReconcile"] = "anchor:TestHeldReconcilesWithTheMempool"
PACKAGES.update({name: "anchor:TestConfigValidate|TestPaceConfig.*" for name in ("guardNoUpper", "clockErrorZero", "pulseNoUpper")})
PACKAGES.update({"timeAheadAccepted": "anchor", "haltIgnored": "anchor", "regenGenesisNotAnchors": "anchor", "exportUnlocked": "anchor:TestExportAtSnapshot"})
PACKAGES.update({"switchNoVerify": "./cli/", "switchTakesOldDir": "./cli/", "joinAnyChainID": "./cli/", "regenOldSignState": "anchor", "regenForeignKeys": "anchor", "regenAnyExport": "agent/clichain:TestRegenesis", "exportAtSnapshot": "anchor:TestExportAtSnapshot"})
PACKAGES.update({name: "./cli/" for name in ("followSwallowsAll", "submitTrustsAnchor", "submitRevokeEraAnyState",
                                         "submitRevokeSubjectAnyState", "submitAnyOpAtCounter", "submitStopsOnAnswer", "queueListDrops",
                                         "collectResendsApplied", "collectKeepsTakenCounter", "collectDropsAnyTakenCounter", "queueListDropsCounter", "submitFirstAnchorOnly", "submitNoWait", "rootEveryTime",
                                         "rpcDuplicates", "trustHeightWithoutHash", "rootSavedUnconfirmed")})
PACKAGES.update({name: "anchor" for name in ("anchorSetPerOp", "anchorsNotReset", "recheckKeepsPool", "appHashAliased",
                                          "startIgnoresSnapshot", "loadAnyHeight", "keepAll", "anchorWithoutKey",
                                          "chunksIgnoreLimit", "snapRecordsRefused", "snapAnchorsAfter", "snapWriteBeforeVerify",
                                          "snapRetryEveryBlock", "snapNoFloor", "snapPanicEscapes", "snapRegenRecords",
                                          "snapPruneBeforeState", "keepCountsOldFiles")})
PACKAGES.update({name: "anchor:Test(SnapshotServedInPieces|SnapshotGoneAfterPrune|OnlyCheckedSnapshotsServed|ServiceLimitsByPool)$"
                 for name in ("serveUncheckedFiles", "serveAtBelow", "serveAnyHeight", "servedKeepsPruned",
                              "servedSkipsNew", "callsNotOnBlocks", "callsNotOnSnapshot")})
PACKAGES.update({name: "anchor/limit" for name in ("heavyNoLimit", "heavyNoRelease", "heavyPerAddress")})


CHILD = None
PROCS = 4
RETRIES = 1
RUN = None
RUN_PREFIX = "writ-gomut-"
OLD_PREFIXES = ("writ-mut-", "writ-base-", "writ-gocache-", "writ-gotmp-", "writ-src-")
UNLOCKED = 3600


def workdir(prefix):
    return tempfile.mkdtemp(prefix=prefix, dir=RUN)


def lock_run(d):
    new = os.path.join(d, ".lock.new")
    fd = os.open(new, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.rename(new, os.path.join(d, ".lock"))
    except OSError:
        os.close(fd)
        raise
    return fd


def run_dir(name):
    return re.fullmatch(re.escape(RUN_PREFIX) + r"[a-z0-9_]{8}", name) is not None


def abandoned(d, age):
    try:
        fd = os.open(os.path.join(d, ".lock"), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return age > UNLOCKED
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False
    finally:
        os.close(fd)


def sweep(tmp, now):
    removed, old = [], []
    try:
        entries = list(os.scandir(tmp))
    except OSError:
        return removed, old
    for e in entries:
        try:
            st = e.stat(follow_symlinks=False)
        except OSError:
            continue
        if not e.is_dir(follow_symlinks=False) or st.st_uid != os.getuid():
            continue
        if run_dir(e.name):
            if abandoned(e.path, now - st.st_mtime):
                shutil.rmtree(e.path, ignore_errors=True)
                removed.append(e.name)
        elif e.name.startswith(OLD_PREFIXES):
            old.append(e.name)
    return removed, old


def terminate(p):
    for sig, grace in ((signal.SIGTERM, 5), (signal.SIGKILL, None)):
        try:
            os.killpg(p.pid, sig)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            p.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            pass


def kill_child():
    if CHILD is not None and CHILD.poll() is None:
        terminate(CHILD)


def run(cmd, cwd, timeout, env=None):
    global CHILD
    p = subprocess.Popen(cmd, cwd=cwd, env={**os.environ, "GOMAXPROCS": str(PROCS), **(env or {})},
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", start_new_session=True)
    CHILD = p
    try:
        out, _ = p.communicate(timeout=timeout)
        return p.returncode, out
    except subprocess.TimeoutExpired:
        terminate(p)
        out, _ = p.communicate()
        return -signal.SIGKILL, out
    except BaseException:
        kill_child()
        raise
    finally:
        clear_gotmp()


def clear_gotmp():
    d = os.environ.get("GOTMPDIR", "")
    if not os.path.basename(d).startswith("writ-gotmp-"):
        return
    try:
        entries = list(os.scandir(d))
    except FileNotFoundError:
        return
    for e in entries:
        if e.is_dir(follow_symlinks=False):
            shutil.rmtree(e.path, ignore_errors=True)
        else:
            try:
                os.unlink(e.path)
            except OSError:
                pass


def generate(work):
    out = os.path.join(work, "model", "diff_gen.qnt")
    code, log = run(["go", "test", "-count=1", "-run", "TestWriteDifferential", "./fold/"], work, 120,
                    {"WRIT_DIFF_OUT": out})
    if code != 0:
        return None, log[-300:]
    return open(out).read(), ""


TREE = ("codec", "sig", "op", "merkle", "params", "state", "authz", "fold", "access", "snapshot",
        "keyfile", "draft", "delegation", "intro", "ledger", "cli", "internal", "genesis", "anchor", "block", "bundle", "fresh", "regen", "regenfile", "agent", "cmd", "dataplane", "filter", "endpoint", "probe", "relay", "nodes", "anchortls", "gate", "roster", "follow", "dns", "prefix", "optext", "invite", "snapstart", "docs")
NOT_COPIED = ("model", "private", "ios", "macos", "bench", "assets")


def uncopied(src=None):
    src = src or ROOT
    out = []
    for d in sorted(os.listdir(src)):
        p = os.path.join(src, d)
        if d.startswith(".") or d in TREE or d in NOT_COPIED or not os.path.isdir(p):
            continue
        if any(f.endswith(".go") for _, _, fs in os.walk(p) for f in fs):
            out.append(d)
    return out


def copy_tree(work, src=None):
    src = src or SRC
    for d in TREE:
        shutil.copytree(os.path.join(src, d), os.path.join(work, d))
    os.makedirs(os.path.join(work, "model"))
    for f in ("fold.qnt", "difftest.sh", "package.json"):
        shutil.copy(os.path.join(src, "model", f), os.path.join(work, "model", f))
    os.symlink(os.path.join(ROOT, "model", "node_modules"), os.path.join(work, "model", "node_modules"))
    for f in ("go.mod", "go.sum"):
        shutil.copy(os.path.join(src, f), os.path.join(work, f))


def tests(module):
    return {b for b in module.split("\n\n") if b.startswith(("  run ", "  // "))}


def changed_only(module, baseline):
    known = tests(baseline)
    blocks = module.split("\n\n")
    keep = [b for b in blocks if not b.startswith(("  run ", "  // ")) or b not in known]
    return "\n\n".join(keep), len(tests(module) - known)


DIFF_SHARDS = 8


def difftest(work, generate=True, keep_logs=False):
    code, out = run(["bash", "model/difftest.sh"], work, 4200, None if generate else {"WRIT_DIFF_GEN": "0"})
    subprocess.run(["pkill", "-f", work])
    if not keep_logs:
        for log in re.findall(r"\(log (\S+)\)$", out, re.M):
            os.remove(log)
        out = re.sub(r" \(log \S+\)$", " (log removed)", out, flags=re.M)
    shards = len(re.findall(r"^shard: (clean|failed|skipped)", out, re.M))
    unfinished = len(re.findall(r"^shard: unfinished", out, re.M))
    failed = set(re.findall(r"^\s+\d+\) (\S+) failed after", out, re.M))
    return code, shards, unfinished, failed, out


def diff_shards_in_script():
    m = re.search(r"^for digits in ([0-9 ]+); do$", open(os.path.join(ROOT, "model", "difftest.sh")).read(), re.M)
    return len(m.group(1).split()) if m else 0


BASE = {}


def failures(out):
    lines = [l.strip() for l in out.splitlines() if re.match(r"\s*--- FAIL", l) or re.search(r"_test\.go:\d+:", l)]
    return " | ".join(lines)[:1200] if lines else out[-300:]


def failed_tests(out):
    return sorted(set(re.findall(r"^\s*--- FAIL: (\S+)", out, re.M)))


def base_green(cmd, rel, limit):
    key = (rel, tuple(cmd))
    if key not in BASE:
        work = workdir("writ-mut-")
        try:
            copy_tree(work)
            for attempt in range(RETRIES + 1):
                code, out = run(cmd, os.path.join(work, rel), limit)
                none = bool(re.search(r"no tests to run", out))
                BASE[key] = (code == 0 and not none, failures(out) + (f" (red in {attempt + 1} runs)" if code else ""), attempt if code == 0 else 0)
                if code == 0 or none:
                    break
        finally:
            shutil.rmtree(work)
    return BASE[key]


def confirm(cmd, cwd, limit, out, shaky=0):
    first = failed_tests(out)
    common = set(first)
    for i in range(RETRIES):
        code, again = run(cmd, cwd, limit)
        if code == 0:
            return f"flaky: {', '.join(first)} failed, then passed on rerun {i + 1}: " + failures(out)
        common &= set(failed_tests(again))
        if not common:
            return f"flaky: rerun {i + 1} failed {', '.join(failed_tests(again)) or 'without a --- FAIL line'}, the first run {', '.join(first)}: " + failures(again)
    return "caught by Go tests" + (f" (base flaky: green only on rerun {shaky})" if shaky else "")


def caught(edits, quint, quint_only, baseline, fuzz=0, pkg="./fold/"):
    work = workdir("writ-mut-")
    try:
        copy_tree(work)
        for path, old, new in edits:
            p = os.path.join(work, path)
            text = open(p).read()
            if text.count(old) != 1:
                return f"patch did not apply: {path}"
            open(p, "w").write(text.replace(old, new))
        code, out = run(["go", "vet", "./..."], work, 600)
        if code == -signal.SIGKILL:
            return "build did not finish in 600 s: " + out[-300:]
        if code != 0:
            return "build failed: " + out[-300:]
        if fuzz:
            code, out = run(["go", "test", "./fold/", "-run", "^$", "-fuzz", "FuzzSequence", "-fuzztime", f"{fuzz}s",
                             "-parallel", str(PROCS), "-test.fuzzminimizetime=0", "-test.fuzzcachedir=" + os.path.join(work, "fuzzcache")], work, fuzz + 240)
            subprocess.run(["pkill", "-f", work])
            found = re.search(r"^\s+\w+_test\.go:\d+: (.*)$", out, re.M)
            if code == 0:
                code, out = run(["go", "test", "-count=1", pkg], work, 200)
                return "NOT caught by fuzz, caught by Go tests" if re.search(r"^--- FAIL", out, re.M) else "NOT caught"
            if found:
                return "caught by fuzz: " + found.group(1)
            if code < 0:
                return "fuzz did not finish"
            keep = os.path.join(tempfile.gettempdir(), "writ-fuzz-" + os.path.basename(work))
            if os.path.isdir(os.path.join(work, "fold", "testdata")):
                shutil.copytree(os.path.join(work, "fold", "testdata"), keep, dirs_exist_ok=True)
            crash = re.search(r"^.*(panic:|fatal error|hung or terminated).*(\n.*){0,12}", out, re.M)
            return f"fuzz crashed (inputs in {keep}): " + (crash.group(0) if crash else out[-600:])
        if not quint_only:
            pkg, _, only = pkg.partition(":")
            module = os.path.join(work, pkg)
            only, _, tags = only.partition("@")
            if "stand" in tags.split(",") and not (sys.platform.startswith("linux") and os.geteuid() == 0):
                return "not run: a stand test, Linux as root only"
            if only:
                cmd, rel, limit = ["go", "test", "-count=1", "-tags", tags, "-run", f"^{only}$", "."], pkg, 900 if tags else 400
            elif not pkg.startswith(".") and os.path.isdir(module):
                cmd, rel, limit = ["go", "test", "-short", "-count=1", "./..."], pkg, 200
            else:
                cmd, rel, limit = ["go", "test", "-count=1", pkg], "", 200
            code, out = run(cmd, os.path.join(work, rel), limit)
            if code == 0 and only and re.search(r"no tests to run", out):
                return "not run: no test matched " + only
            if code != 0:
                green, tail, shaky = base_green(cmd, rel, limit)
                if not green:
                    return "not run: the command fails on the unmutated tree too: " + tail
                if not re.search(r"^--- FAIL", out, re.M):
                    return "Go tests did not finish: " + out[-300:]
                return confirm(cmd, os.path.join(work, rel), limit, out, shaky)
            if not quint:
                return "NOT caught by Go tests"
        module, err = generate(work)
        if module is None:
            return "generation failed: " + err
        if module == baseline:
            return "NOT caught (generated module unchanged)"
        reduced, n = changed_only(module, baseline)
        open(os.path.join(work, "model", "diff_gen.qnt"), "w").write(reduced)
        code, shards, unfinished, failed, out = difftest(work, generate=False)
        if not failed and (unfinished or shards != DIFF_SHARDS):
            return f"differential test did not finish ({shards} of {DIFF_SHARDS} shards done, {unfinished} unfinished, exit {code}): " + out[-300:]
        verdict = "caught by differential test" if failed else "NOT caught"
        return f"{verdict} ({len(failed)} of {n} changed tests failed)"
    finally:
        shutil.rmtree(work)


def baseline_module(check):
    work = workdir("writ-base-")
    try:
        copy_tree(work)
        module, err = generate(work)
        if module is None:
            sys.exit("baseline generation failed: " + err)
        if check:
            code, shards, unfinished, failed, out = difftest(work, keep_logs=True)
            passing = [int(n) for n in re.findall(r"^shard: clean \((\d+) passing\)", out, re.M)]
            ran = len(re.findall(r"^  run d\d+(?:Reject\d+)?Test = ", open(os.path.join(work, "model", "diff_gen.qnt")).read(), re.M))
            if code or len(passing) != DIFF_SHARDS or sum(passing) != ran or failed:
                logs = " ".join(re.findall(r"\(log (\S+)\)$", out, re.M))
                sys.exit(f"baseline differential test is not clean (exit {code}, {len(passing)} of {DIFF_SHARDS} shards clean, {sum(passing)} of {ran} tests passing, {unfinished} unfinished; logs: {logs or 'none'}): " + (", ".join(sorted(failed)) or out[-600:]))
            print(f"baseline: clean ({DIFF_SHARDS} shards, {sum(passing)} passing)", flush=True)
        return module
    finally:
        shutil.rmtree(work)


PACKAGES.update({"rpcNoAnchor": "./cli/:TestParseRPC"})
PACKAGES.update({"configNoAnchor": "agent/config:Test.*"})


PACKAGES.update({name: "fold:TestRouteRefusesReservedPrefixes" for name in ("routeReservedIgnored", "routeReservedPartialByte", "routeReservedNoNetwork", "routeReservedContains")})


PACKAGES.update({name: "./anchortls/" for name in ("tlsAnyChain", "tlsNoSignature", "tlsNoExpiry", "tlsAnyKey", "tlsAnyAnchor", "tlsNoDomain", "tlsAnyCertKind")})
PACKAGES.update({"chainURLPlain": "./cli/chain/", "anchorNoRenew": "anchor:TestService.*", "anchorRenewEarly": "anchor:TestService.*", "anchorPlainService": "anchor:TestFreshnessRounds"})


PACKAGES.update({name: "anchor:TestRPCProxy.*" for name in ("proxyAnyMethod", "proxyCaseKey", "proxyNoBodyLimit", "proxyUpgrade")})
PACKAGES.update({"anchorLifetimeUncapped": "anchor:TestService.*"})


PACKAGES.update({"pinIgnored": "./anchortls/", "pinDuplicates": "./anchortls/", "chainPinIgnored": "agent/chain:Test.*", "cliPinIgnored": "./cli/", "configPinUnchecked": "agent/config:Test.*"})


DNS_MUTANTS = {
    'dnsNoCase': [('dns/message.go', "\t\t\tif c >= 'A' && c <= 'Z' {", "\t\t\tif false && c >= 'A' && c <= 'Z' {")],
    'dnsSuffixAnywhere': [('dns/message.go', '\tinZone := cut == 0\n', '\tinZone := true\n')],
    'dnsBranchNoSeparator': [('dns/table.go', '\tif len(got) > len(k) && got[len(k)] == sep && bytes.Equal(got[:len(k)], k) {', '\tif len(got) > len(k) && bytes.Equal(got[:len(k)], k) {')],
    'dnsKeepsDuplicates': [('dns/table.go', '\t\tif j == i+1 {\n\t\t\tkeep = append(keep, t.entries[i])', '\t\tif true {\n\t\t\tkeep = append(keep, t.entries[i])')],
    'dnsLongNames': [('dns/table.go', '\tif t.wire > maxName {\n\t\tt.cancel()', '\tif t.wire > maxName+1 {\n\t\tt.cancel()')],
    'dnsAnswersResponses': [('dns/message.go', '\tif len(in) < headerLen || in[2]&0x80 != 0 {', '\tif len(in) < headerLen {')],
    'dnsAnyClass': [('dns/message.go', '\tif binary.BigEndian.Uint16(b[end-2:]) != classIN {', '\tif false && binary.BigEndian.Uint16(b[end-2:]) != classIN {')],
    'dnsTrailing': [('dns/message.go', ' || ar == 0 && end != len(b) {', ' {')],
    'dnsStaleAnswers': [('dns/message.go', '\tif t == nil {\n\t\treturn rcodeServFail, nil', '\tif t == nil {\n\t\treturn rcodeNXDomain, nil')],
    'dnsTransfers': [('dns/message.go', '\tif q.qtype == typeAXFR || q.qtype == typeIXFR {', '\tif q.qtype == typeAXFR {')],
    'dnsNoBadVers': [('dns/message.go', '\tif rcode == rcodeOK && q.edns && q.version != 0 {', '\tif rcode == rcodeOK && q.edns && q.version > 1 {')],
    'dnsAuthoritativeRefusal': [('dns/message.go', 'high == 0 && (rcode == rcodeOK || rcode == rcodeNXDomain)', 'high == 0')],
    'dnsAWithoutIPv4': [('dns/message.go', 'f == exact && q.qtype == typeA && e.hasIPv4:', 'f == exact && q.qtype == typeA:')],
    'dnsdNoClientLimit': [('agent/dnsd/dnsd.go', '\t\tselect {\n\t\tcase slot = <-s.free:\n\t\tdefault:\n\t\t\tc.Close()\n\t\t\tcontinue\n\t\t}', '\t\tslot = <-s.free')],
    'dnsdNoIdle': [('agent/dnsd/dnsd.go', '\tfor {\n\t\tc.SetDeadline(time.Now().Add(s.cfg.Idle))\n', '\tfor {\n')],
    'dnsdSlotKept': [('agent/dnsd/dnsd.go', '\t\t\tc.Close()\n\t\t\ts.free <- slot\n\t\t}()', '\t\t\tc.Close()\n\t\t}()')],
    'dnsdOversizedDatagram': [('agent/dnsd/dnsd.go', '\t\tif err != nil || n > MaxQuery {', '\t\tif err != nil {')],
    'dnsdNoTCPClose': [('agent/dnsd/dnsd.go', '\tfor _, c := range s.conns {\n\t\tif c != nil {\n\t\t\tc.Close()', '\tfor _, c := range s.conns {\n\t\tif false && c != nil {\n\t\t\tc.Close()')],
    'privsepDNSTwice': [('agent/privsep/privsep.go', '\t\t*f.dns = true\n', '')],
    'privsepDNSBeforeAddress': [('agent/privsep/privsep.go', '\t\tif !f.done || *f.dns {', '\t\tif *f.dns {')],
    'privsepKeepsSentFiles': [('agent/privsep/privsep.go', '\t\t\tcloseRights(oob[:oobn])\n', '')],
    'privsepAcceptsRights': [('agent/privsep/privsep.go', '\t\tcase oobn > 0 || flags&unix.MSG_CTRUNC != 0:', '\t\tcase false && (oobn > 0 || flags&unix.MSG_CTRUNC != 0):')],
    'privsepAlwaysIntegrated': [('agent/privsep/privsep.go', '\tp.integrated = p.ops.Integrate(p.served) == nil', '\tp.ops.Integrate(p.served)\n\tp.integrated = true')],
    'resolverFollowsLinks': [('agent/resolver/resolver.go', '|unix.O_NOFOLLOW', '')],
    'resolverAnyDir': [('agent/resolver/resolver.go', '\tif err := private(f.dir); err != nil {', '\tif err := private(f.dir); false && err != nil {')],
    'resolvedDefaultRouteKept': [('agent/resolver/resolved.go', '\t\t{"SetLinkDefaultRoute", "ib", route.b, false},\n', '')],
    'resolvedNoRecheck': [('agent/resolver/resolved.go', '\tif ok, err := r.linked(); err == nil && ok {', '\tif _, err := r.linked(); err == nil {')],
    'resolvedSearchDomain': [('agent/resolver/resolved.go', '\t\tdomains.str(r.domain)\n\t\tdomains.bool(true)', '\t\tdomains.str(r.domain)\n\t\tdomains.bool(false)')],
    'resolvedAnyRoute': [('agent/resolver/resolved.go', 'name == domain && route == 1', 'name == domain && route == route')],
    'resolvedNoRevert': [('agent/resolver/resolved.go', '\t_, err := r.call(resolvePath, manager, "RevertLink", "i", e.b)', '\tvar err error')],
    'resolvedOptionalDomain': [('agent/resolver/resolved.go', '\t\t{"SetLinkDomains", "ia(sb)", domains.b, true},', '\t\t{"SetLinkDomains", "ia(sb)", domains.b, false},')],
    'runNamesKeptStale': [('agent/run/run.go', '\tif t.names != nil {\n\t\tt.names(nil)\n\t}\n\tif t.forward != nil {', '\tif t.forward != nil {')],
    'runNamesBeforeInstall': [('agent/run/run.go', '\tif err == nil && t.names != nil {', '\tif t.names != nil {')],
    'runListenEveryPlan': [('agent/run/run.go', '\tif fresh && t.listen != nil {', '\tif (fresh || true) && t.listen != nil {')],
    'runNoListen': [('agent/run/run.go', '\t\tinst.listen = p.listenAndCheck\n', '')],
    'runNoListenCheck': [('agent/run/run.go', '\tp.listenDNS()\n\tp.checkDNS()\n', '\tp.listenDNS()\n')],
    'planNoNames': [('agent/nodeplan/nodeplan.go', 'Names: dns.Build(st, c, s.ttl), Routes:', 'Names: nil, Routes:')],
    'paramsNameUnchecked': [('params/params.go', ', !p.NetworkName.Valid():', ':')],
    'genesisDefaultName': [('genesis/genesis.go', '\tg.Params.NetworkName = params.Label{}\n', '')],
    'configDNSTTLUnchecked': [('agent/config/config.go', 'c.DNS.TTL < Duration(time.Second), ', '')],
}
DNS_MUTANTS.update({
    'privsepNoTag': [('agent/privsep/privsep.go', '\t\tif n < headLen || buf[1] != tag {', '\t\tif n < headLen {')],
    'privsepIntegrateFirst': [('agent/privsep/privsep.go', '\t\treturn files, nil, p.integrate, nil', '\t\tp.integrate()\n\t\treturn files, nil, nil, nil')],
    'privsepSmallControl': [('agent/privsep/privsep.go', '\toob := make([]byte, maxControl)\n\tp.conn.Store(c)', '\toob := make([]byte, unix.CmsgSpace(maxFiles*4))\n\tp.conn.Store(c)')],
    'privsepRefreshUnserved': [('agent/privsep/privsep.go', '\tif len(p.served) > 0 && p.ops.Integrate != nil {', '\tif p.ops.Integrate != nil {')],
    'privsepNoPeriod': [('agent/privsep/privsep.go', '\tif ops.Add == nil || (ops.Refresh != nil || ops.Tick != nil) && ops.Every <= 0 {', '\tif ops.Add == nil {')],
    'privsepResolverStale': [('agent/privsep/privsep.go', '\t\tp.integrated = p.ops.Refresh() == nil', '\t\tp.ops.Refresh()')],
    'dnsNoHolder': [('dns/table.go', '; !ok || h != f {', '; !ok || h != h {')],
    'dnsAnyLabelBytes': [('dns/message.go', '\tif !q.ldh {\n\t\treturn rcodeNXDomain, nil', '\tif false {\n\t\treturn rcodeNXDomain, nil')],
    'dnsStaleTransfer': [('dns/message.go', '\tif q.qtype == typeAXFR || q.qtype == typeIXFR {\n\t\treturn rcodeRefused, nil\n\t}\n\tif t == nil {\n\t\treturn rcodeServFail, nil\n\t}', '\tif t == nil {\n\t\treturn rcodeServFail, nil\n\t}\n\tif q.qtype == typeAXFR || q.qtype == typeIXFR {\n\t\treturn rcodeRefused, nil\n\t}')],
    'resolvedNoBudget': [('agent/resolver/resolved.go', '\tr.until = time.Now().Add(r.timeout)', '\tr.until = time.Now().Add(100 * r.timeout)')],
    'runStatusAssumesIntegrated': [('agent/run/run.go', '\tcase integrated:\n\t\tp.dns.Store(dnsIntegrated)', '\tcase integrated || true:\n\t\tp.dns.Store(dnsIntegrated)')],
    'configParentWithinBudget': [('agent/config/config.go', ', c.Privsep.Timeout <= c.DNS.BusTimeout,', ',')],
})
GATEWAY_MUTANTS = {
    'errAnyDestination': [('filter/filter.go', '\tif p.dst != p.in.src {\n\t\treturn false', '\tif false {\n\t\treturn false')],
    'fragNoPeerLimit': [('filter/fragments.go', ' || t.counts[slot] >= int32(f.cfg.FragPeer)', '')],
    'fragKeptOnSwap': [('filter/fragments.go', '\tclear(t.slots)\n\tt.n = 0\n', '')],
    'fragNoIdle': [('filter/fragments.go', ' && t.slots[i].until > now\n}', ' && (true || t.slots[i].until > now)\n}')],
    'fragTinyFirst': [('filter/packet.go', ' || p.frag == first && len(l4) < minL4 {', ' {')],
    'fragFirstUnchecked': [('filter/filter.go', '\tcase p.frag == later:\n\t\treturn f.later(v, &p, false)', '\tcase p.frag != whole:\n\t\treturn f.later(v, &p, false) || p.frag == first')],
}
GATEWAY_MUTANTS.update({
    'fwdLocalsSkipped': [('filter/forward.go', '\tfor _, a := range locals {', '\tfor _, a := range locals[:0] {')],
})
KERNEL_MUTANTS = {
    'fwdStateAnyPath': [('agent/forwarding/sysctl.go', 'if strings.HasPrefix(w.Path, filepath.Join(in.root, "net")+"/") && !strings.Contains(w.Path, "..") && in.savedAt(w.Path) < 0 {', 'if in.savedAt(w.Path) < 0 {')],
    'fwdForgetsOwnRA': [('agent/forwarding/sysctl.go', ' || in.savedAt(ra) >= 0 {', ' {')],
    'fwdForwardBeforeRules': [('agent/forwarding/sysctl.go', '\tif err := in.apply(Batch(&c, 1)); err != nil {\n\t\treturn err\n\t}\n', ''), ('agent/forwarding/sysctl.go', '\treturn nil\n}\n\nfunc read(', '\treturn in.apply(Batch(&c, 1))\n}\n\nfunc read(')],
    'fwdStateFollowsLinks': [('agent/forwarding/sysctl.go', '\tfd, err := unix.Open(in.state, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)', '\tfd, err := unix.Open(in.state, unix.O_RDONLY|unix.O_CLOEXEC, 0)'), ('agent/forwarding/sysctl.go', 'unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC|unix.O_NOFOLLOW|unix.O_CLOEXEC', 'unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC|unix.O_CLOEXEC')],
    'rulesNoBackstop': [('agent/forwarding/rules.go', '\tfor _, p := range append([]netip.Prefix{own}, backstop...) {', '\tfor _, p := range []netip.Prefix{own} {')],
    'rulesInvalidAccepted': [('agent/forwarding/rules.go', 'nft.Bitwise(u32(nft.CtInvalid)), nft.Cmp(nft.CmpNeq, u32(0))}, then(nft.Drop))', 'nft.Bitwise(u32(nft.CtInvalid)), nft.Cmp(nft.CmpNeq, u32(0))}, then(nft.Accept))')],
    'rulesSNATIgnored': [('agent/forwarding/rules.go', '\tif c.SNAT {', '\tif true {')],
    'nftNestLength': [('agent/nft/nft.go', '\tbinary.NativeEndian.PutUint16(bt.b[start:], uint16(len(bt.b)-start))\n\tbinary.NativeEndian.PutUint16(bt.b[start+2:], typ|nested)', '\tbinary.NativeEndian.PutUint16(bt.b[start:], uint16(len(bt.b)-start+4))\n\tbinary.NativeEndian.PutUint16(bt.b[start+2:], typ|nested)')],
    'nftNoPadding': [('agent/nft/nft.go', '\tfor len(bt.b)%4 != 0 {\n\t\tbt.b = append(bt.b, 0)\n\t}', '')],
    'nftSeqStuck': [('agent/nft/nft.go', '\tbt.seq++\n', '')],
}
KERNEL_MUTANTS.update({
    'hashUnkeyedWord': [('filter/filter.go', 'mum(l0^s[0], l1^s[1]^k1)', 'mum(l0^s[0], l1^k1)')],
    'fwdNoIsolation': [('agent/forwarding/sysctl.go', '\t\t\tc.Isolate4 = w.Before == "0"', '\t\t\tc.Isolate4 = false')],
    'fwdDropsAwaySaved': [('agent/forwarding/sysctl.go', '\t\t\tin.set = append([]sysctl{w}, in.set...)', '\t\t\t_ = w')],
    'configStateAnywhere': [('agent/config/config.go', '\tif !strings.HasPrefix(g.State, RunDir) || filepath.Clean(g.State) != g.State {', '\tif !strings.HasPrefix(g.State, "/") || filepath.Clean(g.State) != g.State {')],
})
PACKAGES.update({"hashUnkeyedWord": "./filter/", "configStateAnywhere": "agent/config:Test.*"})
KERNEL_MUTANTS.update({
    'rulesBridgeUnmarked': [('agent/forwarding/rules.go', 'nft.BitwiseXor(u32(^c.Mark), u32(c.Mark)), nft.SetMeta(nft.MetaMark))', 'nft.BitwiseXor(u32(^c.Mark), u32(0)), nft.SetMeta(nft.MetaMark))')],
    'fwdMarkUnchecked': [('agent/forwarding/sysctl.go', '\tif cfg.Mark == 0 || cfg.Mark&(cfg.Mark-1) != 0 {', '\tif false {')],
    'fwdNoSideEffects': [('agent/forwarding/sysctl.go', '\t\t\tif restored[w.Kernel] {', '\t\t\tif false && restored[w.Kernel] {')],
    'fwdRemovesOnFailure': [('agent/forwarding/sysctl.go', '\tif err := errors.Join(errs...); err != nil {\n\t\treturn err\n\t}\n\tif err := in.apply(Removal(1, in.bridge)); err != nil {', '\tif err := in.apply(Removal(1, in.bridge)); err != nil {')],
    'fwdSourceRouteLate': [('agent/forwarding/sysctl.go', '\twrites := []sysctl{{Path: in.path("net/ipv4/conf/all/accept_source_route"), Wrote: "0"}}', '\tvar writes []sysctl'), ('agent/forwarding/sysctl.go', '\twrites = append(writes, sysctl{Path: v4, Wrote: "1"})', '\twrites = append(writes, sysctl{Path: v4, Wrote: "1"}, sysctl{Path: in.path("net/ipv4/conf/all/accept_source_route"), Wrote: "0"})')],
})
PACKAGES.update({name: "agent/forwarding:Test.*" for name in ("rulesBridgeUnmarked", "fwdMarkUnchecked", "fwdNoSideEffects", "fwdRemovesOnFailure", "fwdSourceRouteLate")})
KERNEL_MUTANTS.update({
    'fwdRestoreOverwrites': [('agent/forwarding/sysctl.go', '\t\tif now == w.Wrote && w.Before != w.Wrote {', '\t\tif now == now && w.Before != w.Wrote {')],
    'fwdNoState': [('agent/forwarding/sysctl.go', '\tif err := in.save(); err != nil {\n\t\tin.set = nil\n\t\treturn err\n\t}\n', '')],
    'fwdSavesLate': [('agent/forwarding/sysctl.go', '\tif err := in.save(); err != nil {\n\t\tin.set = nil\n\t\treturn err\n\t}\n', ''), ('agent/forwarding/sysctl.go', '\t\t\tin.Remove()\n\t\t\treturn err\n\t\t}\n\t}\n\treturn nil\n}', '\t\t\tin.Remove()\n\t\t\treturn err\n\t\t}\n\t\tin.save()\n\t}\n\treturn nil\n}')],
    'fwdNeedsIPv6': [('agent/forwarding/sysctl.go', '\tif _, err := os.Stat(in.path("net/ipv6")); errors.Is(err, os.ErrNotExist) {\n\t\treturn writes\n\t}\n', '')],
})
KERNEL_MUTANTS.update({
    'rulesMarkNotCleared': [('agent/forwarding/rules.go', '\t\tbt.AddRule(nft.FamilyBridge, Table, "leaving", nft.Meta(nft.MetaMark), nft.Bitwise(u32(^c.Mark)), nft.SetMeta(nft.MetaMark))\n', '')],
    'rulesMarkNotClearedOnArrival': [('agent/forwarding/rules.go', '\t\tbt.AddRule(nft.FamilyInet, Table, "arriving", nft.Meta(nft.MetaMark), nft.Bitwise(u32(^c.Mark)), nft.SetMeta(nft.MetaMark))\n', '')],
    'fwdBornInterfaceKept': [('agent/forwarding/sysctl.go', '\t\tif w.Kernel != "" && in.savedAt(w.Kernel) >= 0 && in.savedAt(w.Path) < 0 {', '\t\tif false {')],
    'fwdStaleBridgeKept': [('agent/forwarding/sysctl.go', '\tif !in.bridge {\n\t\tin.apply(BridgeRemoval(1))\n\t}\n', '')],
})
PACKAGES.update({name: "agent/forwarding:Test.*" for name in ("rulesMarkNotCleared", "rulesMarkNotClearedOnArrival", "fwdBornInterfaceKept", "fwdStaleBridgeKept")})
MUTANTS.update(KERNEL_MUTANTS)
PACKAGES.update({name: "agent/forwarding:Test.*" for name in KERNEL_MUTANTS if not name.startswith(("nft", "hash", "config"))})
PACKAGES.update({name: "agent/nft:Test.*" for name in KERNEL_MUTANTS if name.startswith("nft")})
MUTANTS.update(GATEWAY_MUTANTS)
GATEWAY_FIXES = {
    'gwOptions': [('filter/filter.go', 'if f.view.Load() != v || !own && (v.Forward == nil || p.options) {', 'if f.view.Load() != v || !own && v.Forward == nil {')],
    'gwOptionsFromLan': [('filter/filter.go', 'if f.view.Load() != v || !own && p.options {', 'if f.view.Load() != v {')],
    'gwNotGateway': [('filter/filter.go', 'if f.view.Load() != v || !own && (v.Forward == nil || p.options) {', 'if f.view.Load() != v || !own && p.options {'), ('filter/filter.go', '\tif fw == nil || self(v, a) {', '\tif fw == nil {\n\t\treturn true\n\t}\n\tif self(v, a) {')],
    'viewNotRechecked': [('filter/filter.go', 'if f.view.Load() != v || !own && (v.Forward == nil || p.options) {', 'if !own && (v.Forward == nil || p.options) {')],
    'ownLocalNotRechecked': [('filter/filter.go', '\t\tcase !self(v, &fl.key.local):\n\t\t\tok = false\n', '')],
    'fragRefreshed': [('filter/fragments.go', '\treturn found && t.slots[i].until > now\n}', '\tok := found && t.slots[i].until > now\n\tif ok {\n\t\tt.slots[i].until = now + int64(f.cfg.FragIdle)\n\t}\n\treturn ok\n}')],
    'fragOptions': [('filter/fragments.go', ' || p.options && !self(v, &p.dst) && !self(v, &p.src) {', ' {')],
    'fwdNoNetworkAddress': [('filter/forward.go', '\t\t\tfw.blocked.Insert(n, 32)\n', '\t\t\t_ = n\n')],
    'fwdBadPrefixAccepted': [('filter/forward.go', '\t\tif !fw.routes.Insert(r, int32(r.Bits)) {\n\t\t\treturn nil, ErrPrefix\n\t\t}', '\t\tfw.routes.Insert(r, int32(r.Bits))')],
    'fwdNoBroadcast': [('filter/forward.go', '\t\t\tfw.blocked.Insert(b, 32)\n', '\t\t\t_ = b\n')],
    'fwdNoNetwork': [('filter/forward.go', '\tfw.blocked.Insert(own, 48)\n', '')],
    'fwdNoLocals': [('filter/forward.go', '\t\tfw.blocked.Insert(p, int32(p.Bits))\n\t}\n\tfor _, c := range connected {', '\t\t_ = p\n\t}\n\tfor _, c := range connected {')],
    'gwBlockedIgnored': [('filter/filter.go', '\tif _, blocked := fw.blocked.Lookup(a); blocked {', '\tif false {')],
    'trieAcceptsInvalid': [('prefix/prefix.go', '\tif !Valid(p) {\n\t\treturn false\n\t}\n', '')],
}
GATEWAY_FIXES.update({
    'viewNotRecheckedOut': [('filter/filter.go', 'if f.view.Load() != v || !own && p.options {', 'if !own && p.options {')],
    'viewNotRecheckedLater': [('filter/fragments.go', 'if f.view.Load() != v || p.options && !self(v, &p.dst) && !self(v, &p.src) {', 'if p.options && !self(v, &p.dst) && !self(v, &p.src) {')],
    'viewNotRecheckedRecord': [('filter/fragments.go', '\tif found || f.view.Load() != v {', '\tif found {')],
})
GATEWAY_MUTANTS.update(GATEWAY_FIXES)
MUTANTS.update(GATEWAY_FIXES)
PACKAGES.update({name: "./filter/" for name in GATEWAY_FIXES})
PACKAGES["trieAcceptsInvalid"] = "./prefix/"
PACKAGES.update({name: "./filter/" for name in ("gwConnectedIgnored", "gwConnectedAnyRoute", "gwPrefixNoRecheck", "errNotMatched", "filterFragments")})
MUTANTS.update({
    'filterFragments': [('filter/fragments.go', '\treturn found && t.slots[i].until > now\n}', '\treturn true || found && t.slots[i].until > now\n}')],
    'gwConnectedIgnored': [('filter/filter.go', '\t\treturn routed && r >= c', '\t\treturn c == c || routed && r >= c')],
    'gwConnectedAnyRoute': [('filter/filter.go', '\t\treturn routed && r >= c', '\t\treturn routed && c == c && r == r')],
    'gwPrefixNoRecheck': [('filter/filter.go', '\t\t\tok = via(v, node, slot, &fl.key, &scratch)', '\t\t\tok = scratch == scratch')],
})
PACKAGES.update({name: "./filter/" for name in GATEWAY_MUTANTS})
MUTANTS.update(DNS_MUTANTS)
PACKAGES.update({name: "./dns/" for name in DNS_MUTANTS if name.startswith("dns") and not name.startswith("dnsd")})
PACKAGES.update({name: "agent/dnsd:Test.*" for name in DNS_MUTANTS if name.startswith("dnsd")})
PACKAGES.update({name: "agent/privsep:Test.*" for name in DNS_MUTANTS if name.startswith("privsep")})
PACKAGES.update({name: "agent/resolver:Test.*" for name in DNS_MUTANTS if name.startswith("resolve")})
PACKAGES.update({"dnsNoHolder": "fold:TestDNSNamesFromState", "runStatusAssumesIntegrated": "agent/run:TestAgentFromConfig", "configParentWithinBudget": "agent/config:Test.*"})
PACKAGES.update({"runNamesKeptStale": "agent/run:TestAddressed", "runNamesBeforeInstall": "agent/run:TestAddressed", "runListenEveryPlan": "agent/run:TestAddressed",
                 "runNoListen": "agent/run:TestAgentFromConfig", "runNoListenCheck": "agent/run:TestListenChecksIntegration", "planNoNames": "agent/run:TestAgentFromConfig",
                 "paramsNameUnchecked": "./params/", "genesisDefaultName": "./genesis/", "configDNSTTLUnchecked": "agent/config:Test.*"})

MUTANTS["tunnelMemberWide"] = [("agent/tunnel/tunnel.go", 'allowed_ip=" + netip.AddrFrom16(m.IPv6).String() + "/128\\n"', 'allowed_ip=" + netip.AddrFrom16(m.IPv6).String() + "/120\\n"')]
MUTANTS["tunnelPeerHostWide"] = [("agent/tunnel/tunnel.go", "\t\tb.WriteString(\"/32\\n\")\n", "\t\tb.WriteString(\"/24\\n\")\n")]
PACKAGES.update({n: "agent/tunnel:TestASourceReachesTheNodeOnlyFromItsOwnPeer$" for n in ("tunnelMemberWide", "tunnelPeerHostWide")})

ROUTES_MUTANTS = {
    'filterRecheckReverse': [('filter/filter.go', '\t\tcase fl.out:\n\t\t\tok = permitted(v, node, fl.routed, &fl.key.remote, &scratch, fl.key.proto, flowPort(fl, true))\n\t\tdefault:\n\t\t\tok = v.Policy.Permitted(node, v.Self, fl.key.proto, flowPort(fl, false))', '\t\tcase fl.out:\n\t\t\tok = v.Policy.Permitted(node, v.Self, fl.key.proto, flowPort(fl, false))\n\t\tdefault:\n\t\t\tok = permitted(v, node, fl.routed, &fl.key.remote, &scratch, fl.key.proto, flowPort(fl, true))')],
    'filterOutboundUnchecked': [('filter/filter.go', '\tif !own || p.reply || !permitted(v, node, routed, &k.remote, &s.fam, p.proto, port(p.proto, p.dport)) {', '\tif !own || p.reply {')],
    'gwLanOpensFlow': [('filter/filter.go', '\tif !own || p.reply || !permitted(v, node, routed, &k.remote, &s.fam, p.proto, port(p.proto, p.dport)) {', '\tif p.reply || !permitted(v, node, routed, &k.remote, &s.fam, p.proto, port(p.proto, p.dport)) {')],
    'filterReplyOpens': [('filter/filter.go', '\tif p.reply || routed {\n\t\treturn 0, false\n\t}\n\tfl := flow{', '\tif routed {\n\t\treturn 0, false\n\t}\n\tfl := flow{')],
    'fwdNoUnroutable': [('filter/forward.go', '\tfor _, p := range op.Unroutable() {\n\t\tfw.blocked.Insert(p, int32(p.Bits))\n\t}\n', '')],
    'viewNotRecheckedError': [('filter/filter.go', '\tif f.view.Load() != v {\n\t\treturn false\n\t}\n\ti := s.find(k, h)\n\tif i < 0 {', '\ti := s.find(k, h)\n\tif i < 0 {')],
    'errNotMatched': [('filter/filter.go', '\ti := s.find(k, h)\n\tif i < 0 {\n\t\treturn false\n\t}\n\tfl := &s.slots[i]\n\ts.addr = *peerAddr', '\ti := s.find(k, h)\n\tif i < 0 {\n\t\treturn true\n\t}\n\tfl := &s.slots[i]\n\ts.addr = *peerAddr')],
    'errAnyPeer': [('filter/filter.go', '\tif node, slot, ok := v.Peers.Peer(&s.addr); ok && node == fl.node && slot == int(fl.slot) {', '\tif _, _, ok := v.Peers.Peer(&s.addr); ok {')],
    'routedOpensInbound': [('filter/filter.go', '\tif p.reply || routed {\n\t\treturn 0, false\n\t}\n\tfl := flow{', '\tif p.reply || routed && false {\n\t\treturn 0, false\n\t}\n\tfl := flow{')],
    'routedEchoAny': [('filter/filter.go', '\t\tif !echoDirection(p, fl.out, true) {', '\t\tif false {')],
    'routedNoRecheck': [('filter/filter.go', '\t\t\tok = permitted(v, node, fl.routed, &fl.key.remote, &scratch, fl.key.proto, flowPort(fl, true))', '\t\t\tok = fl.routed || permitted(v, node, fl.routed, &fl.key.remote, &scratch, fl.key.proto, flowPort(fl, true))')],
    'chooseKeepsFlows': [('filter/filter.go', '\t\tif !ok || node != fl.node {\n\t\t\treturn false\n\t\t}\n\t\tswitch {', '\t\tif !ok && !fl.routed || node != fl.node && !fl.routed {\n\t\t\treturn false\n\t\t}\n\t\tswitch {')],
    'routedAsOwnPermit': [('filter/filter.go', '\tif !routed {\n\t\treturn v.Policy.Permitted(v.Self, node, proto, port)\n\t}', '\tif true {\n\t\treturn v.Policy.Permitted(v.Self, node, proto, port)\n\t}')],
    'errOuterAny': [('filter/filter.go', '\tnode, slot, ok := v.Peers.Via(&s.addr)\n\treturn ok && node == fl.node && slot == int(fl.slot)', '\treturn true')],
    'errViaOnOwn': [('filter/filter.go', '\tif !fl.routed {\n\t\treturn false\n\t}\n\tnode, slot, ok := v.Peers.Via(&s.addr)', '\tnode, slot, ok := v.Peers.Via(&s.addr)')],
    'routeWithoutChoice': [('dataplane/routes.go', 'if p, ok := access.Overlap(&ch.Prefix, &r); ok {', 'if p, ok := r, true; ok {')],
    'routeNotIntersected': [('dataplane/routes.go', 'if p, ok := access.Overlap(&ch.Prefix, &r); ok {', 'if p, ok := ch.Prefix, r.Bits == r.Bits; ok {')],
    'buildOverlapAllowed': [('dataplane/routes.go', '\tif !disjoint(all) {\n\t\treturn ErrChoice\n\t}\n\treturn nil\n}\n\nfunc (c *Config) Via', '\treturn nil\n}\n\nfunc (c *Config) Via')],
    'routeAnyNode': [('dataplane/routes.go', '\t\tif !ok || s.Key(kid).Role != state.RoleNode {\n\t\t\tcontinue\n\t\t}\n\t\tj, ok := c.slot(', '\t\tif !ok {\n\t\t\tcontinue\n\t\t}\n\t\tj, ok := c.slot(')],
    'routeDuplicates': [('dataplane/routes.go', '\t\t\t\tif _, ok := access.Overlap(&kept[n-1], &p); ok {\n\t\t\t\t\tcontinue', '\t\t\t\tif _, ok := access.Overlap(&kept[n-1], &p); ok && false {\n\t\t\t\t\tcontinue')],
    'choiceOverlapAllowed': [('dataplane/routes.go', '\tif !disjoint(ps) {\n\t\treturn ErrChoice\n\t}\n\treturn nil\n}', '\treturn nil\n}')],
    'choiceNetworkAllowed': [('dataplane/routes.go', '\tnet := network(ula)\n', '\tnet := op.Prefix{}\n')],
    'choiceHostBits': [('dataplane/routes.go', ' || !canonical(p) || blocked(&net, p) {', ' || !prefix.Valid(*p) || blocked(&net, p) {')],
    'choiceNoLimit': [('dataplane/routes.go', '\tif len(choice) > max {\n\t\treturn ErrChoice\n\t}\n\tif IsExit(choice) {', '\tif IsExit(choice) {')],
    'choiceNoUnroutable': [('dataplane/routes.go', '\tfor _, r := range op.Unroutable() {\n\t\tif _, ok := access.Overlap(&r, p); ok {\n\t\t\treturn true\n\t\t}\n\t}\n', '')],
    'choiceNoReserved': [('dataplane/routes.go', '\tfor _, r := range op.Reserved() {\n\t\tif _, ok := access.Overlap(&r, p); ok {\n\t\t\treturn true\n\t\t}\n\t}\n', '')],
}
MUTANTS.update(ROUTES_MUTANTS)
PACKAGES.update({name: "./filter/" for name in ROUTES_MUTANTS})
PACKAGES.update({name: "./dataplane/" for name in ROUTES_MUTANTS if name.startswith("choice")})
ROUTES_MUTANTS.update({
    'tunnelShrinkAfterSwap': [('agent/tunnel/tunnel.go', '\t\t\tif !same(&old[i], &cur[j]) {\n\t\t\t\tt.dev.RemovePeer(device.NoisePublicKey(old[i].WireGuard))\n', '\t\t\tif !same(&old[i], &cur[j]) {\n')],
    'tunnelSetBeforeSwap': [('agent/tunnel/tunnel.go', '\tt.flt.Swap(t.view)\n\tt.peers, t.known = c.Peers, known\n\tt.sortPeers()\n\tif add.Len() == 0 {\n\t\treturn nil\n\t}\n\tif err := t.dev.IpcSet(add.String()); err != nil {\n\t\treturn t.fail(err)\n\t}\n\treturn nil', '\tif add.Len() > 0 {\n\t\tif err := t.dev.IpcSet(add.String()); err != nil {\n\t\t\treturn t.fail(err)\n\t\t}\n\t}\n\tt.flt.Swap(t.view)\n\tt.peers, t.known = c.Peers, known\n\tt.sortPeers()\n\treturn nil')],
    'tunnelRoutesIgnored': [('agent/tunnel/tunnel.go', ' && slices.Equal(a.Routes, b.Routes)', '')],
    'tunnelNoRoutes': [('agent/tunnel/tunnel.go', '\tfor _, r := range p.Routes {\n', '\tfor _, r := range p.Routes[:0] {\n')],
})
MUTANTS.update(ROUTES_MUTANTS)
PACKAGES.update({name: "agent/tunnel:TestRouted.*" for name in ROUTES_MUTANTS if name.startswith("tunnel")})
CHILD_ROUTES_MUTANTS = {
    'wakeIgnored': [('agent/daemon/daemon.go', '\t\tcase <-d.wake:\n\t\t\tif err := d.Tick(ctx); err != nil {', '\t\tcase <-d.wake:\n\t\t\tif err := ctx.Err(); err != nil {')],
    'watchInvalidClears': [('agent/routes/watch.go', '\tif err != nil {\n\t\tw.report(err)\n\t\treturn w.cur, w.gen\n\t}', '\tif err != nil {\n\t\tw.report(err)\n\t\tc = nil\n\t}')],
    'watchUnsupportedTaken': [('agent/routes/watch.go', 'len(c) > 0 && !w.supported', 'len(c) < 0 && !w.supported')],
    'watchCounterStuck': [('agent/routes/watch.go', '\t\tw.cur = c\n\t\tw.gen++\n', '\t\tw.cur = c\n')],
    'routesFollowLinks': [('agent/routes/file_unix.go', 'unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK', 'unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK')],
    'routesAnyOwner': [('agent/routes/file_unix.go', ' && st.Uid == owner && st.Mode&0o022 == 0', ' && st.Mode&0o022 == 0')],
    'routesGroupWritable': [('agent/routes/file_unix.go', ' && st.Uid == owner && st.Mode&0o022 == 0', ' && st.Uid == owner')],
    'routesNotRegular': [('agent/routes/file_unix.go', '\treturn st.Mode&unix.S_IFMT == unix.S_IFREG && st.Uid == owner', '\treturn st.Uid == owner')],
    'routesDirAnyMode': [('agent/routes/file_unix.go', ' || st.Uid != owner || st.Mode&0o022 != 0 {\n\t\treturn fmt.Errorf("%w: %s", ErrOwner, dir)', ' || st.Uid != owner {\n\t\treturn fmt.Errorf("%w: %s", ErrOwner, dir)')],
    'routesNoSizeLimit': [('agent/routes/file_unix.go', '\tif int64(len(b)) > limit {\n\t\treturn nil, ErrFile\n\t}\n', '')],
    'routesTrailing': [('agent/routes/routes.go', '\tif _, err := d.Token(); err != io.EOF {\n\t\treturn nil, ErrFile\n\t}\n', '\t_ = io.EOF\n')],
    'routesUnknownFields': [('agent/routes/routes.go', '\td.DisallowUnknownFields()\n', '')],
    'routesUnchecked': [('agent/routes/routes.go', '\tif err := dataplane.CheckChoice(network, choice, max); err != nil {\n\t\treturn nil, err\n\t}\n', '')],
    'routesWriteWorldDir': [('agent/routes/file_unix.go', '\tdir := filepath.Dir(path)\n\tif err := checkDir(dir, owner); err != nil {\n\t\treturn err\n\t}\n', '\tdir := filepath.Dir(path)\n\t_ = dir\n')],
}
ROUTES_MUTANTS.update(CHILD_ROUTES_MUTANTS)
MUTANTS.update(CHILD_ROUTES_MUTANTS)
PACKAGES.update({name: "agent/routes:Test.*" for name in CHILD_ROUTES_MUTANTS if name.startswith(("watch", "routes"))})
PACKAGES.update({"chooseKeepsAllowed": "agent/nodeplan:TestLedgerGenerationFollowsChoice", "wakeIgnored": "agent/daemon:TestWakeRebuildsAtOnce"})
PARENT_ROUTES_MUTANTS = {
    'crNoUnreachable': [('agent/clientroute/plan.go', '\t\tout = append(out, rtnl.Route{Dst: p, Table: c.Table, Metric: blockedMetric, Unreachable: true})\n', '')],
    'crNotInverted': [('agent/clientroute/plan.go', 'UIDStart: c.UID, UIDEnd: c.UID, Invert: true}', 'UIDStart: c.UID, UIDEnd: c.UID}')],
    'crDeletesReplaced': [('agent/clientroute/plan.go', '\t\tif !replaced && !slices.ContainsFunc(', '\t\tif replaced == replaced && !slices.ContainsFunc(')],
    'crForeignKept': [('agent/clientroute/plan.go', '\tfor _, r := range routes {\n\t\tif r.Table == c.Table {', '\tfor _, r := range routes {\n\t\tif r.Table == c.Table && r.Metric != r.Metric {')],
    'crRulesAnyTable': [('agent/clientroute/plan.go', '\t\tif r.Table == c.Table || r.Table == mainTable', '\t\tif r.Table == r.Table || r.Table == mainTable')],
    'crRulesWithoutRoutes': [('agent/clientroute/plan.go', '\tif len(w.Prefixes) == 0 {\n\t\treturn nil\n\t}\n\tr := rtnl.Rule{', '\tr := rtnl.Rule{')],
    'crUnreachableByLink': [('agent/clientroute/plan.go', '\treturn a.Unreachable || a.Oif == b.Oif && a.Src == b.Src', '\treturn a.Oif == b.Oif && a.Src == b.Src')],
    'rpRestoreOverwrites': [('agent/clientroute/sysctl.go', '\tif cur, err := read(c.path()); err == nil && cur == "2" {', '\tif _, err := read(c.path()); err == nil {')],
    'rtnlNoInvert': [('agent/rtnl/rtnl.go', '\t\tif r.Invert {\n\t\t\tfl = ruleInvert\n\t\t}', '')],
    'rtnlDelTyped': [('agent/rtnl/rtnl.go', '\t\tcase typ == msgDelRoute:\n\t\t\tproto, kind, scope = 0, 0, scopeNowhere\n', '')],
    'rtnlNoPrefSrc': [('agent/rtnl/rtnl.go', '\t\t\tif r.Src.IsValid() {\n\t\t\t\tw.attr(attrPrefSrc, r.Src.AsSlice())\n\t\t\t}', '')],
    'rtnlSplitOverrun': [('agent/rtnl/rtnl.go', '\t\tif l < headerLen || l > len(b) {', '\t\tif l < headerLen {')],
}
MUTANTS.update(PARENT_ROUTES_MUTANTS)
ROUTES_MUTANTS.update(PARENT_ROUTES_MUTANTS)
PACKAGES.update({name: "agent/clientroute:Test.*" for name in PARENT_ROUTES_MUTANTS if name.startswith(("cr", "rp"))})
PACKAGES.update({name: "agent/rtnl:Test.*" for name in PARENT_ROUTES_MUTANTS if name.startswith("rtnl")})
ROUTES_MORE_MUTANTS = {
    'chooseKeepsAllowed': [('agent/nodeplan/nodeplan.go', 'table != s.table || chosen != s.chosen || joined', 'table != s.table || joined')],
    'rpSkipsOff': [('agent/clientroute/sysctl.go', '\tif err != nil || cur == "2" {', '\tif err != nil || cur != "1" {')],
    'viaOnGateway': [('filter/filter.go', '\tnode, slot, ok := v.Peers.Via(a)\n\treturn node, slot, ok, ok', '\tnode, slot, ok := v.Peers.Via(a)\n\treturn node, slot, false, ok')],
    'keepsNetworkAddrs': [('dataplane/routes.go', '\t\t\t\tc.Peers[j].Routes = without(p, ex, c.Peers[j].Routes)\n', '\t\t\t\tc.Peers[j].Routes = append(c.Peers[j].Routes, ex[:0]...)\n\t\t\t\tc.Peers[j].Routes = append(c.Peers[j].Routes, p)\n')],
    'exitWhole': [('dataplane/routes.go', '\t\t\treturn without(hi, ex, without(lo, ex, out))\n', '\t\t\treturn append(out, p)\n')],
    'explainNoAllow': [('dataplane/routes.go', '\t\tif out[i] == ChoiceNoAllow && c.allowed(t, gw, &ch.Prefix) {', '\t\tif out[i] == ChoiceNoAllow {')],
    'explainAllowAnySource': [('dataplane/routes.go', '\t\tif !t.Gateway(r) || !t.From(r, c.Self) {', '\t\tif !t.Gateway(r) {')],
    'rtnlUIDsAlways': [('agent/rtnl/rtnl.go', '\t\tif r.UIDs {', '\t\tif true {')],
    'rtnlRuleNoExcl': [('agent/rtnl/rtnl.go', 'flagAck|flagCreate|flagExcl, seq, r)', 'flagAck|flagCreate, seq, r)')],
    'blockingIgnoresRules': [('agent/clientroute/plan.go', '\tif len(o.AddRules)+len(o.DelRules) != 0 {\n\t\treturn false\n\t}\n\tfor _, r := range o.AddRoutes {', '\tfor _, r := range o.AddRoutes {')],
    'blockingIgnoresExtra': [('agent/clientroute/plan.go', '\tfor _, r := range o.DelRoutes {\n\t\tif r.Unreachable {\n\t\t\treturn false\n\t\t}\n\t}\n\treturn true\n}', '\treturn true\n}')],
}
MUTANTS.update(ROUTES_MORE_MUTANTS)
ROUTES_MUTANTS.update(ROUTES_MORE_MUTANTS)
PACKAGES.update({"chooseKeepsAllowed": "agent/nodeplan:TestLedgerGenerationFollowsChoice", "rpSkipsOff": "agent/clientroute:Test.*", "viaOnGateway": "./filter/",
                 "keepsNetworkAddrs": "fold:TestDataPlane.*", "explainNoAllow": "fold:TestDataPlane.*", "explainAllowAnySource": "fold:TestDataPlane.*",
                 "rtnlUIDsAlways": "agent/rtnl:Test.*", "rtnlRuleNoExcl": "agent/rtnl:Test.*", "blockingIgnoresRules": "agent/clientroute:Test.*", "blockingIgnoresExtra": "agent/clientroute:Test.*"})
EXIT_MUTANTS = {
    'exitAnyGateways': [('dataplane/routes.go', 'if len(choice) != 2 || choice[0].Gateway != choice[1].Gateway || !isDefault', 'if len(choice) != 2 || !isDefault')],
    'exitSameFamily': [('dataplane/routes.go', '\treturn choice[0].Prefix.Size != choice[1].Prefix.Size\n', '\treturn true\n')],
    'guardNoLoopbackOut': [('agent/clientroute/ruleset.go', '\town := network(c)\n\trule("output", ifname(nft.MetaOIFName, nft.CmpEq, "lo"), then(nft.Accept))\n', '\town := network(c)\n')],
    'guardNoInput': [('agent/clientroute/ruleset.go', '\tfor _, a := range []netip.Addr{w.V6, w.V4} {', '\tfor _, a := range []netip.Addr{w.V4} {')],
    'guardNoOutput': [('agent/clientroute/ruleset.go', '\tfor _, p := range []netip.Prefix{params.CarrierGrade, own} {\n\t\trule("output", addr(p, false, nft.CmpEq), then(nft.Drop))\n\t}\n', '')],
    'chosenAnyUID': [('agent/clientroute/ruleset.go', '\t\tfor _, p := range w.Prefixes {\n\t\t\trule("output", addr(p, false, nft.CmpEq), then(nft.Drop))', '\t\tfor _, p := range w.Prefixes[:0] {\n\t\t\trule("output", addr(p, false, nft.CmpEq), then(nft.Drop))')],
    'chosenUnderExit': [('agent/clientroute/ruleset.go', '\tif !w.Exit {\n\t\tfor _, p := range w.Prefixes {', '\tif true {\n\t\tfor _, p := range w.Prefixes {')],
    'exitNoChildBypass': [('agent/clientroute/ruleset.go', '\trule("output", uid(nft.CmpEq, c.UID), then(nft.Accept))\n\tfor _, b := range k.Virtual {', '\tfor _, b := range k.Virtual {')],
    'exitDHCPAlways': [('agent/clientroute/ruleset.go', '\tif k.DHCP {', '\tif true {')],
    'exitDHCP6AnyDst': [('agent/clientroute/ruleset.go', ', addr(dhcp6Servers, false, nft.CmpEq), then(nft.Accept))', ', then(nft.Accept))')],
    'exitNoDrop': [('agent/clientroute/ruleset.go', '\trule("output", then(nft.Drop))\n', '')],
    'exitForwardOpen': [('agent/clientroute/ruleset.go', '\trule("forward", then(nft.Drop))\n', '')],
    'exitForwardAnyReply': [('agent/clientroute/ruleset.go', '\testablished := []nft.Expr{nft.CtState(), nft.Bitwise(u32(nft.CtEstablished | nft.CtRelated)), nft.Cmp(nft.CmpNeq, u32(0))}', '\testablished := []nft.Expr{}')],
    'redirectLoopback': [('agent/clientroute/ruleset.go', 'uid(nft.CmpNeq, c.UID), addr(r.skip, false, nft.CmpNeq), addr(inner', 'uid(nft.CmpNeq, c.UID), addr(inner')],
    'redirectChild': [('agent/clientroute/ruleset.go', 'rule("redirect", uid(nft.CmpNeq, c.UID), addr(r.skip', 'rule("redirect", addr(r.skip')],
    'physicalKept': [('agent/clientroute/ruleset.go', '\tfor _, p := range k.Physical {', '\tfor _, p := range k.Physical[:0] {')],
    'removalKeepsGuard': [('agent/clientroute/ruleset.go', '\tbt := nft.NewBatch(seq)\n\treplace(bt, nft.FamilyInet, Guard, false)\n', '\tbt := nft.NewBatch(seq)\n')],
    'fromRulesMissing': [('agent/clientroute/plan.go', '\t\tfor _, a := range []netip.Addr{w.V4, w.V6} {', '\t\tfor _, a := range []netip.Addr{} {')],
    'blockingCountsFrom': [('agent/clientroute/plan.go', '\trules = slices.DeleteFunc(slices.Clone(rules), func(r rtnl.Rule) bool { return r.Src.IsValid() || r.Dst.IsValid() || r.Iif != "" })\n', '')],
    'rtnlNoRuleSrc': [('agent/rtnl/rtnl.go', '\t\tif r.Src.IsValid() {\n\t\t\tw.attr(ruleAttrSrc, r.Src.Addr().AsSlice())\n\t\t}\n', '')],
    'forwardOutsideNetwork': [('agent/dnsd/forward.go', '\treturn !slices.ContainsFunc(u.Network, func(p netip.Prefix) bool { return p.Contains(a) })', '\treturn !slices.ContainsFunc(u.Network, func(p netip.Prefix) bool { return false })')],
    'forwardNoQuestionCheck': [('agent/dnsd/forward.go', ' || !dns.SameQuestion(q, reply) {', ' || !dns.SameQuestion(q, q) {')],
    'forwardNoQRCheck': [('agent/dnsd/forward.go', ' || reply[2]&0x80 == 0 || !dns.SameQuestion(q, reply) {', ' || !dns.SameQuestion(q, reply) {')],
    'forwardKeepsID': [('agent/dnsd/forward.go', '\tout := append([]byte(nil), q...)\n\tcopy(out, id[:])\n', '\tout := append([]byte(nil), q...)\n\tcopy(id[:], out)\n')],
    'forwardKeptNames': [('dns/forward.go', '\tfor _, s := range kept {\n\t\tif q.under(s) {', '\tfor _, s := range kept[:0] {\n\t\tif q.under(s) {')],
    'upstreamWithoutExit': [('agent/run/run.go', '\tif !dataplane.IsExit(c) || slices.ContainsFunc(s, func(x dataplane.ChoiceState) bool { return x != dataplane.ChoiceInForce }) {', '\tif !dataplane.IsExit(c) {')],
    'resolverAnyAddress': [('agent/config/config.go', ' || !a.IsGlobalUnicast() && !a.IsPrivate() || params.CarrierGrade.Contains(a) {', ' || params.CarrierGrade.Contains(a) {')],
}
MUTANTS.update(EXIT_MUTANTS)
PACKAGES.update({name: "./dataplane/" for name in ("exitAnyGateways", "exitSameFamily")})
PACKAGES["exitWhole"] = "./dataplane/"
MUTANTS["exitWholeLive"] = MUTANTS["exitWhole"]
PACKAGES["exitWholeLive"] = "agent/tunnel:TestExitCannot.*"
EXIT_REACH_MUTANTS = {
    'exitWholeReach': MUTANTS["exitWhole"],
    'exitDropsLowerHalf': [('dataplane/routes.go', '\t\t\treturn without(hi, ex, without(lo, ex, out))\n', '\t\t\treturn without(hi, ex, out)\n')],
    'exitCutsAroundNetwork': [('dataplane/routes.go', '\tp := op.Prefix{Size: 16, Bits: 48}\n', '\tp := op.Prefix{Size: 16, Bits: 46}\n')],
    'tunnelReinstallsEqual': [('agent/tunnel/tunnel.go', '\t\t\tif !same(&old[i], &cur[j]) {\n', '\t\t\tif true {\n')],
    'tunnelRoutesIgnoredExit': MUTANTS["tunnelRoutesIgnored"],
}
MUTANTS.update(EXIT_REACH_MUTANTS)
PACKAGES.update({name: "agent/tunnel:TestTheExitCarries.*" for name in ("exitWholeReach", "exitDropsLowerHalf", "exitCutsAroundNetwork")})
PACKAGES.update({name: "agent/tunnel:TestAnEqualExitPlan.*" for name in ("tunnelReinstallsEqual", "tunnelRoutesIgnoredExit")})
PACKAGES.update({name: "agent/clientroute:Test.*" for name in EXIT_MUTANTS if name.startswith(("guard", "chosen", "exitNo", "exitDHCP", "exitForward", "redirect", "physical", "removal", "fromRules", "blocking"))})
PACKAGES.update({"rtnlNoRuleSrc": "agent/rtnl:Test.*", "upstreamWithoutExit": "agent/run:TestExitUpstream", "resolverAnyAddress": "agent/config:Test.*",
                 "forwardKeptNames": "./dns/"})
PACKAGES.update({name: "agent/dnsd:Test.*" for name in ("forwardAnySource", "forwardOutsideNetwork", "forwardNoQuestionCheck", "forwardNoQRCheck", "forwardKeepsID")})
EXIT_MORE_MUTANTS = {
    'guardChildLate': [('agent/clientroute/ruleset.go', '\trule("output", ifname(nft.MetaOIFName, nft.CmpEq, c.Interface), then(nft.Accept))\n\trule("output", uid(nft.CmpEq, c.UID), then(nft.Accept))\n\tif dhcp {', '\trule("output", ifname(nft.MetaOIFName, nft.CmpEq, c.Interface), then(nft.Accept))\n\tif dhcp {')],
    'guardInputNoPinned': [('agent/clientroute/ruleset.go', '\tfor _, a := range []netip.Addr{w.V6, w.V4} {', '\tfor _, a := range []netip.Addr{w.V6} {')],
    'exitNoVirtualOut': [('agent/clientroute/ruleset.go', '\tfor _, b := range k.Virtual {\n\t\tfor _, p := range b.Local {', '\tfor _, b := range k.Virtual[:0] {\n\t\tfor _, p := range b.Local {')],
    'exitNoVirtualForward': [('agent/clientroute/ruleset.go', '\tfor _, b := range k.Virtual {\n\t\trule("forward"', '\tfor _, b := range k.Virtual[:0] {\n\t\trule("forward"')],
    'redirectIntoNetwork': [('agent/clientroute/ruleset.go', '\t\tinner := params.CarrierGrade\n\t\tif r.to.Is6() {\n\t\t\tinner = network(c)\n\t\t}\n', '\t\tinner := r.skip\n')],
    'bridgeWithoutExit': [('agent/clientroute/ruleset.go', '\tif w.Exit {\n\t\treplace(bt, nft.FamilyBridge, Exit, true)', '\treplace(bt, nft.FamilyBridge, Exit, w.Exit)\n\tif w.Exit {\n\t\treplace(bt, nft.FamilyBridge, Exit, true)')],
    'iifRuleMissing': [('agent/clientroute/plan.go', '\t\tfor _, v6 := range []bool{false, true} {\n\t\t\tout = append(out, rtnl.Rule{V6: v6, Iif: c.Interface', '\t\tfor _, v6 := range []bool{}[:0] {\n\t\t\tout = append(out, rtnl.Rule{V6: v6, Iif: c.Interface')],
    'localRulesMissing': [('agent/clientroute/plan.go', '\t\tfor _, p := range w.Local {', '\t\tfor _, p := range w.Local[:0] {')],
    'rtnlNoRuleDst': [('agent/rtnl/rtnl.go', '\t\tif r.Dst.IsValid() {\n\t\t\tw.attr(ruleAttrDst, r.Dst.Addr().AsSlice())\n\t\t}\n', '')],
    'rtnlNoRuleIif': [('agent/rtnl/rtnl.go', '\t\tif r.Iif != "" {\n\t\t\tw.attr(ruleAttrIifName, append([]byte(r.Iif), 0))\n\t\t}\n', '')],
    'resolvedExitNoDomain': [('agent/resolver/resolved.go', '\t\tif r.exit {\n\t\t\tdomains.pad(8)', '\t\tif false {\n\t\t\tdomains.pad(8)')],
    'resolvedExitNoRoute': [('agent/resolver/resolved.go', '\troute.bool(r.exit)', '\troute.bool(false)')],
    'forwardRebinds': [('agent/dnsd/forward.go', '\t\tif dns.Unsafe(reply, u.inside) || !current() {', '\t\tif !current() {')],
    'forwardNoCancel': [('agent/dnsd/forward.go', '\tstop := context.AfterFunc(ctx, func() { c.Close() })\n\tdefer stop()\n', '')],
    'tickRelative': [('agent/privsep/privsep.go', '\t\tif periodic {\n\t\t\tc.SetReadDeadline(next)', '\t\tif periodic {\n\t\t\tnext = time.Now().Add(p.ops.Every)\n\t\t\tc.SetReadDeadline(next)')],
    'upstreamHalfExit': [('agent/run/run.go', 'slices.ContainsFunc(s, func(x dataplane.ChoiceState) bool { return x != dataplane.ChoiceInForce })', 's[0] != dataplane.ChoiceInForce')],
    'addressesSkipCNAME': [('dns/forward.go', '\t\tcase l&0xc0 == 0xc0:\n\t\t\treturn i + 2, i+2 <= len(b)', '\t\tcase l&0xc0 == 0xc0:\n\t\t\treturn i + 1, i+2 <= len(b)')],
}
MUTANTS.update(EXIT_MORE_MUTANTS)
EXIT_MUTANTS.update(EXIT_MORE_MUTANTS)
PACKAGES.update({name: "agent/clientroute:Test.*" for name in ("guardChildLate", "guardInputNoPinned", "exitNoVirtualOut", "exitNoVirtualForward", "redirectIntoNetwork", "bridgeWithoutExit", "iifRuleMissing", "localRulesMissing")})
PACKAGES.update({"rtnlNoRuleDst": "agent/rtnl:Test.*", "rtnlNoRuleIif": "agent/rtnl:Test.*", "resolvedExitNoDomain": "agent/resolver:Test.*", "resolvedExitNoRoute": "agent/resolver:Test.*",
                 "forwardRebinds": "agent/dnsd:Test.*", "forwardNoCancel": "agent/dnsd:Test.*", "tickRelative": "agent/privsep:Test.*", "upstreamHalfExit": "agent/run:TestExitUpstream", "addressesSkipCNAME": "./dns/"})
EXIT_GUARD_DNS_MUTANTS = {
    'guardSpoof6': [('agent/clientroute/ruleset.go', '\trule("arriving", addr(own, true, nft.CmpEq), then(nft.Drop))\n', '')],
    'guardSpoof4': [('agent/clientroute/ruleset.go', '\trule("arriving", addr(params.CarrierGrade, true, nft.CmpEq), []nft.Expr{nft.CtState(), nft.Bitwise(u32(nft.CtEstablished | nft.CtRelated)), nft.Cmp(nft.CmpEq, u32(0))}, then(nft.Drop))\n', '')],
    'guardNoForward': [('agent/clientroute/ruleset.go', '\t\trule("forward", addr(p, false, nft.CmpEq), then(nft.Drop))\n', '\t\t_ = p\n')],
    'localAnyPrefix': [('agent/clientroute/ruleset.go', '\t\tif q.Contains(p.Addr()) && p.Bits() >= q.Bits() {', '\t\tif q.Bits() >= 0 {')],
    'localWide': [('agent/clientroute/ruleset.go', 'if p.Addr().Is4() && p.Bits() < 8 || p.Addr().Is6() && p.Bits() < 48 || p.Overlaps(params.CarrierGrade)', 'if p.Overlaps(params.CarrierGrade)')],
    'exitAnyBridgeDst': [('agent/clientroute/ruleset.go', 'rule("output", ifname(nft.MetaOIFName, nft.CmpEq, b.Name), addr(p, false, nft.CmpEq), then(nft.Accept))', 'rule("output", ifname(nft.MetaOIFName, nft.CmpEq, b.Name), then(nft.Accept))\n\t\t\t_ = p')],
    'guardOnlyUnpinned': [('agent/clientroute/ruleset.go', '\tguard(bt, c, &Want{V4: pinned.V4, V6: pinned.V6}, nil, dhcp)', '\tguard(bt, c, &Want{}, nil, dhcp)')],
    'unsafeCNAME': [('dns/forward.go', '\t\t\tif !ok || keptName(name) {\n\t\t\t\treturn true\n\t\t\t}', '\t\t\tif !ok && keptName(name) {\n\t\t\t\treturn true\n\t\t\t}')],
    'unsafeHints': [('dns/forward.go', '\t\t\tif bad, ok := hints(reply[i:i+n], inside); bad || !ok {', '\t\t\tif bad, ok := hints(reply[i:i+n], inside); bad && !ok {')],
    'unsafeOpen': [('dns/forward.go', '\t\tif i, ok = skipName(reply, i); !ok || i+10 > len(reply) {\n\t\t\treturn true\n\t\t}', '\t\tif i, ok = skipName(reply, i); !ok || i+10 > len(reply) {\n\t\t\treturn false\n\t\t}')],
    'resolvedStaleDot': [('agent/resolver/resolved.go', '\treturn err == nil && dot == r.exit, err', '\treturn err == nil && (dot || !r.exit), err')],
}
EXIT_GUARD_DNS_MUTANTS.update({
    'guardArrivingWholeNet': [('agent/clientroute/ruleset.go', '\trule("arriving", addr(own, true, nft.CmpEq), then(nft.Drop))\n', '\trule("arriving", addr(own, true, nft.CmpEq), then(nft.Drop))\n\trule("arriving", addr(own, false, nft.CmpEq), then(nft.Drop))\n')],
    'guardAfterNat': [('agent/clientroute/ruleset.go', '\tguardPriority  = -150', '\tguardPriority  = 0')],
    'unsafeTargets': [('dns/forward.go', '\t\tcase typeCNAME, typeDNAME, typeNS, typeMX, typeSRV:', '\t\tcase typeCNAME, typeDNAME:')],
    'unsafeSRVOffset': [('dns/forward.go', '\t\t\tcase typeSRV:\n\t\t\t\tskip = 6', '\t\t\tcase typeSRV:\n\t\t\t\tskip = 2')],
})
MUTANTS.update(EXIT_GUARD_DNS_MUTANTS)
PACKAGES.update({"guardArrivingWholeNet": "agent/clientroute:Test.*", "guardAfterNat": "agent/clientroute:Test.*", "unsafeTargets": "./dns/", "unsafeSRVOffset": "./dns/"})
EXIT_MUTANTS.update(EXIT_GUARD_DNS_MUTANTS)
PACKAGES.update({name: "agent/clientroute:Test.*" for name in EXIT_GUARD_DNS_MUTANTS if not name.startswith(("unsafe", "resolved"))})
PACKAGES.update({"unsafeCNAME": "./dns/", "unsafeHints": "./dns/", "unsafeOpen": "./dns/", "resolvedStaleDot": "agent/resolver:Test.*"})
PACKAGES.update({name: "fold:TestDataPlane.*" for name in ("routeWithoutChoice", "routeNotIntersected", "buildOverlapAllowed", "routeAnyNode", "routeDuplicates")})


MAC_MUTANTS = {
    'pfTunState': [('agent/pf/ruleset.go', 'line("pass out quick on %s all no state", r.Tun)', 'line("pass out quick on %s all keep state", r.Tun)')],
    'pfLoState': [('agent/pf/ruleset.go', 'line("pass quick on lo0 all no state")', 'line("pass quick on lo0 all")')],
    'pfOwnSourceOpen': [('agent/pf/ruleset.go', '\t\tline("block drop out quick on ! %s from %s to any", r.Tun, a)\n', '\t\t_ = a\n')],
    'pfForwardedDNS': [('agent/pf/ruleset.go', '\t\tline("block drop out quick proto { udp tcp } from any to any port 53 user unknown")\n', '')],
    'pfDNSAfterTunnel': [('agent/pf/ruleset.go', '\tif v4 {\n\t\tline("pass out quick on ! lo0 route-to', '\tline("pass out quick on %s all no state", r.Tun)\n\tif v4 {\n\t\tline("pass out quick on ! lo0 route-to')],
    'pfNegatedList': [('agent/pf/ruleset.go', 'to ! <writ-nodns4> port 53', 'to ! { 127.0.0.0/8 100.64.0.0/10 } port 53')],
    'pfResolversRedirected': [('agent/pf/ruleset.go', 'append([]netip.Prefix{loopback4, params.CarrierGrade}, r.resolvers(false)...)', '[]netip.Prefix{loopback4, params.CarrierGrade}')],
    'pfLinkLocalRedirected': [('agent/pf/ruleset.go', 'netip.MustParsePrefix("::1/128"), linkLocal6, r.Network}', 'netip.MustParsePrefix("::1/128"), r.Network}')],
    'pfChildAnywhereInGuard': [('agent/pf/ruleset.go', 'line("pass out quick proto udp from any to %s user %d keep state", list(closed), r.Child)', 'line("pass out quick proto udp from any to any user %d keep state", r.Child)')],
    'pfDHCPAnyUser': [('agent/pf/ruleset.go', 'port 68 to any port 67 user root keep state', 'port 68 to any port 67 keep state')],
    'pfNoKillSwitch': [('agent/pf/ruleset.go', '\tline("block drop out quick all")\n', '')],
    'pfIcmpToOwn': [('agent/pf/ruleset.go', '\t\tto = "! " + r.V4.String()\n', '')],
    'pfV4WithoutAddress': [('agent/pf/ruleset.go', 'v4, v6 := r.Exit && r.V4.IsValid(), r.Exit && r.V6.IsValid()', 'v4, v6 := r.Exit, r.Exit && r.V6.IsValid()')],
    'pfChosenUnderExit': [('agent/pf/ruleset.go', '\t\tclosed = closed[:2]\n', '')],
    'pfInboundOwn': [('agent/pf/ruleset.go', '\tif gw == nil && len(own) > 0 {\n\t\tline("block drop in quick on ! %s from any to %s", r.Tun, list(own))\n', '\tif gw == nil && len(own) > 0 {\n')],
    'pfHookAnyOrder': [('agent/pf/parse.go', '\t\treturn l == "anchor "+hook\n\t}\n\treturn false\n}', '\t\tif l == "anchor "+hook {\n\t\t\treturn true\n\t\t}\n\t}\n\treturn false\n}')],
    'pfHookNoRdr': [('agent/pf/parse.go', '\t\tif strings.TrimSpace(sc.Text()) == "rdr-anchor "+hook {\n\t\t\treturn true', '\t\tif true {\n\t\t\treturn true')],
    'rtsockOursUnmarked': [('agent/rtsock/rtsock.go', '\t\tif r.Ours && !r.Scoped && r.Index == index {', '\t\tif !r.Gateway && !r.Scoped && r.Index == index {')],
    'rtsockPrimaryScoped': [('agent/rtsock/rtsock.go', '\t\tif r.Prefix.Bits() == 0 && r.Prefix.Addr().Is6() == v6 && r.Gateway && !r.Scoped && r.Index > 0 {', '\t\tif r.Prefix.Bits() == 0 && r.Prefix.Addr().Is6() == v6 && r.Gateway && r.Index > 0 {')],
    'rtsockUnmarkedAdd': [('agent/rtsock/rtsock_darwin.go', 'Flags: unix.RTF_UP | unix.RTF_STATIC | unix.RTF_PROTO1, Index', 'Flags: unix.RTF_UP | unix.RTF_STATIC, Index')],
    'routesBeforeChild': [('agent/clientroute/apply_darwin.go', '\tcase !w.Bound:\n\t\treturn nil\n', '')],
    'tokenKeptWhenOff': [('agent/clientroute/apply_darwin.go', '\treturn enabled && saved && pf.Referenced(refs, token)', '\treturn saved && pf.Referenced(refs, token)')],
    'flushWhenOff': [('agent/clientroute/apply_darwin.go', '\treturn st.Enabled && st.Hooked(true) && pf.Killing(loaded)', '\treturn pf.Killing(loaded)')],
    'reportBeforeRebind': [('agent/run/bound.go', '\tif err := s.b.Rebind(); err != nil {\n\t\treturn err\n\t}', '\ts.b.Rebind()')],
    'reportUnready': [('agent/run/bound.go', '\tif ifc.Index(false) == 0 || ifc.Index(true) == 0 || s.report == nil {', '\tif s.report == nil {')],
    'forwardAnySource': [('agent/dnsd/forward.go', '\tif u.Local != nil && !u.Local(a) {', '\tif false && u.Local != nil && !u.Local(a) {')],
    'netwatchAnyRoute': [('agent/netwatch/netwatch_darwin.go', '\tif !unspecified(m.Addrs[unix.RTAX_DST]) {\n\t\treturn false\n\t}\n', '')],
    'boundFamilySwap': [('agent/bound/bound.go', '\tv6 := strings.HasSuffix(network, "6")', '\tv6 := !strings.HasSuffix(network, "6")')],
    'childTrustedAtStart': [('agent/privsep/privsep.go', '\tif p.ops.Child != nil {\n\t\tp.ops.Child()\n\t}\n', '')],
}
MAC_MUTANTS.update({
    'crashKillDropped': [('agent/clientroute/apply_darwin.go', 'Link: pinned.Link, Exit: pf.Killing(loaded)}', 'Link: pinned.Link}')],
    'conflictIgnored': [('agent/clientroute/apply_darwin.go', '\t\treturn fmt.Errorf("%w: %s", ErrConflict, p)', '\t\t_ = fmt.Sprint(p)\n\t\treturn nil')],
    'bridgePhysical': [('agent/clientroute/apply_darwin.go', '\t\tif !strings.HasPrefix(f[1], "vmenet") {\n\t\t\treturn false\n\t\t}\n', '')],
    'v4HalvesAlways': [('agent/clientroute/apply_darwin.go', '\tcase w.Exit && w.V4.IsValid():', '\tcase w.Exit:')],
    'dialerKeepsOld': [('agent/bound/dialer.go', '\tfor _, t := range live {\n\t\tt.Conn.Close()\n\t}\n', '\t_ = live\n')],
    'endpointFresh': [('agent/bound/bind_darwin.go', '\t\tif e.AddrPort == a {\n\t\t\treturn e\n\t\t}', '\t\t_ = e')],
    'tokenAnyField': [('agent/pf/parse.go', '\t\tfor _, x := range f[1:] {', '\t\tfor _, x := range f {')],
    'rebindSkipsReport': [('agent/run/bound.go', '\treturn s.report(true, s.epoch)\n}', '\treturn nil\n}')],
    'rebindEveryTime': [('agent/run/bound.go', '\tif s.done != nil && *s.done == now {\n\t\treturn nil\n\t}\n', '')],
})
MAC_MUTANTS.update({
    'epochIgnored': [('cmd/writ-agent/routes_parent.go', '\treturn r.want.Bound != on && (!on || epoch == r.epoch)', '\treturn r.want.Bound != on')],
    'readNoConfirm': [('agent/run/bound.go', '\tif s.done == nil {\n\t\treturn nil\n\t}\n\treturn s.apply()\n}', '\treturn nil\n}')],
    'readConfirmsChanged': [('agent/run/bound.go', '\tif changed || s.pending != nil {', '\tif false {')],
    'watchEpochLate': [('agent/routes/watch.go', '\tepoch := byte(w.epoch.Load())\n\tc, err := Read(w.path, w.owner, w.network, w.max)', '\tc, err := Read(w.path, w.owner, w.network, w.max)\n\tepoch := byte(w.epoch.Load() + 1)')],
    'settledAlwaysV4': [('agent/clientroute/apply_darwin.go', '\tif strings.Contains(loaded, "<writ-nodns4>") {', '\tif true {')],
    'startAnyHook': [('cmd/writ-agent/routes_parent.go', '\t\tif !only(e, target) {\n\t\t\treturn false\n\t\t}', '\t\tif errors.Is(e, target) {\n\t\t\treturn true\n\t\t}')],
    'dialAfterReset': [('agent/bound/dialer.go', '\tif gen != d.gen {', '\tif gen != d.gen && false {')],
})
MAC_MUTANTS.update({
    'unbindBeforeAnswer': [('agent/run/bound.go', '\t\tif s.report != nil {\n\t\t\tif err := s.report(false, s.epoch); err != nil {\n\t\t\t\treturn err\n\t\t\t}\n\t\t}\n\t\tifc.Set(0, 0)\n\t\treturn s.rebind(boundAs{})', '\t\tifc.Set(0, 0)\n\t\tif err := s.rebind(boundAs{}); err != nil {\n\t\t\treturn err\n\t\t}\n\t\tif s.report != nil {\n\t\t\treturn s.report(false, s.epoch)\n\t\t}\n\t\treturn nil')],
    'unboundNeedsEpoch': [('cmd/writ-agent/routes_parent.go', '\treturn r.want.Bound != on && (!on || epoch == r.epoch)', '\treturn r.want.Bound != on && epoch == r.epoch')],
    'pendingAdoptedEarly': [('agent/run/bound.go', '\tif changed || s.pending != nil {\n\t\ts.pending = &epoch\n\t\treturn nil\n\t}\n\ts.epoch = epoch', '\ts.epoch = epoch\n\tif changed {\n\t\treturn nil\n\t}')],
})
MAC_MUTANTS['refreshSkipsRefusedOff'] = [('agent/run/bound.go', '\tif !s.on && s.done != nil && *s.done == (boundAs{}) {', '\tif !s.on && (s.done == nil || *s.done == boundAs{}) {')]
PACKAGES["refreshSkipsRefusedOff"] = "agent/run:TestBound.*"
PACKAGES.update({"unbindBeforeAnswer": "agent/run:TestBound.*", "unboundNeedsEpoch": "cmd/writ-agent:TestParent.*", "pendingAdoptedEarly": "agent/run:TestBound.*"})
MAC_MUTANTS.update({
    'scopedAlways': [('agent/clientroute/apply_darwin.go', '\tif len(routes) == 0 {\n\t\treturn nil\n\t}\n\treturn rtsock.WantScoped(have)', '\treturn rtsock.WantScoped(have)')],
    'scopedFromScoped': [('agent/rtsock/rtsock.go', 'r.Prefix.Addr().Is6() == v6 && r.Gateway && !r.Scoped && r.Index > 0 && r.Via.IsValid() {', 'r.Prefix.Addr().Is6() == v6 && r.Gateway && r.Index > 0 && r.Via.IsValid() {')],
    'scopedNoZone': [('agent/rtsock/rtsock.go', 'Via: r.Via, Zone: r.Zone})\n\t\t\t\tbreak', 'Via: r.Via})\n\t\t\t\tbreak')],
    'scopedNeverDropped': [('agent/rtsock/rtsock.go', '\tfor i := range own {\n\t\tif !slices.ContainsFunc(want, func(r Route) bool { return same(&r, &own[i]) }) {\n\t\t\tdel = append(del, own[i])\n\t\t}\n\t}', '')],
    'scopedCountedAsTunnel': [('agent/rtsock/rtsock.go', '\t\tif r.Ours && !r.Scoped && r.Index == index {', '\t\tif r.Ours && r.Index == index {')],
    'exitOnMac': [('cmd/writ-agent/routes_parent.go', '\tcase "darwin":\n\t\treturn errExitMac\n', '')],
    'oursAnyUser': [('cmd/writ-agent/instance_darwin.go', ' || p.Eproc.Ucred.Uid != 0 {', ' {')],
    'procPathOffset': [('cmd/writ-agent/instance_darwin.go', '\treturn string(args[4 : 4+end]), true', '\treturn string(args[:4+end]), true')],
})
PACKAGES.update({"scopedAlways": "agent/clientroute:Test.*", "scopedFromScoped": "agent/rtsock:Test.*", "scopedNoZone": "agent/rtsock:Test.*", "scopedNeverDropped": "agent/rtsock:Test.*",
                 "scopedCountedAsTunnel": "agent/rtsock:Test.*",
                 "exitOnMac": "cmd/writ-agent:TestExit.*", "oursAnyUser": "cmd/writ-agent:Test(Ours|ProcPath).*", "procPathOffset": "cmd/writ-agent:Test(Ours|ProcPath).*"})
MAC_MUTANTS.update({
    'displacedLate': [('agent/rtsock/rtsock.go', '\t\tif slices.ContainsFunc(add, func(a Route) bool { return a.Prefix == d.Prefix && a.Index == d.Index }) {', '\t\tif false {')],
    'zoneNotEmbedded': [('agent/rtsock/rtsock_darwin.go', '\t\tb[2], b[3] = byte(zone>>8), byte(zone)\n', '')],
    'watchTakesExit': [('agent/routes/watch.go', '\tif err == nil && w.NoExit && dataplane.IsExit(c) {', '\tif false && w.NoExit && dataplane.IsExit(c) {')],
})
PACKAGES.update({"displacedLate": "agent/rtsock:Test.*", "zoneNotEmbedded": "agent/rtsock:Test.*", "watchTakesExit": "agent/routes:Test.*"})
AGENT_PLATFORM_MUTANTS = {
    'startIgnoresRefused': [('cmd/writ-agent/routes_parent.go', 'errors.Is(err, errExitResolvers) || errors.Is(err, errExitMac)', 'errors.Is(err, errExitMac)')],
    'neverReannounce': [('cmd/writ-agent/routes_parent.go', '\treturn r.confirms && r.known && len(r.want.Prefixes) > 0 && !r.want.Bound', '\treturn false')],
    'rulesByPriority': [('agent/clientroute/plan.go', '\t\tif r.Table == c.Table || r.Table == mainTable && r.Proto == rulesProtocol {', '\t\tif r.Table == c.Table || r.Table == mainTable && (r.Priority == c.Priority-2 || r.Priority == c.Priority-3) {')],
    'ruleProtoDropped': [('agent/rtnl/rtnl.go', '\t\tif r.Proto != 0 {\n\t\t\tw.attr(ruleAttrProtocol, []byte{r.Proto})\n\t\t}\n', '')],
    'portlessVirtual': [('agent/clientroute/plan.go', 'func Virtual(physicalPort, anyPort bool) bool { return anyPort && !physicalPort }', 'func Virtual(physicalPort, anyPort bool) bool { return !physicalPort }')],
    'guardNoDHCP': [('agent/clientroute/ruleset.go', '\tif dhcp {\n\t\trule("output", fam(false), l4(protoUDP), port(0, 68), port(2, 67), then(nft.Accept))\n\t}\n', '')],
    'nudgeIgnored': [('agent/privsep/privsep.go', '\t\tif p.nudged.Swap(false) && p.ops.Tick != nil {', '\t\tif p.nudged.Swap(false) && false {')],
    'kernelTimeoutUnchecked': [('agent/config/config.go', ', c.Routes.Kernel >= c.Privsep.Timeout, !pos(c.Routes.Settle),', ', !pos(c.Routes.Settle),')],
    'hookedNeedsRdr': [('agent/pf/pfctl_darwin.go', 'func (s Status) Hooked(exit bool) bool { return s.Filter && (!exit || s.Rdr) }', 'func (s Status) Hooked(exit bool) bool { return s.Filter && s.Rdr }')],
    'settledAnyTunnel': [('agent/clientroute/apply_darwin.go', '\t\tif i < 0 || index >= 0 && have[i].Index != index {', '\t\tif i < 0 {')],
    'zoneStrict': [('agent/rtsock/rtsock.go', '(a.Zone == b.Zone || a.Zone == 0 || b.Zone == 0)', 'a.Zone == b.Zone')],
    'handoverNever': [('agent/rtsock/rtsock.go', '\t\tif p, ok := Primary(have, d.Prefix.Addr().Is6()); ok && p != d.Index {', '\t\tif p, ok := Primary(have, d.Prefix.Addr().Is6()); ok && p != d.Index && false {')],
    'endpointOneWay': [('agent/bound/bind_darwin.go', '\tfor i := range s.slot {\n\t\te := s.slot[i].Load()', '\tfor i := range s.slot[:1] {\n\t\te := s.slot[i].Load()')],
}
AGENT_PLATFORM_MUTANTS.update({
    'reloadAnnouncesFailure': [('cmd/writ-agent/routes_parent.go', '\t\tr.want, r.known = prev, known\n\t\tif err := r.apply(); err != nil {\n\t\t\tfmt.Fprintln(os.Stderr, "writ-agent: routes:", err)\n\t\t}\n\t\treturn\n', '\t\t_, _ = prev, known\n')],
    'startSkipsVerify': [('cmd/writ-agent/routes_parent.go', '\t\treturn r.verify(&r.cfg, &r.want)', '\t\treturn nil')],
})
PACKAGES.update({"reloadAnnouncesFailure": "cmd/writ-agent:Test.*", "startSkipsVerify": "cmd/writ-agent:Test.*"})
AGENT_PLATFORM_MUTANTS['settleSkipped'] = [('cmd/writ-agent/serve.go', '\t\t\tt.Reset(settle)', '\t\t\tthen()')]
PACKAGES["settleSkipped"] = "cmd/writ-agent:TestNudge.*"
MUTANTS.update(AGENT_PLATFORM_MUTANTS)
PACKAGES.update({"startIgnoresRefused": "cmd/writ-agent:TestParent.*", "neverReannounce": "cmd/writ-agent:TestParent.*", "rulesByPriority": "agent/clientroute:Test.*",
                 "ruleProtoDropped": "agent/rtnl:Test.*", "portlessVirtual": "agent/clientroute:Test.*", "guardNoDHCP": "agent/clientroute:Test.*", "nudgeIgnored": "agent/privsep:Test.*",
                 "kernelTimeoutUnchecked": "agent/config:Test.*", "hookedNeedsRdr": "agent/clientroute:Test.*", "settledAnyTunnel": "agent/clientroute:Test.*", "zoneStrict": "agent/rtsock:Test.*",
                 "handoverNever": "agent/rtsock:Test.*", "endpointOneWay": "agent/bound:Test.*"})
MAC_MUTANTS.update({
    'dnsLoopbackNotWired': [('cmd/writ-agent/serve.go', '\t\tops.Loopback, port = lo.Addr(), lo.Port()\n', '\t\t_ = lo\n')],
    'dnsLoopbackPortIgnored': [('cmd/writ-agent/serve.go', 'newIntegrator(&cfg.DNS, ifname, label, port)', 'newIntegrator(&cfg.DNS, ifname, label, cfg.DNS.Port)')],
    'staleResolverKept': [('cmd/writ-agent/resolver_darwin.go', '\tif err == nil {\n\t\terr = f.Close()\n\t}\n', '')],
})
PACKAGES.update({"dnsLoopbackNotWired": "cmd/writ-agent:TestDNSOnLoopback", "dnsLoopbackPortIgnored": "cmd/writ-agent:TestDNSOnLoopback", "staleResolverKept": "cmd/writ-agent:TestDNSOnLoopback"})
MUTANTS.update({
    'dnsLoopbackIgnored': [('agent/privsep/privsep.go', '\tif p.ops.Loopback.IsValid() {\n\t\ttargets', '\tif false {\n\t\ttargets')],
    'dnsLoopbackAnyAddress': [('agent/privsep/privsep.go', '\tif ops.Loopback.IsValid() && (ops.Loopback.Is4In6() || !ops.Loopback.IsLoopback()) {\n\t\treturn nil, ErrOps\n\t}\n', '')],
    'dnsLoopbackMapped': [('agent/privsep/privsep.go', '(ops.Loopback.Is4In6() || !ops.Loopback.IsLoopback())', '(!ops.Loopback.IsLoopback())')],
    'dnsLoopbackOpenPort': [('agent/config/config.go', ' || a.Port() == 0 || a.Port() >= 1024 {', ' || a.Port() == 0 {')],
    'dnsLoopbackNotLoopback': [('agent/config/config.go', ' || !a.Addr().IsLoopback() || a.Port() == 0', ' || a.Port() == 0')],
    'dnsLoopbackConfigMapped': [('agent/config/config.go', ' || a.Addr().Is4In6() || !a.Addr().IsLoopback()', ' || !a.Addr().IsLoopback()')],
    'dnsLoopbackUnchecked': [('agent/config/config.go', '\tif _, err := c.DNS.LoopbackAddr(); err != nil {\n\t\treturn err\n\t}\n', '')],
})
PACKAGES.update({"dnsLoopbackIgnored": "agent/privsep:TestDNSOnLoopback", "dnsLoopbackAnyAddress": "agent/privsep:TestNewParentRefuses", "dnsLoopbackMapped": "agent/privsep:TestNewParentRefuses",
                 "dnsLoopbackOpenPort": "agent/config:TestLoadRefuses", "dnsLoopbackNotLoopback": "agent/config:TestLoadRefuses", "dnsLoopbackConfigMapped": "agent/config:TestLoadRefuses",
                 "dnsLoopbackUnchecked": "agent/config:TestLoadRefuses"})
MUTANTS.update(MAC_MUTANTS)
PACKAGES.update({"epochIgnored": "cmd/writ-agent:TestParent.*", "startAnyHook": "cmd/writ-agent:TestStart.*", "readNoConfirm": "agent/run:TestBound.*",
                 "readConfirmsChanged": "agent/run:TestBound.*", "watchEpochLate": "agent/routes:Test.*", "settledAlwaysV4": "agent/clientroute:Test.*", "dialAfterReset": "agent/bound:Test.*"})
PACKAGES.update({name: "agent/pf:Test.*" for name in MAC_MUTANTS if name.startswith("pf")})
PACKAGES.update({name: "agent/rtsock:Test.*" for name in MAC_MUTANTS if name.startswith("rtsock")})
PACKAGES.update({name: "agent/clientroute:Test.*" for name in ("routesBeforeChild", "tokenKeptWhenOff", "flushWhenOff", "crashKillDropped", "bridgePhysical", "v4HalvesAlways")})
PACKAGES.update({"dialerKeepsOld": "agent/bound:Test.*", "endpointFresh": "agent/bound:Test.*", "tokenAnyField": "agent/pf:Test.*", "rebindSkipsReport": "agent/run:TestBound.*", "rebindEveryTime": "agent/run:TestBound.*", "conflictIgnored": "agent/clientroute:Test.*"})
PACKAGES.update({"reportBeforeRebind": "agent/run:TestBound.*", "reportUnready": "agent/run:TestBound.*", "forwardAnySource": "agent/dnsd:Test.*",
                 "netwatchAnyRoute": "agent/netwatch:Test.*", "boundFamilySwap": "agent/bound:Test.*", "childTrustedAtStart": "agent/privsep:Test.*"})

BRIDGE_REPLY_MUTANTS = {
    'bridgeReplyAnyDirection': [('agent/clientroute/ruleset.go', '[]nft.Expr{nft.CtDirection(), nft.Cmp(nft.CmpEq, []byte{ctReply}), nft.CtOriginalDst', '[]nft.Expr{nft.CtOriginalDst')],
    'bridgeReplyAnySource': [('agent/clientroute/ruleset.go', 'ifname(nft.MetaIIFName, nft.CmpEq, b.Name), addr(p, true, nft.CmpEq), addr(netip.PrefixFrom(a, a.BitLen()), false, nft.CmpEq)', 'ifname(nft.MetaIIFName, nft.CmpEq, b.Name), addr(netip.PrefixFrom(a, a.BitLen()), false, nft.CmpEq)')],
    'bridgeReplyWithoutExit': [('agent/clientroute/ruleset.go', '\tif w.Exit {\n\t\treplies(rule, w, bridges)\n\t}\n', '\treplies(rule, w, bridges)\n')],
    'bridgeReplyAnyConnection': [('agent/clientroute/ruleset.go', ', nft.CtOriginalDst(p.Addr().Is6()), nft.Bitwise(mask(p)), nft.Cmp(nft.CmpEq, p.Masked().Addr().AsSlice())}', '}')],
    'ctOriginalAsReply': [('agent/nft/expr.go', '\t\tbt.attr(attrCtDir, []byte{ctOriginal})', '\t\tbt.attr(attrCtDir, []byte{1})')],
    'ctDst6AsDst4': [('agent/nft/expr.go', '\tif v6 {\n\t\tkey = ctKeyDst6\n\t}', '')],
    'ctDirectionAsState': [('agent/nft/expr.go', 'func CtDirection() Expr { return ct(ctKeyDir) }', 'func CtDirection() Expr { return ct(ctKeyState) }')],
}
MUTANTS.update(BRIDGE_REPLY_MUTANTS)
MUTANTS['tunnelRouteWaitsForPin'] = [('agent/clientroute/plan.go', '\t\tif w.Link != 0 {\n', '\t\tif w.Link != 0 && src.IsValid() {\n')]
PACKAGES['tunnelRouteWaitsForPin'] = 'agent/clientroute:Test.*'
PACKAGES.update({name: "agent/clientroute:Test.*" for name in BRIDGE_REPLY_MUTANTS})

SPARSE_MUTANTS = {
    'replicaSkipsTable': [('fold/chain.go', '\tif old := c.table.Load(); old != nil && c.head == c.built && c.at < old.ValidUntil() {', '\tif old := c.table.Load(); old != nil && c.head == c.built {')],
    'tickNoop': [('fold/chain.go', 'func (c *Chain) Tick(t uint64) ([32]byte, error) {\n\treturn c.Finalize(nil, t, nil)', 'func (c *Chain) Tick(t uint64) ([32]byte, error) {\n\treturn c.head, nil')],
    'applyAtAnyHeight': [('ledger/ledger.go', '\tif height <= l.height {\n\t\treturn ErrHeight\n\t}\n\tif t < l.time {\n\t\treturn fold.ErrTime\n\t}\n\th, err := l.apply(height', '\tif t < l.time {\n\t\treturn fold.ErrTime\n\t}\n\th, err := l.apply(height')],
    'tickAnyHeight': [('ledger/ledger.go', '\tif height <= l.height {\n\t\treturn ErrHeight\n\t}\n\tif t < l.time {\n\t\treturn fold.ErrTime\n\t}\n\th, err := l.chain.Tick(t)', '\tif t < l.time {\n\t\treturn fold.ErrTime\n\t}\n\th, err := l.chain.Tick(t)')],
    'tickBackInTime': [('ledger/ledger.go', '\tif t < l.time {\n\t\treturn fold.ErrTime\n\t}\n\th, err := l.chain.Tick(t)', '\th, err := l.chain.Tick(t)')],
    'checkpointAnyState': [('ledger/ledger.go', 't >= l.time && h == l.s.AppHash() {', 't >= l.time && h == h {')],
    'checkpointOlder': [('ledger/ledger.go', 'if err == nil && height > l.height && t >= l.time', 'if err == nil && t >= l.time')],
    'replayHeightsAnyOrder': [('ledger/ledger.go', '\tif err != nil || height <= l.height {\n\t\treturn ErrLog', '\tif err != nil {\n\t\treturn ErrLog')],
    'catchUpIndexed': [('ledger/ledger.go', '\tif caught || l.included == nil {', '\tif l.included == nil {')],
    'catchUpWritesBlocks': [('ledger/ledger.go', '\tc.log, c.caught, c.parent = catchUpFile, true, l', '\tc.caught, c.parent = true, l')],
    'parentNotFrozen': [('ledger/ledger.go', '\tif l.catching {\n\t\treturn ErrCatchUp\n\t}\n', '')],
    'catchUpOfCatchUp': [('ledger/ledger.go', '\tif err := l.writable(); err != nil || l.caught {', '\tif err := l.writable(); err != nil {')],
    'applyAtTimeBreaks': [('ledger/ledger.go', '\tif t < l.time {\n\t\treturn fold.ErrTime\n\t}\n\th, err := l.apply(height', '\th, err := l.apply(height')],
    'catchUpStaleBase': [('ledger/ledger.go', '\tif c.height != l.height || c.s.AppHash() != l.s.AppHash() {', '\tif false {')],
    'discardKeepsFrozen': [('ledger/ledger.go', '\tl.broken, l.parent.catching, l.parent = true, false, nil', '\tl.broken, l.parent = true, nil')],
    'promoteKeepsCatchUp': [('ledger/ledger.go', '\tc.broken, c.caught, c.parent = true, false, nil\n', '\tc.caught, c.parent = false, nil\n')],
    'discardRefusesBroken': [('ledger/ledger.go', '\tif !l.caught || l.parent == nil {\n\t\treturn ErrCatchUp\n\t}\n\tl.broken, l.parent.catching', '\tif !l.caught || l.parent == nil || l.broken {\n\t\treturn ErrCatchUp\n\t}\n\tl.broken, l.parent.catching')],
    'discardMissingFileFails': [('ledger/ledger.go', '\tif err := os.Remove(filepath.Join(l.dir, catchUpFile)); err != nil && !errors.Is(err, os.ErrNotExist) {\n\t\treturn err\n\t}\n\treturn nil', '\treturn os.Remove(filepath.Join(l.dir, catchUpFile))')],
    'promoteAppendsTwice': [('ledger/ledger.go', '\tif len(caught) > 0 && !bytes.HasSuffix(blocks, caught) {', '\tif len(caught) > 0 || bytes.HasSuffix(blocks, caught) {')],
    'discardTwice': [('ledger/ledger.go', '\tl.broken, l.parent.catching, l.parent = true, false, nil', '\tl.broken, l.parent.catching = true, false')],
    'anchorsAfterAlwaysKnown': [('ledger/ledger.go', '\treturn l.before, height+1 == l.block', '\treturn l.before, true')],
    'openKeepsCatchUp': [('ledger/ledger.go', '\tif err := os.Remove(filepath.Join(dir, catchUpFile)); err != nil && !errors.Is(err, os.ErrNotExist) {\n\t\treturn nil, err\n\t}\n\treturn open(dir, v, true, track, rules)', '\treturn open(dir, v, true, track, rules)')],
    'tornNeverCut': [('ledger/ledger.go', '\t\t\tif !repair || !torn(log[start:], l.height) {', '\t\t\tif true {')],
    'tornAnyFailure': [('ledger/ledger.go', '\t\t\tif !repair || !torn(log[start:], l.height) {', '\t\t\tif !repair {')],
    'tornLengthToo': [('ledger/ledger.go', '\tif _, _, _, _, _, err := decodeBlock(&d, prev); !errors.Is(err, codec.ErrShort) {', '\tif _, _, _, _, _, err := decodeBlock(&d, prev); err == nil {')],
    'tornCountKeepsLength': [('ledger/ledger.go', '\tif errors.Is(err, codec.ErrLength) {\n\t\treturn 0, codec.ErrShort\n\t}\n', '')],
    'tornNoTrim': [('ledger/ledger.go', '\tfor end > 0 && rest[end-1] == 0 {\n\t\tend--\n\t}\n', '')],
    'tornNoLaterScan': [('ledger/ledger.go', '\t\tif height, _, _, _, _, err := decodeBlock(&d, prev); err == nil && height > prev {', '\t\tif height, _, _, _, _, err := decodeBlock(&d, prev); false && err == nil && height > prev {')],
    'tornCutsAtEnd': [('ledger/ledger.go', '\t\t\tif err := truncateSync(path, int64(start)); err != nil {', '\t\t\tif err := truncateSync(path, int64(len(log))); err != nil {')],
    'tornNoReopen': [('ledger/ledger.go', '\tif err := l.replay(BlocksFile, repair); errors.Is(err, errCut) {', '\tif err := l.replay(BlocksFile, repair); false {')],
    'tornCutUnreported': [('ledger/ledger.go', '\t\tagain.cut = l.cut\n', '')],
    'anchorsAfterCurrent': [('ledger/ledger.go', '\tif height >= l.block {\n\t\treturn l.s.Control().Anchors', '\tif true {\n\t\treturn l.s.Control().Anchors')],
    'anchorsBeforeAfter': [('ledger/ledger.go', '\tbefore := slices.Clone(l.s.Control().Anchors)\n\th, err := finalize(txs, t, errs)\n\tif err != nil {\n\t\treturn h, err\n\t}\n', '\th, err := finalize(txs, t, errs)\n\tif err != nil {\n\t\treturn h, err\n\t}\n\tbefore := slices.Clone(l.s.Control().Anchors)\n')],
    'discardGoesOn': [('ledger/ledger.go', '\tl.broken, l.parent.catching, l.parent = true, false, nil', '\tl.parent.catching, l.parent = false, nil')],
}
MUTANTS.update(SPARSE_MUTANTS)
PACKAGES.update({name: "./ledger/" for name in SPARSE_MUTANTS})
PACKAGES.update({"replicaSkipsTable": "./fold/", "tickNoop": "./fold/"})

BATCH_MUTANTS = {
    'batchNoFlush': [('ledger/ledger.go', '\tserr := appendSync(filepath.Join(l.dir, l.log), l.pending)', '\tvar serr error')],
    'batchFlushOnSuccessOnly': [('ledger/ledger.go', '\tif len(l.pending) == 0 {\n\t\treturn err', '\tif len(l.pending) == 0 || err != nil {\n\t\treturn err')],
    'batchKeepsPending': [('ledger/ledger.go', '\tl.pending = l.pending[:0]\n', '')],
    'batchIgnored': [('ledger/ledger.go', '\tif l.batch {\n\t\tl.pending = appendBlock', '\tif l.batch && false {\n\t\tl.pending = appendBlock')],
    'batchBrokenIgnored': [('ledger/ledger.go', '\tif serr != nil {\n\t\tl.broken = true\n', '\tif serr != nil {\n')],
}
MUTANTS.update(BATCH_MUTANTS)
PACKAGES.update({name: "./ledger/" for name in BATCH_MUTANTS})

BLOCKS_MUTANTS = {
    'blocksIndexEmpty': [('anchor/blocks.go', '\t\tif m.NumTxs > 0 {', '\t\tif m.NumTxs >= 0 {')],
    'blocksBelowBase': [('anchor/blocks.go', '\tif from+1 < x.store.Base() {', '\tif from < x.store.Base()-2 {')],
    'blocksAhead': [('anchor/blocks.go', '\tif to > top {\n\t\treturn nil, 0, ErrAhead', '\tif to > top+1 {\n\t\treturn nil, 0, ErrAhead')],
    'blocksLastAlwaysTo': [('anchor/blocks.go', '\tif n == len(picked) && n < x.cfg.MaxBlocks {', '\tif true {')],
    'blocksIncludesFrom': [('anchor/blocks.go', 'return x.blocks[i].height > from })', 'return x.blocks[i].height >= from })')],
    'blocksTopCanonical': [('anchor/blocks.go', '\tif h == top {\n\t\tc = x.store.LoadSeenCommit(h)\n\t}\n', '')],
    'blocksNoByteLimit': [('anchor/blocks.go', '\t\tif n > 0 && len(body)+len(rec) > budget {', '\t\tif false {')],
    'blocksPruneKeeps': [('anchor/blocks.go', '\tif base := x.store.Base(); from < base-1 {', '\tif base := x.store.Base(); false && from < base-1 {')],
}
MUTANTS.update(BLOCKS_MUTANTS)
PACKAGES.update({name: "anchor:TestBlocks.*" for name in BLOCKS_MUTANTS})
PACKAGES["blocksNoByteLimit"] = "anchor:Test(Blocks.*|PageCapHoldsPastTheSizes)$"

SIZED_MUTANTS = {
    "sizerSmallTakesHeavy": [("anchor/blocks.go", "\tcase total <= z.light:\n", "\tcase false:\n")],
    "sizerNoCut": [("anchor/blocks.go", "\tcase first <= z.light:\n", "\tcase false:\n")],
    "sizerAnyFirst": [("anchor/blocks.go", "\tcase first <= z.light:\n", "\tcase true:\n")],
    "sizerCutAtFull": [("anchor/blocks.go", "\tcase first <= z.light:\n\t\treturn z.light, false, true", "\tcase first <= z.light:\n\t\treturn z.full, false, true")],
    "sizerSwapped": [("anchor/blocks.go", "sizer: sizer{heavy: heavy, light: cfg.LightBytes, full: cfg.MaxBytes}", "sizer: sizer{heavy: heavy, light: cfg.MaxBytes, full: cfg.LightBytes}")],
    "indexSizeZero": [("anchor/blocks.go", "found = append(found, sized{h, m.BlockSize})", "found = append(found, sized{h, 0})")],
    "pageLoadsPastBudget": [("anchor/blocks.go", "\t\tif n > 0 && len(body)+b.size > budget {\n\t\t\tbreak\n\t\t}\n", "")],
    "blocksHeavyReleasedEarly": [("anchor/blocks.go", "\t\t\tdefer x.sizer.heavy.Release(src)\n", "\t\t\tx.sizer.heavy.Release(src)\n")],
    "blocksHeavyKept": [("anchor/blocks.go", "\t\t\tdefer x.sizer.heavy.Release(src)\n", "")],
    "blocksBusyAnswered": [("anchor/blocks.go", "\t\tif ok {\n\t\t\tres, err = x.page(", "\t\tif ok || true {\n\t\t\tres, err = x.page(")],
    "snapshotHeavyKept": [("anchor/snapserve.go", "\t\tdefer s.sizer.heavy.Release(src)\n", "")],
    "snapshotNoCut": [("anchor/snapserve.go", "\tn = min(n, int64(budget))\n", "\t_ = budget\n")],
    "lightBytesUnchecked": [("anchor/blocks.go", "c.LightBytes < 4<<10 || c.LightBytes > c.MaxBytes || ", "")],
    "lightBytesAboveMax": [("anchor/blocks.go", " || c.LightBytes > c.MaxBytes", "")],
    "lightBytesDefault": [("anchor/blocks.go", "LightBytes: 256 << 10,", "LightBytes: 4 << 10,")],
    "snapshotHeavyReleasedEarly": [("anchor/snapserve.go", "\t\tdefer s.sizer.heavy.Release(src)\n", "\t\ts.sizer.heavy.Release(src)\n")],
    "sizerSumAsMax": [("anchor/blocks.go", "\t\tif total += b.size; total > x.sizer.light {", "\t\tif total = max(total, b.size); total > x.sizer.light {")],
    "sizerExactLightTakes": [("anchor/blocks.go", "\tcase total <= z.light:\n", "\tcase total < z.light:\n")],
    "blocksSourceIgnored": [("anchor/blocks.go", "\tsrc := limit.Source(req)\n", "\tsrc := netip.Addr{}\n")],
    "snapshotSourceIgnored": [("anchor/snapserve.go", "\tsrc := limit.Source(req)\n", "\tsrc := limit.Source(&http.Request{})\n")],
    "indexHeavyIsCalls": [("anchor/node.go", "\tindex := newBlockIndex(c.Blocks, blocks, heavy)\n", "\t_ = heavy\n\tindex := newBlockIndex(c.Blocks, blocks, calls)\n")],
    "snapsOwnSizer": [("anchor/node.go", "&snapServer{store: store, sizer: index.sizer}", "&snapServer{store: store, sizer: sizer{heavy: limit.New(1<<20, 1<<20), light: c.Blocks.MaxBytes, full: c.Blocks.MaxBytes}}")],
}
MUTANTS.update(SIZED_MUTANTS)
MUTANTS["snapshotFullUncapped"] = [("anchor/snapserve.go", "\tn = min(n, int64(budget))\n", "\tif !took {\n\t\tn = min(n, int64(budget))\n\t}\n")]
MUTANTS["heavyPerSourceDefault"] = [("anchor/blocks.go", "MaxRequests: 16, SourceRequests: 1}", "MaxRequests: 16, SourceRequests: 4}")]
PACKAGES["heavyPerSourceDefault"] = "anchor:TestBlocksConfigRequests$"
PACKAGES["snapshotFullUncapped"] = "anchor:Test(SnapshotServedInPieces|SnapshotGoneAfterPrune)$"
MUTANTS["checkerDropsPending"] = [("fold/check.go", "\tc.hold, c.tail, c.from = len(c.hend) > stale, stale, t\n", "\tc.hold, c.tail, c.from = false, stale, t\n")]
MUTANTS["checkerKeepsAtOldTime"] = [("fold/check.go", "\t\tp := max(c.hat[i], c.from)\n", "\t\tp := c.hat[i]\n")]
MUTANTS["checkerKeepsRefused"] = [("fold/check.go", "if e.Decode(tx, &lim) != nil || c.f.Apply(e, p) != nil {\n\t\t\tcontinue\n\t\t}", "if e.Decode(tx, &lim) != nil {\n\t\t\tcontinue\n\t\t}\n\t\t_ = c.f.Apply(e, p)")]
MUTANTS["mempoolTxDefault"] = [("anchor/node.go", "\tcfg.Mempool.MaxTxBytes = maxTxBytes\n", "")]
MUTANTS["proposalNotWired"] = [("anchor/node.go", "\tapp.proposal = c.proposalBytes()\n", "")]
PACKAGES["mempoolTxDefault"] = "anchor:TestProposalBelowLightBytes$"
PACKAGES["proposalNotWired"] = "anchor:TestProposalBelowLightBytes$"
MUTANTS["mempoolBelowLargest"] = [("anchor/node.go", "\tmaxTxBytes    = params.MaxOpBytes\n", "\tmaxTxBytes    = params.MaxOpBytes - 32<<10\n")]
MUTANTS["listOverMempool"] = [("params/params.go", "op.Limits{MaxList: 256, MaxPathDepth: 8}", "op.Limits{MaxList: 320, MaxPathDepth: 8}")]
PACKAGES["mempoolBelowLargest"] = "anchor:TestLargestOperationsFitTheMempool$"
PACKAGES["listOverMempool"] = "anchor:TestLargestOperationsFitTheMempool$"
MUTANTS["labelOverMempool"] = [("codec/decode.go", "const MaxLabelSize = 63\n", "const MaxLabelSize = 80\n")]
PACKAGES["labelOverMempool"] = "anchor:TestLargestOperationsFitTheMempool$"
MUTANTS["checkerCarriesForever"] = [("fold/check.go", "\t\tif i < c.tail {\n", "\t\tif i < 0 {\n")]
PACKAGES["checkerCarriesForever"] = "fold:TestChecker(CarriesThePoolOneBlock|CarriesOnlyTheNewOnce)$"
MUTANTS["proposalUncapped"] = [("anchor/app.go", "\tif a.proposal > 0 {\n\t\tlimit = min(limit, a.proposal)\n\t}\n", "")]
MUTANTS["proposalSlackIgnored"] = [("anchor/node.go", "return int64(c.Blocks.LightBytes - proposalSlack + txFrame)", "return int64(c.Blocks.LightBytes + txFrame)")]
MUTANTS["proposalFitsAnyTx"] = [("anchor/node.go", "\tif c.Blocks.LightBytes < maxTxBytes+proposalSlack {", "\tif c.Blocks.LightBytes < maxTxBytes {")]
PACKAGES["proposalUncapped"] = "anchor:TestPrepareCapsTheProposal$"
PACKAGES["proposalSlackIgnored"] = "anchor:TestProposalBelowLightBytes$"
PACKAGES["proposalFitsAnyTx"] = "anchor:TestProposalBelowLightBytes$"
MUTANTS["bootNoRetry"] = [("follow/boot.go", "\t\tif b.Pause <= 0 {\n\t\t\treturn h, errors.Join(ErrBusy, err)", "\t\tif true {\n\t\t\treturn h, errors.Join(ErrBusy, err)")]
MUTANTS["bootRoundUnbounded"] = [("follow/boot.go", "\tif b.Round > 0 {\n", "\tif false {\n")]
MUTANTS["bootRetryIgnoresStop"] = [("follow/boot.go", "\t\tif sleep(ctx, jitter(b.Pause, b.Longest, n)) != nil {", "\t\tif sleep(context.Background(), jitter(b.Pause, b.Longest, n)) != nil {")]
MUTANTS["jitterNoGrowth"] = [("follow/boot.go", "\t\td *= 2\n", "\t\td *= 1\n")]
MUTANTS["jitterNoCeiling"] = [("follow/boot.go", "\td = min(d, max(longest, pause))\n", "")]
MUTANTS["largeAsSource"] = [("snapstart/snapstart.go", "\t\t\treturn ErrLarge\n", "\t\t\treturn ErrSource\n")]
PACKAGES.update({name: "follow:Test(BootRetr.*|Jitter|BootRefuses)$" for name in ("bootNoRetry", "bootRoundUnbounded", "bootRetryIgnoresStop", "jitterNoGrowth", "jitterNoCeiling", "largeAsSource")})
MUTANTS["submitNoDailyHint"] = [("cli/chain.go", "\t\t\tif strings.Contains(reason, fold.ErrDaily.Error()) {\n", "\t\t\tif strings.Contains(reason, fold.ErrDaily.Error()) && false {\n")]
PACKAGES["submitNoDailyHint"] = "cli:TestSubmitTrustsOnlyTheVerifiedChain$"
MUTANTS["checkerNoCarryOnCheck"] = [("fold/check.go", "\tc.carry()\n\tlim := c.f.s.Params().Limits\n\te := &c.f.env\n\tif err := e.Decode(tx, &lim); err != nil {", "\tlim := c.f.s.Params().Limits\n\te := &c.f.env\n\tif err := e.Decode(tx, &lim); err != nil {")]
MUTANTS["checkerResetKeepsHeld"] = [("fold/check.go", "\tc.clear()\n\tc.drop()\n}", "\tc.clear()\n}")]
PACKAGES.update({name: "fold:Test(Checker.*|CheckAt.*)$" for name in ("checkerNoCarryOnCheck", "checkerResetKeepsHeld")})
MUTANTS["bootRoundFixed"] = [("follow/boot.go", "b.Round<<min(n, roundGrowth)", "b.Round")]
MUTANTS["bootRoundUncapped"] = [("follow/boot.go", "b.Round<<min(n, roundGrowth)", "b.Round<<n")]
MUTANTS["bootMarkerDuringDownload"] = [("follow/boot.go", "\tif err := b.begin(); err != nil {\n\t\treturn 0, true, errors.Join(ErrInstall, err)\n\t}\n\th, err = b.build(", "\th, err = b.build(")]
MUTANTS["bootInstallRetried"] = [("follow/boot.go", "\tcase errors.Is(err, ErrInstall), errors.Is(err, ledger.ErrSwap):\n", "\tcase errors.Is(err, ledger.ErrSwap):\n")]
MUTANTS["codeNoBusy"] = [("follow/code.go", "\tcase errors.Is(err, ErrBusy):\n\t\treturn \"busy\"\n", "")]
PACKAGES.update({name: "follow:Test(Boot.*|Code.*)$" for name in ("bootRoundFixed", "bootRoundUncapped", "bootMarkerDuringDownload", "bootInstallRetried", "codeNoBusy")})
MUTANTS["cliBootBusyAsFailed"] = [("agent/clichain/clichain.go", "\tif errors.Is(err, follow.ErrBusy) {\n", "\tif errors.Is(err, follow.ErrBusy) && false {\n")]
PACKAGES["cliBootBusyAsFailed"] = "agent/clichain:TestBootBusyAnchors$"
MUTANTS["cliInitBusyAsReplay"] = [("cli/chain.go", "\tcase errors.Is(err, ErrBootBusy):\n\t\treturn 0, err\n", "\tcase errors.Is(err, ErrBootBusy):\n\t\treturn 0, nil\n")]
PACKAGES["cliInitBusyAsReplay"] = "cli:TestChainInit.*"
MUTANTS["cliBootAnyAsReplay"] = [("agent/clichain/clichain.go", "\tif errors.Is(err, follow.ErrNoSnapshot) || errors.Is(err, follow.ErrLarge) {\n", "\tif true {\n")]
MUTANTS["cliBootAnotherRootAsReplay"] = [("agent/clichain/clichain.go", "\tif errors.Is(err, follow.ErrNoSnapshot) || errors.Is(err, follow.ErrLarge) {\n", "\tif errors.Is(err, follow.ErrNoSnapshot) || errors.Is(err, follow.ErrLarge) || errors.Is(err, follow.ErrAnotherRoot) {\n")]
MUTANTS["cliBootRetryHintDefault"] = [("agent/clichain/clichain.go", "\treturn \"\"\n}", "\treturn \"; run it again when the anchors answer\"\n}")]
MUTANTS["cliBootAheadAsRetry"] = [("agent/clichain/clichain.go", "\tcase errors.Is(err, follow.ErrAhead):\n", "\tcase false:\n")]
MUTANTS["cliBootRemovesAnyHome"] = [("agent/clichain/clichain.go", "if err == nil || !absent || !errors.Is(err, follow.ErrInstall) || errors.Is(err, ledger.ErrExists) {", "if err == nil || !absent || !errors.Is(err, follow.ErrInstall) {")]
MUTANTS["cliBootKeepsMadeHome"] = [("agent/clichain/clichain.go", "\treturn errors.Join(err, os.RemoveAll(dir))\n", "\treturn err\n")]
MUTANTS["followSourceFaultPending"] = [("follow/boot.go", "\treturn kind(err, false) == replyFault || errors.Is(err, ErrSlow)\n", "\treturn kind(err, false) == replyFault || errors.Is(err, ErrSlow) || errors.Is(err, ErrPending)\n")]
MUTANTS["followSourceFaultNoSlow"] = [("follow/boot.go", "\treturn kind(err, false) == replyFault || errors.Is(err, ErrSlow)\n", "\treturn kind(err, false) == replyFault\n")]
MUTANTS["cliBootRemovesOnAnyFailure"] = [("agent/clichain/clichain.go", "if err == nil || !absent || !errors.Is(err, follow.ErrInstall) || errors.Is(err, ledger.ErrExists) {", "if err == nil || !absent || errors.Is(err, ledger.ErrExists) {")]
PACKAGES.update({name: "follow:TestSourceFault" for name in ("followSourceFaultPending", "followSourceFaultNoSlow")})
MUTANTS["cliInitUnmarkedAsReplay"] = [("cli/chain.go", "\tcase errors.Is(err, ErrBootNoSnapshot):\n", "\tcase err != nil:\n")]
PACKAGES.update({name: "agent/clichain:TestBoot.*|TestUnbuilt.*" for name in ("cliBootRetryHintDefault", "cliBootAheadAsRetry", "cliBootRemovesAnyHome", "cliBootKeepsMadeHome", "cliBootRemovesOnAnyFailure")})
PACKAGES["cliInitUnmarkedAsReplay"] = "cli:TestChainInit.*"
MUTANTS["cliBootTrustHintAlways"] = [("agent/clichain/clichain.go", "\tcase errors.Is(err, follow.ErrAnotherRoot):\n", "\tcase true:\n")]
MUTANTS["cliInitFailedAsReplay"] = [("cli/chain.go", "\tcase errors.Is(err, ErrBootFailed):\n\t\treturn 0, err\n", "\tcase errors.Is(err, ErrBootFailed):\n\t\treturn 0, nil\n")]
PACKAGES.update({name: "agent/clichain:TestBoot.*" for name in ("cliBootAnyAsReplay", "cliBootAnotherRootAsReplay", "cliBootTrustHintAlways")})
PACKAGES["cliInitFailedAsReplay"] = "cli:TestChainInit.*"
MUTANTS["bundleAddressedCountsRPC"] = [("cli/bundle.go", "\tif addressless(s) {\n\t\tif anchors, err = bundleAnchors(urls, *via); err != nil {", "\tif true {\n\t\tif anchors, err = bundleAnchors(urls, *via); err != nil {")]
MUTANTS["bundleEntryRaw"] = [("cli/bundle.go", "\t\tanchors = devices\n", "\t\tanchors, _ = bundleAnchors(urls, \"\")\n")]
MUTANTS["bundleAddresslessEntryCollected"] = [("cli/bundle.go", "\t\tdevices, err = rosterAnchors(s, anchors)\n", "\t\tdevices, err = rosterAnchors(s, anchors)\n\t\tanchors = devices\n")]
MUTANTS["bundleStateRelayUnchecked"] = [("cli/roster.go", "\t\ta, err := bundle.CheckRelay(r)\n\t\tif err != nil {", "\t\ta, err := bundle.CheckRelay(r)\n\t\tif err != nil && false {")]
MUTANTS["bundleStatePortsUnchecked"] = [("cli/roster.go", "\t\tif port != 0 && a.Port() != port {", "\t\tif port != 0 && a.Port() != port && false {")]
PACKAGES.update({name: "cli:TestChainBundle.*" for name in ("bundleAddressedCountsRPC", "bundleEntryRaw", "bundleAddresslessEntryCollected", "bundleStateRelayUnchecked", "bundleStatePortsUnchecked")})
MUTANTS["proposalNoFrame"] = [("anchor/node.go", "return int64(c.Blocks.LightBytes - proposalSlack + txFrame)", "return int64(c.Blocks.LightBytes - proposalSlack)")]
PACKAGES["proposalNoFrame"] = "anchor:TestProposal.*"
MUTANTS["bootDownVotes"] = [("follow/boot.go", "\tcase silent(err):\n\t\treturn replyQuiet\n", "\tcase silent(err):\n\t\treturn replyFault\n")]
MUTANTS["bootBusyIgnored"] = [("follow/boot.go", "\t\tbusy = busy || v == replyAgain\n", "\t\tbusy = false\n")]
MUTANTS["bootPendingUnusable"] = [("follow/boot.go", "\t\treturn replyQuiet\n\t}\n\treturn replyAgain\n}", "\t\treturn replyQuiet\n\tcase errors.Is(err, ErrPending):\n\t\treturn replyFault\n\t}\n\treturn replyAgain\n}")]
MUTANTS["bootCheckRetried"] = [("follow/boot.go", "\t\treturn 0, errors.Join(errCheck, err)\n", "\t\treturn 0, err\n")]
PACKAGES["bootPendingUnusable"] = "follow:TestBoot.*"
PACKAGES["bootCheckRetried"] = "follow:Test(BootResumedPrefixStillChecks|BootDropsAFileThatFailsItsCheckAtTheDeadline)$"
MUTANTS["bootUnusableRetried"] = [("follow/boot.go", "\t\tif v > replyQuiet {\n\t\t\tb.spent[i] = v\n", "\t\tif false {\n\t\t\tb.spent[i] = v\n")]
PACKAGES.update({name: "follow:TestBoot.*" for name in ("bootDownVotes", "bootBusyIgnored", "bootUnusableRetried")})
MUTANTS["unfitNoErrNoSnapshot"] = [("follow/boot.go", "\tcase errors.Is(err, ErrNoSnapshot), errors.Is(err, ErrLarge):", "\tcase errors.Is(err, ErrLarge):")]
MUTANTS["unfitNoErrLarge"] = [("follow/boot.go", "\tcase errors.Is(err, ErrNoSnapshot), errors.Is(err, ErrLarge):", "\tcase errors.Is(err, ErrNoSnapshot):")]
MUTANTS["unfitNoErrSource"] = [("follow/boot.go", "\tcase errors.Is(err, ErrSource), errors.Is(err, ErrAnswer), errors.Is(err, ErrTooLong), errors.Is(err, errCheck):", "\tcase errors.Is(err, ErrAnswer), errors.Is(err, ErrTooLong), errors.Is(err, errCheck):")]
MUTANTS["unfitNoErrAnswer"] = [("follow/boot.go", "\tcase errors.Is(err, ErrSource), errors.Is(err, ErrAnswer), errors.Is(err, ErrTooLong), errors.Is(err, errCheck):", "\tcase errors.Is(err, ErrSource), errors.Is(err, ErrTooLong), errors.Is(err, errCheck):")]
MUTANTS["unfitNoErrTooLong"] = [("follow/boot.go", "\tcase errors.Is(err, ErrSource), errors.Is(err, ErrAnswer), errors.Is(err, ErrTooLong), errors.Is(err, errCheck):", "\tcase errors.Is(err, ErrSource), errors.Is(err, ErrAnswer), errors.Is(err, errCheck):")]
MUTANTS["unfitNoErrCheck"] = [("follow/boot.go", "\tcase errors.Is(err, ErrSource), errors.Is(err, ErrAnswer), errors.Is(err, ErrTooLong), errors.Is(err, errCheck):", "\tcase errors.Is(err, ErrSource), errors.Is(err, ErrAnswer), errors.Is(err, ErrTooLong):")]
MUTANTS["pendingBeforeUnfit"] = [("follow/boot.go", "\tcase errors.Is(err, ErrNoSnapshot), errors.Is(err, ErrLarge):", "\tcase errors.Is(err, ErrPending):\n\t\treturn replyAgain\n\tcase errors.Is(err, ErrNoSnapshot), errors.Is(err, ErrLarge):")]
MUTANTS["bootLocalRetried"] = [("follow/boot.go", "\t\treturn 0, true, errors.Join(ErrInstall, err)\n\t}\n\th, err = b.build(", "\t\treturn 0, true, err\n\t}\n\th, err = b.build(")]
PACKAGES.update({name: "follow:TestBoot.*" for name in ("unfitNoErrNoSnapshot", "unfitNoErrLarge", "unfitNoErrSource", "unfitNoErrAnswer", "unfitNoErrTooLong", "unfitNoErrCheck", "pendingBeforeUnfit", "bootLocalRetried")})
MUTANTS["bootInitRetried"] = [("follow/boot.go", "\tif err := ledger.InitSnapshot(b.staging(), file); err != nil {\n\t\treturn 0, errors.Join(ErrInstall, err)\n", "\tif err := ledger.InitSnapshot(b.staging(), file); err != nil {\n\t\treturn 0, err\n")]
PACKAGES["bootInitRetried"] = "follow:TestBoot.*"
PACKAGES["checkerDropsPending"] = "fold:TestChecker(KeepsThePool|KeepsPendingAcrossBlock)$"
PACKAGES["checkerKeepsAtOldTime"] = "fold:TestCheckerKeepsPendingAcrossBlock$"
PACKAGES["checkerKeepsRefused"] = "fold:TestCheckerKeepsPendingAcrossBlock$"
PACKAGES.update({name: "anchor:Test(Sizer.*|BlocksBySize|HeavyPlace.*|SnapshotBySize|ServiceLimitsByPool|ClientsReadLightAnswers|BlocksConfigLightBytes|IndexKeepsBlockSizes|PageCapHoldsPastTheSizes|PageSizeIsTheSumOfItsBlocks|HeavyPlaceCountedPerSource|RequestLimitsFromTheConfig)$" for name in SIZED_MUTANTS})

POOL_MUTANTS = {
    'poolNoRight': [("authz/facts.go", "return a.Member() && r.Caps(a.Era).CoversAll(op.ActPool, b.Owner, b.Tags)", "return a.Member() && r.Caps(a.Era).CoversAll(op.ActEnroll, b.Owner, b.Tags)")],
    'poolNoLimit': [("fold/facts.go", "authz.Need{Nodes: b.MemberLimit, Facts: 1 + uint32(b.Tags.Len())}", "authz.Need{Nodes: 0, Facts: 1 + uint32(b.Tags.Len())}")],
    'poolCountedAsOne': [('state/counts.go', 's.slot(slotEraNodes, b)+uint32(delta)*s.pools[fact.Ext].MemberLimit)', 's.slot(slotEraNodes, b)+uint32(delta))')],
    'poolLimitWraps': [("authz/eras.go", "if uint64(u.Nodes)+uint64(n.Nodes) > uint64(era.NodeLimit) ||", "if u.Nodes+n.Nodes > era.NodeLimit ||")],
    'poolTagByEnroll': [("authz/facts.go", "if !c.Covers(op.ActPool, r.s.PoolArea(pool), b.Tag) {", "if !c.Covers(op.ActEnroll, r.s.PoolArea(pool), b.Tag) {")],
    'poolTagOutOfForce': [("fold/facts.go", "if node != state.NoFact && !f.s.HolderInForce(node, x.t) {", "if node != state.NoFact && f.s.Fact(node).Kind != state.FactPool && !f.s.HolderInForce(node, x.t) {")],
    'poolRoute': [("authz/facts.go", "\tif b.Kind != op.FactTag {\n\t\treturn BadState", "\tif false {\n\t\treturn BadState")],
    'poolRetractable': [('fold/facts.go', '\t\tif f.s.IsHolder(id) || fact.GoneAt != 0 {', '\t\tif fact.Kind == state.FactNode || fact.GoneAt != 0 {')],
    'poolRetireByAnyKey': [("authz/facts.go", "\t\treturn r.ownDevice(a, id)\n", "\t\treturn r.ownDevice(a, id) || r.s.Fact(id).Kind == state.FactPool\n")],
    'poolRetireByAnyone': [("authz/facts.go", "\tcase a.Author == r.s.HolderKey(id):", "\tcase a.Author == r.s.HolderKey(id) || r.s.Fact(id).Kind == state.FactPool:")],
    'poolKeyCannotRetire': [('fold/fold.go', '\tcase state.RoleNode, state.RolePool:', '\tcase state.RoleNode:')],
    'poolKeyOutlivesPool': [('state/time.go', 'return key.Role != RoleNode && key.Role != RolePool || t < s.NodeRemoval(FID(key.Owner))', 'return key.Role != RoleNode || t < s.NodeRemoval(FID(key.Owner))')],
    'poolAdoptNoLimit': [("authz/facts.go", "\t\tn.Nodes = r.s.Pool(id).MemberLimit", "\t\tn.Nodes = 1")],
    'poolAdoptNoRight': [("authz/facts.go", "if !c.Covers(op.ActPool, s.PoolArea(id)) {", "if !c.Covers(op.ActEnroll, s.PoolArea(id)) {")],
    'poolAsPeer': [('access/build.go', 'g := tb.groups[b.nodeOnly[dst]]', 'g := tb.groups[dst]')],
    'poolToPersonal': [('access/build.go', '\t\t\tr.src = b.nodeOnly[src]\n', '')],
    'poolNodeOnlyKeepsPools': [('access/build.go', '\t\t\tif tb.inForce[m] {', '\t\t\tif true {')],
    'poolNotSource': [('access/build.go', '\t\tb.pools = append(b.pools, poolMember{member(key, a.Node), min(s.Death(basis), s.Death(s.Fact(a.Node).Basis))})\n\t}\n\tif ok {', '\t\tb.pools = append(b.pools, poolMember{member(key, a.Node), min(s.Death(basis), s.Death(s.Fact(a.Node).Basis))})\n\t}\n\tif ok && tb.inForce[a.Node] {')],
    'poolLinkedAnyHolder': [('access/access.go', 'return !t.InForce(pool) && t.InForce(node) && t.reaches(pool, node)', 'return t.InForce(node) && t.reaches(pool, node)')],
    'poolUntilIgnored': [('access/build.go', 'if g, ok := b.group(uint32(p.pair >> 32)); ok && b.used[g] {', 'if g, ok := b.group(uint32(p.pair >> 32)); ok && b.used[g] && false {')],
    'poolUntilAlways': [('access/build.go', 'if g, ok := b.group(uint32(p.pair >> 32)); ok && b.used[g] {', 'if _, ok := b.group(uint32(p.pair >> 32)); ok {')],
    'poolUntilTagOnly': [('access/build.go', 'min(s.Death(basis), s.Death(s.Fact(a.Node).Basis))', 's.Death(basis)')],
    'poolOrphanSource': [('access/build.go', '!s.HolderInForce(a.Node, t)', 's.Fact(a.Node).GoneAt != 0')],
    'accessOrphanTags': [('access/build.go', '\tif !s.FactLive(f, t) {\n\t\treturn', '\tif s.Fact(f).GoneAt != 0 {\n\t\treturn')],
    'poolUsedNotMarked': [('access/build.go', '\t\tb.used[r.src] = true\n', '')],
    'poolRebuildDropped': [('state/rebuild.go', 'slices.Clone(s.allows), slices.Clone(s.pools)\n', 'slices.Clone(s.allows), nil\n')],
    'poolHashNoLimit': [('state/hash.go', '\t\treturn codec.AppendUint(dst, uint64(p.MemberLimit))', '\t\treturn codec.AppendUint(dst, 1)')],
    'poolRetireKeepsKey': [('state/ops.go', '\ts.editKey(s.HolderKey(f)).Dead = true\n', '\ts.editKey(s.HolderKey(f)).Dead = s.facts[f].Kind == FactNode\n')],
}
MUTANTS.update(POOL_MUTANTS)

DELEGATION_MUTANTS = {
    'delegationNoDomain': [('delegation/delegation.go', 'return d.appendBody(append(dst, domain[:]...))', 'return d.appendBody(dst)')],
    'delegationOpDomain': [('delegation/delegation.go', "var domain = [...]byte{'w', 'r', 'i', 't', '/', 'd', 'e', 'l', 'e', 'g', 'a', 't', 'i', 'o', 'n', 0}", "var domain = [...]byte{'w', 'r', 'i', 't', '/', 'o', 'p', 0}")],
    'delegationLabelUnbounded': [('delegation/delegation.go', '\tif len(b) > MaxLabel {\n\t\treturn false', '\tif false {\n\t\treturn false')],
    'delegationLabelAnyByte': [('delegation/delegation.go', 'if c < 0x20 || c > 0x7e {', 'if c > 0xff {')],
    'delegationNoSizeCheck': [('delegation/delegation.go', '\tif len(b) > MaxSize {\n\t\treturn ErrSize', '\tif false {\n\t\treturn ErrSize')],
    'delegationBudgetNoSignature': [('delegation/delegation.go', 'CookieSize - NonceSize - sig.SignatureSize', 'CookieSize - NonceSize')],
    'delegationMemberIsPool': [('delegation/delegation.go', 'if d.Member.Alg == d.Pool.Alg && bytes.Equal(d.Member.Bytes, d.Pool.Bytes) {', 'if false {')],
    'delegationMemberUnparsed': [('delegation/delegation.go', '\tif _, err := sig.ParsePublicKey(d.Member.Alg, d.Member.Bytes); err != nil {\n\t\treturn err\n\t}\n', '')],
    'delegationSignAnyKey': [('delegation/delegation.go', 'if key.Alg() != d.Pool.Alg || !bytes.Equal(pub.AppendBytes(nil), d.Pool.Bytes) {', 'if false && !bytes.Equal(pub.AppendBytes(nil), d.Pool.Bytes) {')],
    'delegateAnyRole': [('cli/delegate.go', 'if !ok || s.Key(k).Role != state.RolePool || !s.FactInForce(', 'if !ok || !s.FactInForce(')],
    'delegateRetiredPool': [('cli/delegate.go', ' || !s.FactInForce(state.FID(s.Key(k).Owner), e.chainTime(l)) {', ' {')],
    'delegateKnownWireGuard': [('cli/delegate.go', 'if _, known := s.KeyByID(op.WireGuardID(&w)); known {', 'if false {')],
    'delegateKnownMember': [('cli/delegate.go', 'if _, known := s.KeyByID(mk.ID()); known || mk.ID() == pub.ID() {', 'if false {')],
    'delegateNoClockCheck': [('cli/delegate.go', '\tif err := e.current(l); err != nil {\n\t\treturn err\n\t}\n\ts := l.State()', '\ts := l.State()')],
    'delegateLongLife': [('cli/delegate.go', 'if life == 0 || life > delegation.MaxLifetime {', 'if life == 0 {')],
}
MUTANTS.update(DELEGATION_MUTANTS)
PACKAGES.update({name: "./delegation/" if name.startswith("delegation") else "cli:TestPoolDelegate.*" for name in DELEGATION_MUTANTS})

MEMBER_MUTANTS = {
    'filterErrorAnyMember': [('filter/filter.go', 'ok && node == fl.node && slot == int(fl.slot) {\n\t\treturn true', 'ok && node == fl.node && slot >= 0 {\n\t\treturn true')],
    'filterForwardsMember': [('filter/filter.go', 'return slot < v.Peers.Nodes() && forwardable(', 'return forwardable(')],
    'dpMemberSelf': [('dataplane/dataplane.go', ' || m.IPv6 == c.IPv6 || m.WireGuard == c.WireGuard {', ' {')],
    'dpMemberOutsideNetwork': [('dataplane/dataplane.go', 'if [6]byte(m.IPv6[:6]) != c.Network || ', 'if ')],
    'dpMemberPeerAddress': [('dataplane/dataplane.go', '\tif _, _, ok := c.Peer(&m.IPv6); ok {\n\t\treturn true\n\t}\n', '')],
    'dpMemberRefusesStanding': [('dataplane/dataplane.go', '\t\tif base.taken(&ms[i], keys, n.Members) {', '\t\tif c.taken(&ms[i], keys, n.Members) {')],
    'dpMemberPeerKey': [('dataplane/dataplane.go', '\tif _, ok := slices.BinarySearchFunc(keys, m.WireGuard,', '\tif _, ok := slices.BinarySearchFunc(keys[:0], m.WireGuard,')],
    'dpMemberMemberAddress': [('dataplane/dataplane.go', 'if a.IPv6 == m.IPv6 || a.WireGuard', 'if a.WireGuard')],
    'dpMemberMemberKey': [('dataplane/dataplane.go', ' || a.WireGuard == m.WireGuard || ', ' || ')],
    'dpMemberMemberSigner': [('dataplane/dataplane.go', ' || a.Key == m.Key {', ' {')],
    'dpMemberVia': [('dataplane/dataplane.go', '\t\tc.byAddr = append(c.byAddr, entry{m.IPv6, m.Pool, len(c.Peers) + i})\n', '\t\tc.byAddr = append(c.byAddr, entry{m.IPv6, m.Pool, len(c.Peers) + i})\n\t\tc.via.Insert(op.Prefix{Addr: m.IPv6, Size: 16, Bits: 128}, 0)\n')],
    'dpMemberSlotAtZero': [('dataplane/dataplane.go', 'entry{m.IPv6, m.Pool, len(c.Peers) + i}', 'entry{m.IPv6, m.Pool, i}')],
    'dpMemberNotCounted': [('dataplane/dataplane.go', 'return len(c.Peers) + len(c.Members) }', 'return len(c.Peers) }')],
    'dpMemberAddressNoDomain': [('dataplane/dataplane.go', '\th.Write([]byte(memberDomain))\n', '')],
    'dpMemberAnyNode': [('dataplane/dataplane.go', 'if !t.PoolLinked(pool, f) || s.Node(f).Personal {', 'if !t.InForce(f) || s.Node(f).Personal {')],
    'dpMemberDeadPool': [('dataplane/dataplane.go', '\tif !s.HolderInForce(pool, t.Time()) {\n\t\treturn nil, ErrNotInForce', '\tif false {\n\t\treturn nil, ErrNotInForce')],
    'dpMemberAnyFact': [('dataplane/dataplane.go', 'if int(pool) >= s.FactCount() || s.Fact(pool).Kind != state.FactPool {', 'if int(pool) >= s.FactCount() {')],
    'tunnelMemberFailStales': [('agent/tunnel/tunnel.go', '\t\tif t.set(member(m)) != nil {\n\t\t\tt.drop(m)', '\t\tif t.set(member(m)) != nil {\n\t\t\tt.stale()')],
    'tunnelMemberFailKept': [('agent/tunnel/tunnel.go', '\t\tif t.set(member(m)) != nil {\n\t\t\tt.drop(m)\n', '\t\tif t.set(member(m)) != nil {\n')],
    'tunnelMemberKeepsGone': [('agent/tunnel/tunnel.go', '\t\t\tt.drop(&old[i])\n\t\t\ti++\n', '\t\t\ti++\n')],
    'tunnelMemberSameAnyAddress': [('agent/tunnel/tunnel.go', '\t\t\tif old[i].IPv6 != cur[j].IPv6 {', '\t\t\tif false {')],
    'tunnelMemberUnchecked': [('agent/tunnel/tunnel.go', '\tif len(c.Members) > 0 {\n\t\tc, t.refused = c.WithMembers(c.Members)\n\t}\n', '')],
    'tunnelMemberWideAllowed': [('agent/tunnel/tunnel.go', 'netip.AddrFrom16(m.IPv6).String() + "/128\\n"', 'netip.AddrFrom16(m.IPv6).String() + "/64\\n"')],
}
MUTANTS.update(MEMBER_MUTANTS)
PACKAGES.update({name: "./filter/" for name in MEMBER_MUTANTS if name.startswith("filter")})
PACKAGES.update({name: "./dataplane/" for name in MEMBER_MUTANTS if name.startswith("dpMember") and name not in ("dpMemberAnyNode", "dpMemberDeadPool", "dpMemberAnyFact")})
PACKAGES.update({name: "fold:TestBuildMember" for name in ("dpMemberAnyNode", "dpMemberDeadPool", "dpMemberAnyFact")})
PACKAGES.update({name: "agent/tunnel:TestMembers" for name in MEMBER_MUTANTS if name.startswith("tunnel")})

ADMIT_MUTANTS = {
    'noCookie': [('agent/reflex/admit.go', '\t\tid, mac, ok := intro.IntroduceHeader(m)\n\t\tif ok && ad.valid(now, src, &id, &mac) {', '\t\tid, mac, ok := intro.IntroduceHeader(m)\n\t\t_, _ = id, mac\n\t\tif ok {')],
    'leaveNoCookie': [('agent/reflex/admit.go', '\t\tid, mac, ok := intro.LeaveHeader(m)\n\t\tif ok && ad.valid(now, src, &id, &mac) {', '\t\tid, mac, ok := intro.LeaveHeader(m)\n\t\t_, _ = id, mac\n\t\tif ok {')],
    'cookieAnySource': [('agent/reflex/admit.go', '\tcopy(in[sha256.BlockSize:], a[:])\n\tbinary.BigEndian.PutUint16(in[sha256.BlockSize+16:], src.Port())\n', '\t_ = a\n')],
    'cookieAnyPort': [('agent/reflex/admit.go', '\tbinary.BigEndian.PutUint16(in[sha256.BlockSize+16:], src.Port())\n', '')],
    'cookieAnyMember': [('agent/reflex/admit.go', '\tcopy(in[sha256.BlockSize+18:], id[:])\n', '')],
    'cookieNeverRotates': [('agent/reflex/admit.go', '\tif age < a.Rotate {\n', '\tif age >= 0 {\n')],
    'cookieOldSecretKept': [('agent/reflex/admit.go', '\tif age < 2*a.Rotate {\n', '\tif age >= 0 {\n')],
    'rotationRace': [('agent/reflex/admit.go', '\tif a.secret.CompareAndSwap(s, n) {\n\t\treturn n\n\t}\n\treturn a.secret.Load()', '\ta.secret.Store(n)\n\treturn n')],
    'cookieAllocates': [('agent/reflex/admit.go', '\tinner := sha256.Sum256(in[:])\n', '\tinner := sha256.Sum256(append([]byte(nil), in[:]...))\n')],
    'macAfterParse': [('agent/reflex/admit.go', '\t\tid, mac, ok := intro.IntroduceHeader(m)\n\t\tif ok && ad.valid(now, src, &id, &mac) {', '\t\tvar in intro.Introduction\n\t\tok := intro.ParseIntroduce(m, &in) == nil\n\t\tid, mac := in.Member, in.Cookie\n\t\tif ok && ad.valid(now, src, &id, &mac) {')],
    'bucketBeforeMAC': [('agent/reflex/admit.go', '\t\tid, mac, ok := intro.IntroduceHeader(m)\n\t\tif ok && ad.valid(now, src, &id, &mac) {\n\t\t\tad.enqueue(m, src, ns)', '\t\tid, mac, ok := intro.IntroduceHeader(m)\n\t\tif ok && ad.entries.take(ns, &ad.entries.origins[ad.bucket(src)]) && ad.valid(now, src, &id, &mac) {\n\t\t\tad.enqueue(m, src, ns)')],
    'noIntroduceBucket': [('agent/reflex/admit.go', '\tif !a.entries.take(now, s) {\n\t\treturn\n\t}\n', '')],
    'noCookieBucket': [('agent/reflex/admit.go', '\t\tif !ad.hellos.any(ns, s) {\n\t\t\treturn\n\t\t}\n', '\t\t_ = s\n')],
    'noSourceShare': [('agent/reflex/admit.go', 'return s.share.take(now, &c.rate) && c.any(now, s)', 'return c.any(now, s)')],
    'noSourceFloor': [('agent/reflex/admit.go', 'return c.all.take(now, &c.rate) || s.floor.take(now, &c.floor)', 'return c.all.take(now, &c.rate)')],
    'noGlobalCap': [('agent/reflex/admit.go', 'return c.all.take(now, &c.rate) || s.floor.take(now, &c.floor)', 'return true')],
    'oneBucket': [('agent/reflex/admit.go', '\treturn int(binary.LittleEndian.Uint64(sum[:]) % uint64(a.Buckets))', '\treturn int(binary.LittleEndian.Uint64(sum[:]) % 1)')],
    'bucketByPort': [('agent/reflex/admit.go', '\t\tcopy(in[33:], v[:6])\n', '\t\tcopy(in[33:], v[10:])\n')],
    'noQueueShare': [('agent/reflex/admit.go', '\tif s.queued.Add(1) > int32(a.QueueShare) {', '\tif s.queued.Add(1) > int32(1<<30) {')],
    'queueShareLeaks': [('agent/reflex/admit.go', '\tdefault:\n\t\ts.queued.Add(-1)\n\t}', '\tdefault:\n\t}')],
    'stealthOff': [('agent/reflex/admit.go', '\tif ad == nil || !ad.on.Load() {', '\tif ad == nil {')],
    'noCopyBeforeQueue': [('agent/reflex/admit.go', 'uint16(copy(r.Buf[:], m))', 'uint16(len(m))')],
    'introductionAsRelay': [('agent/reflex/reflex.go', '\tcase intro.Kind(m) != intro.None:\n', '\tcase intro.Kind(m) != intro.None && false:\n')],
    'noMemberSig': [('agent/members/members.go', 'err == nil && intro.VerifyIntroduce(j.req.Bytes(), &k) {', 'err == nil {')],
    'noPoolSig': [('agent/members/members.go', '\tif d.Verify() == nil {\n', '\tif d.Verify() == nil || true {\n')],
    'noPoolKind': [('agent/members/members.go', 'if !ok || s.Key(k).Role != state.RolePool || s.Fact(state.FID(s.Key(k).Owner)).Kind != state.FactPool {', 'if !ok {')],
    'acceptRetired': [('agent/members/members.go', '\tcase !s.HolderInForce(*pool, t.Time()):\n', '\tcase false:\n')],
    'trustLink': [('agent/members/members.go', '\tcase !t.PoolLinked(*pool, v.Self):\n', '\tcase false:\n')],
    'personalAccepts': [('agent/members/members.go', '\tcase s.Node(v.Self).Personal:\n', '\tcase false:\n')],
    'anyChain': [('agent/members/members.go', '\tcase !bytes.Equal(d.ChainID, s.ChainID()):\n', '\tcase false:\n')],
    'acceptExpired': [('agent/members/members.go', '\tcase now >= d.NotAfter:\n', '\tcase false:\n')],
    'noCap': [('agent/members/members.go', '\tcase d.NotAfter > now+delegation.MaxLifetime:\n', '\tcase false:\n')],
    'noUnique': [('agent/members/members.go', '\tcase known(s, &in.Member, &d.WireGuard):\n', '\tcase false:\n')],
    'noAddressCheck': [('agent/members/members.go', '\tif _, refused := v.Base.WithMembers(ms); len(refused) > 0 {', '\tif _, refused := v.Base.WithMembers(ms); len(refused) > 1 {')],
    'noLimit': [('agent/members/members.go', '\tif len(r.entries)+len(r.pending) >= r.cfg.MaxMembers {', '\tif false {')],
    'limitIgnoresPending': [('agent/members/members.go', '\tif len(r.entries)+len(r.pending) >= r.cfg.MaxMembers {', '\tif len(r.entries) >= r.cfg.MaxMembers {')],
    'noPoolLimit': [('agent/members/members.go', '\tif r.ofPool(*pool) >= int(s.Pool(*pool).MemberLimit) {', '\tif false {')],
    'poolLimitIgnoresPending': [('agent/members/members.go', '\tfor _, p := range r.pending {\n\t\tif p.pool == pool {\n\t\t\tn++', '\tfor _, p := range r.pending[:0] {\n\t\tif p.pool == pool {\n\t\t\tn++')],
    'leftRejoins': [('agent/members/members.go', '\t\tif l.member == in.Member && now < l.until {', '\t\tif l.member == in.Member && now < l.until && false {')],
    'leaveNoDeny': [('agent/members/members.go', '\tr.left = append(r.left, denied{member: id, until: r.entries[i].m.NotAfter})\n', '')],
    'leaveNoSig': [('agent/members/members.go', '\tif i < 0 || !intro.VerifyLeave(q.Bytes(), &r.entries[i].key) {', '\tif i < 0 {')],
    'leaveDenyUnbounded': [('agent/members/members.go', '\tif len(r.left) >= r.cfg.Deny {\n\t\treturn\n\t}\n', '')],
    'denyNotPurgedOnTick': [('agent/members/members.go', '\tr.left = deleteExpired(r.left, now)\n\treturn r.gen', '\treturn r.gen')],
    'denyBoundIsMembers': [('agent/members/members.go', '\tif len(r.left) >= r.cfg.Deny {', '\tif len(r.left) >= r.cfg.MaxMembers {')],
    'ackStored': [('agent/members/members.go', '\t\t\tr.ack(q.From, &e.m.Key, e.m.NotAfter, &cookie, &nonce)', '\t\t\tcookie = intro.MAC{1}\n\t\t\tr.ack(q.From, &e.m.Key, e.m.NotAfter, &cookie, &nonce)')],
    'ackNoCookie': [('intro/intro.go', '\tdst = append(dst, cookie[:]...)\n\tdst = append(dst, nonce[:]...)\n\treturn sign(dst, start, ackDomain', '\tdst = append(dst, make([]byte, MACSize)...)\n\tdst = append(dst, nonce[:]...)\n\treturn sign(dst, start, ackDomain')],
    'wallClockBuckets': [('agent/reflex/admit.go', '\tns := int64(ad.Since())', '\tns := now.UnixNano()')],
    'ipv6By64': [('agent/reflex/admit.go', '\t\tcopy(in[33:], v[:6])\n', '\t\tcopy(in[33:], v[:8])\n'), ('agent/reflex/admit.go', '\tvar in [32 + 1 + 6]byte', '\tvar in [32 + 1 + 8]byte')],
    'repeatNonceNotEchoed': [('agent/members/members.go', '\t\t\tnonce := intro.IntroduceNonce(q.Bytes())', '\t\t\tnonce := intro.Nonce{}')],
    'ackNonceNotEchoed': [('agent/members/members.go', '&j.in.Cookie, &j.in.Nonce)', '&j.in.Cookie, &intro.Nonce{})')],
    'ackNonceUnsigned': [('intro/intro.go', '\tdst = append(dst, nonce[:]...)\n\treturn sign(dst, start, ackDomain, node, chainID, rand)', '\tdst = append(dst, make([]byte, NonceSize)...)\n\tout, err := sign(dst, start, ackDomain, node, chainID, rand)\n\tif err == nil {\n\t\tcopy(out[start+AckSize-sig.SignatureSize-NonceSize:], nonce[:])\n\t}\n\treturn out, err'), ('intro/intro.go', '\treturn ok && chainID != nil && verify(b, ackDomain, node, chainID)', '\tc := append([]byte(nil), b...)\n\tif ok {\n\t\tclear(c[AckSize-sig.SignatureSize-NonceSize : AckSize-sig.SignatureSize])\n\t}\n\treturn ok && chainID != nil && verify(c, ackDomain, node, chainID)')],
    'introduceNonceUnsigned': [('intro/intro.go', '\tdst = append(dst, nonce[:]...)\n\tdst = d.Append(dst)', '\tdst = append(dst, make([]byte, NonceSize)...)\n\tdst = d.Append(dst)'), ('intro/intro.go', '\treturn sign(dst, start, introduceDomain, member, nil, rand)', '\tout, err := sign(dst, start, introduceDomain, member, nil, rand)\n\tif err == nil {\n\t\tcopy(out[start+IntroduceHead-NonceSize:], nonce[:])\n\t}\n\treturn out, err'), ('intro/intro.go', '\treturn verify(b, introduceDomain, member, nil)', '\tc := append([]byte(nil), b...)\n\tif len(c) >= IntroduceHead {\n\t\tclear(c[IntroduceHead-NonceSize : IntroduceHead])\n\t}\n\treturn verify(c, introduceDomain, member, nil)')],
    'stealthIgnoresLink': [('agent/members/members.go', '&& s.HolderInForce(f, t.Time()) && t.PoolLinked(f, v.Self) {', '&& s.HolderInForce(f, t.Time()) {')],
    'stealthIgnoresRetire': [('agent/members/members.go', '&& s.HolderInForce(f, t.Time()) && t.PoolLinked(f, v.Self) {', '&& t.PoolLinked(f, v.Self) {')],
    'stealthKeptOnStale': [('agent/members/members.go', '\tr.view = View{}\n\tr.receive(false)\n', '\tr.view = View{}\n')],
    'stealthNotUpdated': [('agent/members/members.go', '\tr.view, r.has = v, true\n\tr.receive(receiving(&v))\n', '\tr.view, r.has = v, true\n')],
    'queueNotReleased': [('agent/members/members.go', '\t\t\tq.Release()\n', '')],
    'runNoStealthHook': [('agent/run/run.go', '\tdeps.Receive = receive\n', '\tdeps.Receive = func(bool) { receive(true) }\n')],
    'noExpiry': [('agent/members/members.go', '\tr.expire(now)\n\tr.left = deleteExpired(r.left, now)', '\tr.left = deleteExpired(r.left, now)')],
    'noExpiryAnywhere': [('agent/members/members.go', 'r.remove(func(e *entry) bool { return now >= e.m.NotAfter }, "expired")', 'r.remove(func(e *entry) bool { return now >= e.m.NotAfter && false }, "expired")')],
    'attachOrderSwap': [('agent/members/members.go', '\tr.expire(unix(r.deps.Now()))\n\tr.remove(func(e *entry) bool { return !r.keep(&v, e) }, "revoked")\n', '\tr.remove(func(e *entry) bool { return !r.keep(&v, e) }, "revoked")\n\tr.expire(unix(r.deps.Now()))\n')],
    'keepExpiredOnRebuild': [('agent/members/members.go', '\tr.expire(unix(r.deps.Now()))\n\tr.remove(func(e *entry) bool { return !r.keep(', '\tr.remove(func(e *entry) bool { return !r.keep(')],
    'expiredLoggedRevoked': [('agent/members/members.go', '\tr.expire(unix(r.deps.Now()))\n\tr.remove(func(e *entry) bool { return !r.keep(', '\tr.remove(func(e *entry) bool { return unix(r.deps.Now()) >= e.m.NotAfter }, "revoked")\n\tr.remove(func(e *entry) bool { return !r.keep(')],
    'keepOnRetire': [('agent/members/members.go', '\t\ts.HolderInForce(e.m.Pool, t.Time()) && !s.Node(v.Self).Personal', '\t\t!s.Node(v.Self).Personal')],
    'keepUnlinked': [('agent/members/members.go', ' && t.PoolLinked(e.m.Pool, v.Self) &&\n', ' &&\n')],
    'keepOnRegenesis': [('agent/members/members.go', '\t\tbytes.Equal(e.chain, s.ChainID()) && !known(', '\t\t!known(')],
    'keepKnownKey': [('agent/members/members.go', ' && !known(s, &e.m.Key, &e.m.WireGuard)\n', '\n')],
    'noRevalidation': [('agent/members/members.go', '\tr.remove(func(e *entry) bool { return !r.keep(&v, e) }, "revoked")\n', '')],
    'keepOnStale': [('agent/members/members.go', '\tr.remove(func(*entry) bool { return true }, "stale")\n', '')],
    'staleKeepsView': [('agent/members/members.go', '\tr.has = false\n', '')],
    'repeatReverifies': [('agent/members/members.go', '\tif i := r.find(&id); i >= 0 {', '\tif i := r.find(&id); i >= 0 && false {')],
    'repeatAnyDelegation': [('agent/members/members.go', '\t\tif bytes.Equal(e.deleg, q.Buf[intro.IntroduceHead:end]) {', '\t\tif end > 0 {')],
    'noRecheck': [('agent/members/members.go', 'if r.find(&j.in.Member) >= 0 || r.check(&j.in, &pool, unix(now)) != accepted || pool != j.pool {', 'if r.find(&j.in.Member) >= 0 {\n\t\tpool = j.pool\n\t}\n\tif false {')],
    'staleResultApplied': [('agent/members/members.go', '\tif j.epoch != r.epoch || !j.ok {', '\tif !j.ok {')],
    'idleIgnoresHandshake': [('agent/members/members.go', '\t\t\t\tlast = r.acts[i].Last\n', '')],
    'refusedKept': [('agent/members/members.go', 'func (r *Registry) Drop(refused []dataplane.Member) { r.dropRefused(refused, "refused by the tunnel") }', 'func (r *Registry) Drop(refused []dataplane.Member) {}')],
    'staleAccepts': [('agent/daemon/daemon.go', '\tif d.adm != nil && d.g.Fresh() {\n\t\td.adm.Admit()', '\tif d.adm != nil {\n\t\td.adm.Admit()')],
    'readyWhileStale': [('agent/daemon/daemon.go', '\tif !d.g.Fresh() {\n\t\treturn nil\n\t}\n\td.adm.Admit()', '\td.adm.Admit()')],
    'daemonKeepsOnStale': [('agent/daemon/daemon.go', 'func (d *Daemon[V]) stale() {\n\td.clear()\n', 'func (d *Daemon[V]) stale() {\n')],
    'watchdogKeepsMembers': [('agent/daemon/daemon.go', '\t\td.t.Stale()\n\t\td.clear()\n\t\td.live.Store(false)\n\t\td.up, d.seen = false, false\n\t}\n\tif err := ctx.Err()', '\t\td.t.Stale()\n\t\td.live.Store(false)\n\t\td.up, d.seen = false, false\n\t}\n\tif err := ctx.Err()')],
    'memberAccepts': [('agent/run/run.go', '\tif !pc.Receiver {\n\t\treturn nil, nil, nil\n\t}\n', '')],
    'refusedNotDropped': [('agent/run/run.go', '\tif err == nil && t.refused != nil {\n\t\tt.refused()\n\t}\n', '')],
    'introHelloPadding': [('intro/intro.go', 'if len(b) != HelloSize || [MagicSize]byte(b) != helloMagic || !zero(b[end:]) {', 'if len(b) != HelloSize || [MagicSize]byte(b) != helloMagic {')],
    'introNoSizeCheck': [('intro/intro.go', 'if len(b) < MinIntroduce || len(b) > MaxIntroduce || [MagicSize]byte(b) != introduceMagic {', 'if len(b) < IntroduceHead+sig.SignatureSize || [MagicSize]byte(b) != introduceMagic {')],
    'introMemberMismatch': [('intro/intro.go', '\tif in.Delegation.Member.ID() != id {\n\t\treturn ErrMember', '\tif false {\n\t\treturn ErrMember')],
    'introAckNoChain': [('intro/intro.go', 'return ok && chainID != nil && verify(b, ackDomain, node, chainID)', 'return ok && verify(b, ackDomain, node, nil) || ok && verify(b, ackDomain, node, chainID)')],
    'introSameDomain': [('intro/intro.go', '\tleaveDomain     = "writ/leave\\x00"', '\tleaveDomain     = "writ/introduce\\x00"')],
    'introCookieLarger': [('intro/intro.go', '\tHelloSize     = CookieSize\n', '\tHelloSize     = CookieSize - 4\n')],
    'poolConfigUnchecked': [('agent/config/config.go', '\t\t!c.Pool.valid(), !c.Member.valid(), !c.Status.valid():', '\t\t!c.Member.valid(), !c.Status.valid():')],
    'idleBelowRekey': [('agent/config/config.go', 'p.Idle >= Duration(3*time.Minute)', 'p.Idle > 0')],
}
MUTANTS.update(ADMIT_MUTANTS)
PACKAGES.update({name: "agent/reflex:Test.*" for name, e in ADMIT_MUTANTS.items() if e[0][0].startswith("agent/reflex")})
PACKAGES.update({name: "agent/members:Test.*" for name, e in ADMIT_MUTANTS.items() if e[0][0].startswith("agent/members")})
PACKAGES.update({name: "agent/daemon:TestAdmitter" for name, e in ADMIT_MUTANTS.items() if e[0][0].startswith("agent/daemon")})
PACKAGES.update({"memberAccepts": "agent/run:TestNewMembers", "refusedNotDropped": "agent/run:TestAddressed", "runNoStealthHook": "agent/run:TestNewMembers",
                 "poolConfigUnchecked": "agent/config:Test.*", "idleBelowRekey": "agent/config:Test.*"})
PACKAGES.update({name: "./intro/" for name, e in ADMIT_MUTANTS.items() if e[0][0].startswith("intro")})


MODE_MUTANTS = {
    'memberAckUnverified': [('agent/member/handshake.go', ' &&\n\t\tintro.VerifyAck(b, h.ChainID, node)', '')],
    'memberAckAnyNonce': [('agent/member/handshake.go', ' && a.Nonce == *nonce', '')],
    'memberAckAnyCookie': [('agent/member/handshake.go', ' && a.Cookie == *cookie', '')],
    'memberAckAnyNotAfter': [('agent/member/handshake.go', ' && a.NotAfter == h.Delegation.NotAfter', '')],
    'memberAckAnyMember': [('agent/member/handshake.go', 'return ok && a.Member == h.member() &&', 'return ok &&')],
    'memberAckNoChain': [('agent/member/handshake.go', '\t\tintro.VerifyAck(b, h.ChainID, node)',
                          '\t\t(intro.VerifyAck(b, h.ChainID, node) || node.Verify(append([]byte("writ/ack\\x00"), b[:len(b)-sig.SignatureSize]...), (*sig.Signature)(b[len(b)-sig.SignatureSize:])))')],
    'memberNonceReused': [('agent/member/handshake.go', '\tvar nonce intro.Nonce\n\tif _, err := io.ReadFull(h.Rand, nonce[:]); err != nil {\n\t\treturn netip.AddrPort{}, intro.MAC{}, err\n\t}\n', '\tvar nonce intro.Nonce\n')],
    'memberCookieAnyNonce': [('agent/member/handshake.go', 'return ok && gn == n && gid == id', '_ = gn\n\t\t\t\treturn ok && gid == id')],
    'memberCookieAnyMember': [('agent/member/handshake.go', 'return ok && gn == n && gid == id', '_ = gid\n\t\t\t\treturn ok && gn == n')],
    'memberNoLeave': [('agent/member/worker.go', '\tw.wg.Wait()\n\tw.leave()\n', '\tw.wg.Wait()\n')],
    'memberRecordUnverified': [('agent/member/worker.go', ' || !r.Verify(&t.Key, w.cfg.Handshake.ChainID, nil) {', ' {')],
    'memberPastNotAfter': [('agent/member/worker.go', '\tfor err == nil && !w.Expired() {\n', '\tfor err == nil {\n')],
    'memberModeAccepts': [('agent/run/run.go', '\treturn reflex.NewBind(b, reflex.PacketSize(mtu))\n}',
                       '\trb := reflex.NewBind(b, reflex.PacketSize(mtu))\n\tpc := config.Default().Pool\n\tk, _ := sig.GenerateKey(sig.Ed25519, rand.Reader)\n'
                       '\t_, adm, _ := newMembers(&pc, members.Deps{Now: time.Now, Wall: time.Now, Node: &k, Send: func(netip.AddrPort, []byte) {}, '
                       'Activity: func(d []members.Activity) []members.Activity { return d }, Log: slog.New(slog.DiscardHandler)}, rb.Receiving)\n'
                       '\trb.Admit(adm)\n\trb.Receiving(true)\n\treturn rb\n}')],
    'memberConfigUnchecked': [('agent/config/config.go', '\t\t!c.Pool.valid(), !c.Member.valid(), !c.Status.valid():', '\t\t!c.Pool.valid(), !c.Status.valid():')],
    'memberKeepaliveUnchecked': [('agent/config/config.go', '\tif c.Tunnel.Keepalive < Duration(time.Second) || c.Tunnel.Keepalive > Duration(time.Minute) || ', '\tif ')],
    'dirLeaksUnlinked': [('anchor/member.go', ' && !n.Personal && d.Table.PoolLinked(p.Fact, n.Fact) {', ' && !n.Personal {')],
    'dirNoPoolSig': [('anchor/member.go', '\tif dl.Verify() != nil {\n\t\treturn nil, ErrSignature\n\t}\n', '')],
    'dirNoMemberSig': [('anchor/member.go', 'if err != nil || !q.Verify(&member, e.chainID, nil) {', '_ = member\n\tif err != nil {')],
    'dirAnyChain': [('anchor/member.go', '\tif !bytes.Equal(dl.ChainID, e.chainID) {', '\tif !bytes.Equal(dl.ChainID, dl.ChainID) {')],
    'dirRetiredPool': [('nodes/nodes.go', '\t\tcase kind == state.FactPool && s.HolderInForce(f, tb.Time()):', '\t\tcase kind == state.FactPool:')],
    'dirExpired': [('anchor/member.go', 'return t < notAfter && notAfter-t <= delegation.MaxLifetime', 'return notAfter-t <= delegation.MaxLifetime')],
    'dirUncapped': [('anchor/member.go', 'return t < notAfter && notAfter-t <= delegation.MaxLifetime', 'return t < notAfter && notAfter-t <= delegation.MaxLifetime<<40')],
    'dirNoPoolRate': [('anchor/endpoints.go', 'poolRate: newRate(cfg.MemberPoolRate, cfg.MemberPoolBurst),', 'poolRate: newRate(1e9, 1<<30),')],
    'dirRateBeforeSig': [('anchor/member.go', '\tready := e.poolRate.ready(&e.slot(p.Fact).pool, now)', '\tready := e.poolRate.take(&e.slot(p.Fact).pool, now)')],
    'dirNoSourceRate': [('anchor/member.go', '\tif !ok || !e.sources.take(ip, e.mono()) {', '\tif !ok || !ip.IsValid() {')],
    'dirSourceByAddress': [('anchor/member.go', '\t\tcopy(in[33:], v[:6])\n', '\t\tcopy(in[33:], v[10:])\n')],
    'memberQueryReplay': [('anchor/member.go', '\treplayed := e.replayedLocked(&mid, q.Seq)\n', '\treplayed := false\n'), ('anchor/member.go', '\tif e.replayedLocked(&mid, q.Seq) {\n', '\tif false {\n')],
    'replaySpendsBudget': [('anchor/member.go', '\treplayed := e.replayedLocked(&mid, q.Seq)\n', '\treplayed := false\n'),
                           ('anchor/member.go', '\tif e.replayedLocked(&mid, q.Seq) {\n\t\treturn nil, ErrReplay\n\t}\n\tif !e.poolRate.take(&e.slot(p.Fact).pool, now) {\n\t\treturn nil, ErrRate\n\t}\n',
                            '\tif !e.poolRate.take(&e.slot(p.Fact).pool, now) {\n\t\treturn nil, ErrRate\n\t}\n\tif e.replayedLocked(&mid, q.Seq) {\n\t\treturn nil, ErrReplay\n\t}\n')],
    'replayUnbounded': [('anchor/member.go', '!ok && len(e.replays) >= e.cfg.MemberReplay {', '!ok && false {')],
    'dirLeaksPersonal': [('anchor/member.go', ' && !n.Personal && d.Table.PoolLinked(p.Fact, n.Fact) {', ' && d.Table.PoolLinked(p.Fact, n.Fact) {'), ('access/build.go', '\t\t\tr.src = b.nodeOnly[src]\n', '')],
    'memberQueryNoBackoff': [('agent/member/worker.go', '\t\t\tw.misses++\n', '\t\t\tw.misses = 0\n')],
    'memberQuerySeqStatic': [('agent/member/worker.go', '\tw.seq = max(w.seq+1, uint64(max(now.UnixNano(), 0)))\n', '\tw.seq = 1\n')],
    'memberNoLeavePending': [('agent/member/book.go', '\t\tcase p.sent.IsValid():\n\t\t\tout = append(out, Joined{ID: p.target.ID, At: p.sent, Cookie: p.sentWith})\n', '')],
    'memberStallBelowKeepalive': [('agent/config/config.go', ' || c.Member.Stall < Duration(180*time.Second)+c.Tunnel.Keepalive {', ' {')],
}
MUTANTS.update(MODE_MUTANTS)
PACKAGES.update({name: "agent/member:Test.*" for name, e in MODE_MUTANTS.items() if e[0][0].startswith("agent/member/")})
PACKAGES.update({name: "anchor:TestMember.*" for name, e in MODE_MUTANTS.items() if e[0][0].startswith(("anchor/", "nodes/"))})
PACKAGES.update({"memberModeAccepts": "agent/run:TestMemberBindSilent", "memberConfigUnchecked": "agent/config:Test.*", "memberKeepaliveUnchecked": "agent/config:Test.*", "memberStallBelowKeepalive": "agent/config:Test.*"})

OWNER_MUTANTS = {
    'memberDirUnchecked': [('cmd/writ-agent/serve.go', '\t\t{"member dir", dir, "directory", fmt.Sprintf("chown -R %s %s && chmod -R go-w %s", name, dir, dir), 0o022},\n', '')],
    'memberKeyShared': [('cmd/writ-agent/serve.go', 'errors.Is(err, errOwner) || err == nil && mode.Perm()&f.shut != 0 {', 'errors.Is(err, errOwner) {')],
    'memberPreflightAlways': [('cmd/writ-agent/serve.go', '\tif euid != 0 {\n\t\treturn nil\n\t}\n', '')],
    'delegationFollowsLinks': [('cmd/writ-agent/serve.go', 'os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK', 'os.O_RDONLY|syscall.O_NONBLOCK')],
    'delegationBlocks': [('cmd/writ-agent/serve.go', 'os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK', 'os.O_RDONLY|syscall.O_NOFOLLOW')],
    'delegationAnyFile': [('cmd/writ-agent/serve.go', 'if err == nil && !info.Mode().IsRegular() {', 'if err == nil && info == nil {')],
}
MUTANTS.update(OWNER_MUTANTS)

ENDED_MUTANTS = {
    'exitOnUnlink': [('agent/member/worker.go', '\tif snap.Fresh && snap.Ended != nil {\n', '\tif snap.Fresh && (snap.Ended != nil || ok && len(snap.Targets) == 0) {\n\t\tif snap.Ended == nil {\n\t\t\treturn ErrRetired\n\t\t}\n')],
    'exitWhenStale': [('agent/member/worker.go', '\tif snap.Fresh && snap.Ended != nil {\n', '\tif snap.Ended != nil {\n')],
    'noExitOnRetire': [('agent/member/source.go', ' && st.Key(kid).Role == state.RolePool && !st.KeyUsable(kid, t) {', ' && st.Key(kid).Role == state.RolePool && false {')],
    'noExitOnRegenesis': [('agent/member/source.go', '\tif !bytes.Equal(st.ChainID(), d.ChainID) || st.Control().Regenesis != regen {\n', '\tif false {\n')],
    'wrongExitCode': [('cmd/writ-agent/main.go', '\texitEnded     = 3\n', '\texitEnded     = 1\n')],
    'noLeaveOnRetireExit': [('agent/member/worker.go', '\tw.wg.Wait()\n\tw.leave()\n', '\tw.wg.Wait()\n\tif cause == nil {\n\t\tw.leave()\n\t}\n')],
}
MUTANTS.update(ENDED_MUTANTS)

LAZY_TABLE_MUTANTS = {
    'replayTableNeverBuilt': [('fold/chain.go', '\tif c.stale.Load() {\n\t\tc.refresh()\n\t}\n\treturn c.table.Load()', '\treturn c.table.Load()')],
    'replayNotStale': [('fold/chain.go', '\tc.stale.Store(true)\n\treturn h, nil', '\treturn h, nil')],
    'tableStaleTime': [('fold/chain.go', '\tc.head, c.at = h, t\n', '\tc.head = h\n')],
    'tableIgnoresHead': [('fold/chain.go', 'c.head == c.built && c.at < old.ValidUntil()', 'c.at < old.ValidUntil()')],
    'tableRebuiltOnRead': [('fold/chain.go', '\tif c.stale.Load() {\n\t\tc.stale.Store(false)\n\t}\n', '')],
    'generationPerBuilder': [('access/build.go', 'type Builder struct {\n\tpaths    map[string]uint32\n', 'type Builder struct {\n\tgen      uint64\n\tpaths    map[string]uint32\n'), ('access/build.go', 'gen: generations.Add(1),', 'gen: func() uint64 { b.gen++; return b.gen }(),')],
    'followFirstSourceFixed': [('follow/pinned.go', 'next: first(len(sources)), ', '')],
}
MUTANTS.update(LAZY_TABLE_MUTANTS)
PACKAGES.update({'generationPerBuilder': './ledger/', 'followFirstSourceFixed': 'follow:TestFirstSourceIsRandom'})
PACKAGES.update({name: "agent/member:Test(Ended|Worker).*" for name in ENDED_MUTANTS})
PACKAGES.update({"wrongExitCode": "cmd/writ-agent:TestExitCode"})
PACKAGES.update({name: "cmd/writ-agent:Test(MemberFiles|MemberPreflight|DelegationOnly).*" for name in OWNER_MUTANTS})


SNAPSHOT_FORMAT_MUTANTS = {
    'snapNoPartHash': [('snapshot/filev2.go', '\t\tif !f.part(ph, PartPage, i, fill) {', '\t\tif !f.part(ph, PartPage, i, fill) && false {')],
    'snapFmtNoMetaHash': [('snapshot/filev2.go', '\tif !f.part(ph, PartMeta, 0, fill) {', '\tif !f.part(ph, PartMeta, 0, fill) && false {')],
    'snapFmtNoMetaSum': [('snapshot/filev2.go', '\tif sha256.Sum256(metaBytes) != m.MetaHash {', '\tif false {')],
    'snapFmtNoChunkHash': [('snapshot/filev2.go', '\t\tif !f.part(ph, PartChunk, i, fill) {', '\t\tif !f.part(ph, PartChunk, i, fill) && false {')],
    'snapFmtNoControlHash': [('snapshot/filev2.go', '\tif !f.part(ph, PartControl, at, fill) {', '\tif !f.part(ph, PartControl, at, fill) && false {')],
    'snapFmtControlPageTime': [('snapshot/filev2.go', '\t\t\t\tif !merged.next(ops[next].Height, ops[next].Time) {', '\t\t\t\tif false {')],
    'snapFmtControlOpsAlloc': [('snapshot/control.go', '\tif n > len(b)/minEntryBytes {', '\tif false {')],
    'snapFmtControlOpsParams': [('snapshot/params.go', '\t\tp.MaxControlOps > p.MaxControlBytes/minEntryBytes,\n', '')],
    'snapFmtManifestFields': [('snapshot/manifest.go', '\tif fields != manifestFields {', '\tif fields != manifestFields && false {')],
    'snapFmtNoOpsCount': [('snapshot/filev2.go', '\tif r.Count() != m.OpsCount {', '\tif false {')],
    'snapFmtNoCounts': [('snapshot/filev2.go', '\tif f.Meta.Counts != m.Counts {', '\tif false {')],
    'snapFmtNoMetaAppHash': [('snapshot/filev2.go', 'err != nil || app != m.AppHash {', 'err != nil || app != app {')],
    'snapFmtNoRegenCount': [('snapshot/filev2.go', '\tif uint64(len(f.Control.Regenesis)) != m.Regenesis {', '\tif false {')],
    'snapFmtNoRegenChainID': [('snapshot/filev2.go', 'n > 0 && string(f.Control.Regenesis[n-1].Record.ChainID) != string(m.ChainID) {', 'n > 0 && false {')],
    'snapFmtNoChunkBytes': [('snapshot/filev2.go', '\t\tif len(f.Parts[i]) > p.ChunkBytes {', '\t\tif false {')],
    'snapFmtFileVersion': [('snapshot/filev2.go', '\tif v != FileVersionV2 {\n\t\treturn f, ErrVersion', '\tif v != FileVersionV2 && false {\n\t\treturn f, ErrVersion')],
    'snapFmtManifestVersion': [('snapshot/manifest.go', '\tif v != FileVersionV2 {\n\t\treturn ErrVersion', '\tif v != FileVersionV2 && false {\n\t\treturn ErrVersion')],
    'snapFmtNoManifestBytes': [('snapshot/manifest.go', '\tif len(b) > p.MaxManifestBytes {', '\tif false {')],
    'snapFmtNoMaxParts': [('snapshot/manifest.go', '\tif n > p.MaxParts {', '\tif false {')],
    'snapFmtNoMaxOps': [('snapshot/manifest.go', '\tif m.OpsCount > uint64(p.MaxOps) {', '\tif false {')],
    'snapFmtEmptyAnchors': [('snapshot/manifest.go', '\tif m.AnchorsPrev.Len() == 0 {', '\tif false {')],
    'snapFmtNoChainIDBound': [('snapshot/manifest.go', '\tif len(m.ChainID) == 0 || len(m.ChainID) > op.MaxChainID {', '\tif false {')],
    'snapFmtNoHeightBound': [('snapshot/manifest.go', '\tif m.Height == 0 || m.Height > maxHeight {', '\tif false {')],
    'snapFmtManifestTrailing': [('snapshot/manifest.go', '\t\treturn codec.ErrRange\n\t}\n\treturn d.Done()\n}', '\t\treturn codec.ErrRange\n\t}\n\treturn nil\n}')],
    'snapFmtNoGenesisHash': [('snapshot/control.go', '\tif sha256.Sum256(c.Genesis) != c.GenesisHash {', '\tif false {')],
    'snapFmtNoRegenHeight': [('snapshot/control.go', 'e.Record.Height != e.Height || ', '')],
    'snapFmtNoRegenNumber': [('snapshot/control.go', ' || e.Record.Number != uint64(i)+1', '')],
    'snapFmtRegenAtH': [('snapshot/control.go', 'e.Height >= bounds.Height', 'e.Height > bounds.Height')],
    'snapFmtNoMaxRegenesis': [('snapshot/control.go', '\tif n > p.MaxRegenesis {', '\tif false {')],
    'snapFmtNoControlOps': [('snapshot/control.go', '\tif n > p.MaxControlOps {', '\tif false {')],
    'snapFmtNoControlBytes': [('snapshot/control.go', '\tif len(b) > p.MaxControlBytes {', '\tif false {')],
    'snapFmtControlOrder': [('snapshot/control.go', '\t\tif !seq.next(c.Ops[i].Height, c.Ops[i].Time) {', '\t\tif !seq.next(c.Ops[i].Height, c.Ops[i].Time) && false {')],
    'snapNoHeightTime': [('snapshot/page.go', 'h == s.height && t != s.time, ', '')],
    'snapFmtHeightDown': [('snapshot/page.go', 'h < s.height, ', '')],
    'snapFmtTimeDown': [('snapshot/page.go', 'h == s.height && t != s.time, t < s.time:', 'h == s.height && t != s.time:')],
    'snapFmtBeyondH': [('snapshot/page.go', 'h > s.bounds.Height, ', '')],
    'snapFmtAfterTimeH': [('snapshot/page.go', 't > s.bounds.Time,\n', '\n')],
    'snapFmtTimeAtH': [('snapshot/page.go', '\t\th == s.bounds.Height && t != s.bounds.Time,\n', '')],
    'snapFmtZeroHeight': [('snapshot/page.go', 'case h == 0, t == 0, ', 'case ')],
    'snapFmtEmptyTx': [('snapshot/page.go', '\tif len(e.Tx) == 0 {\n\t\treturn codec.ErrLength', '\tif false {\n\t\treturn codec.ErrLength')],
    'snapFmtPageTrailing': [('snapshot/page.go', '\tif r.left == 0 && r.d.Done() != nil {', '\tif false {')],
    'snapFmtNoPageBytes': [('snapshot/page.go', '\tif len(page) > r.pageBytes {', '\tif false {')],
    'snapFmtEmptyPage': [('snapshot/page.go', '\tif err != nil || n == 0 {\n\t\treturn r.fail(ErrPage)', '\tif err != nil {\n\t\treturn r.fail(ErrPage)')],
    'snapFmtPageNoMaxOps': [('snapshot/page.go', '\tif uint64(n) > r.maxOps-r.count {', '\tif false {')],
    'snapFmtOpenMidPage': [('snapshot/page.go', '\tif r.left != 0 {\n\t\treturn r.fail(ErrPage)', '\tif false {\n\t\treturn r.fail(ErrPage)')],
    'snapFmtWriterOverfills': [('snapshot/page.go', '\tif arrayHeadSize(w.n+1)+len(w.body) > w.pageBytes {', '\tif arrayHeadSize(w.n+1)+len(w.body) > w.pageBytes+4096 {')],
    'snapFmtWriterNoSequence': [('snapshot/page.go', '\tif !seq.next(e.Height, e.Time) {\n\t\treturn ErrSequence', '\tif false {\n\t\treturn ErrSequence')],
}
MUTANTS.update(SNAPSHOT_FORMAT_MUTANTS)
PACKAGES.update({name: "./snapshot/" for name in SNAPSHOT_FORMAT_MUTANTS})

INDEX_MUTANTS = {
    'snapAnyChainID': [('snapshot/index.go', '\tif !bytes.Equal(o.ChainID, ix.ChainIDAt(c.Height)) {', '\tif false {')],
    'snapNoInclWindow': [('snapshot/index.go', '\tif o.NotAfter < c.Time || o.NotAfter-c.Time > ix.window {', '\tif false {')],
    'idxNotAfterNoUpper': [('snapshot/index.go', ' || o.NotAfter-c.Time > ix.window {', ' {')],
    'idxAnyPart': [('snapshot/index.go', '\tif control(o.Kind) != inControl {', '\tif false {')],
    'idxAnyAuthorRole': [('snapshot/index.go', '\t\tdefault:\n\t\t\treturn ErrOpAuthor\n\t\t}\n\t}', '\t\t}\n\t}')],
    'idxNodeAnyKind': [('snapshot/index.go', '\t\t\tif o.Kind != op.KindRetire {', '\t\t\tif false {')],
    'idxControlByAnyone': [('snapshot/index.go', '\tif control(o.Kind) && !root {', '\tif false {')],
    'snapNoCounter': [('snapshot/index.go', '\t\tif o.Counter <= ix.counters[c.Author] {', '\t\tif false {')],
    'idxNoRootCounter': [('snapshot/index.go', '\t\tif o.Counter <= ix.tl.rootLast {', '\t\tif false {')],
    'snapNoDupOp': [('snapshot/index.go', '\t\tif ix.revokes[i].id == ix.revokes[i-1].id {', '\t\tif false {')],
    'idxNoAuthorEra': [('snapshot/index.go', '\t\te, ok := ix.st.EraByRef(o.Era)\n\t\tif !ok {', '\t\te, ok := ix.st.EraByRef(o.Era)\n\t\tif !ok && false {')],
    'idxNoCreatedKind': [('snapshot/index.go', '\tif !slices.Contains(kinds, ix.st.Fact(first).Kind) {', '\tif false {')],
    'idxNoCreated': [('snapshot/index.go', '\tfirst, err := ix.fact(op.FactRef{Author: o.Author, Counter: o.Counter})\n\tif err != nil {\n\t\treturn err\n\t}', '\tfirst, err := ix.fact(op.FactRef{Author: o.Author, Counter: o.Counter})\n\tif err != nil {\n\t\treturn nil\n\t}')],
    'idxNoGrantEra': [('snapshot/index.go', '\te, err := ix.era(op.EraRef{Author: o.Author, Counter: o.Counter})\n\tif err != nil {\n\t\treturn err\n\t}', '\te, err := ix.era(op.EraRef{Author: o.Author, Counter: o.Counter})\n\tif err != nil {\n\t\treturn nil\n\t}')],
    'snapNoSubjectExists': [('snapshot/index.go', '\tif !ok || ix.st.Key(k).Role != state.RoleSubject {\n\t\treturn ErrOpRef', '\tif !ok {\n\t\treturn ErrOpRef')],
    'idxRevokeSubjectAnyKey': [('snapshot/index.go', '\t\tif !ok || ix.st.Key(k).Role != state.RoleSubject {', '\t\tif !ok {')],
    'snapKeyNotFreeAtIntro': [('snapshot/index.go', ' || ix.introAt[k] != NoOp {\n\t\treturn state.NoKey, ErrOpKey', ' {\n\t\treturn state.NoKey, ErrOpKey')],
    'idxIntroAnyOwner': [('snapshot/index.go', '\tif key.Role != role || key.Owner != owner || ix.introAt[k] != NoOp {', '\t_ = key\n\tif ix.introAt[k] != NoOp {')],
    'idxNoExtendRef': [('snapshot/index.go', '\t\te, err := ix.era(b.Extend.Era)\n\t\tif err != nil {\n\t\t\treturn err\n\t\t}', '\t\te, err := ix.era(b.Extend.Era)\n\t\tif err != nil {\n\t\t\treturn nil\n\t\t}')],
    'idxNoRevokeEraRef': [('snapshot/index.go', '\t\te, err := ix.era(b.RevokeEra.Era)\n\t\tif err != nil {\n\t\t\treturn err\n\t\t}', '\t\te, err := ix.era(b.RevokeEra.Era)\n\t\tif err != nil {\n\t\t\treturn nil\n\t\t}')],
    'idxNoAdoptRef': [('snapshot/index.go', '\t\te, err := ix.era(r.EraRef())\n\t\tif err != nil {\n\t\t\treturn err\n\t\t}', '\t\te, err := ix.era(r.EraRef())\n\t\tif err != nil {\n\t\t\tcontinue\n\t\t}')],
    'snapReplaceAnyFact': [('snapshot/index.go', '\t\tif ix.st.Fact(f).Kind != state.FactNode {\n\t\t\treturn ErrOpRef', '\t\tif false {\n\t\t\treturn ErrOpRef')],
    'snapNoRegenSig': [('snapshot/timeline.go', '\tif err := r.VerifyRootKeys(tl.pubs, threshold); err != nil {', '\tif err := r.VerifyRootKeys(tl.pubs, threshold); false && err != nil {')],
    'idxNoRegenCheck': [('snapshot/timeline.go', '\tif err := r.Check(uint64(tl.nextRegen), ix.chainID(), ix.lastTime); err != nil {', '\tif err := r.Check(uint64(tl.nextRegen), ix.chainID(), ix.lastTime); false && err != nil {')],
    'idxNoRegenAnchors': [('snapshot/timeline.go', '\t}, ix.st.Params().NetworkPrefix); err != nil {\n\t\treturn err\n\t}\n\tpos := uint32(len(ix.ops))', '\t}, ix.st.Params().NetworkPrefix); false && err != nil {\n\t\treturn err\n\t}\n\tpos := uint32(len(ix.ops))')],
    'snapNoThirdRule': [('snapshot/timeline.go', '\tcase !v1 && !authz.AnchorChange(tl.start, tl.cur, b.Remove.Len(), b.Add.Len()):', '\tcase false:')],
    'idxAnchorStartEveryOp': [('snapshot/timeline.go', '\tif tl.startAt != h {', '\tif true {')],
    'idxNoRootThreshold': [('snapshot/timeline.go', '\tif !state.RootThreshold(b.Threshold, b.Keys.Len()) {\n\t\treturn ErrTimeline', '\tif false {\n\t\treturn ErrTimeline')],
    'idxNoEndRoot': [('snapshot/timeline.go', '\t\t!slices.Equal(keys, c.RootKeys), threshold != c.Threshold,\n', '\t\tlen(keys) < 0, int(threshold) < 0,\n')],
    'idxNoEndAnchors': [('snapshot/timeline.go', '\t\t!slices.Equal(ix.tl.cur, c.Anchors),\n', '')],
    'idxControlFirstInBlock': [('snapshot/index.go', '\th := ix.group[0].e.Height\n\tif err := ix.controlBefore(h, 0, false); err != nil {', '\th := ix.group[0].e.Height\n\tif err := ix.controlBefore(h+1, 0, false); err != nil {')],
    'idxRevokesInPlace': [('snapshot/index.go', '\t\tif g.revoke {\n\t\t\tcontinue\n\t\t}', '\t\tif g.revoke && false {\n\t\t\tcontinue\n\t\t}'), ('snapshot/index.go', '\t\tif g := &ix.group[i]; g.revoke {', '\t\tif g := &ix.group[i]; g.revoke && false {')],
    'idxPageOrderKeepsLateRevoke': [('snapshot/index.go', '\t\t\t} else if mixed {\n\t\t\t\treturn errReorder', '\t\t\t} else if mixed && false {\n\t\t\t\treturn errReorder')],
    'idxNoGenesisRootCheck': [('snapshot/timeline.go', '\t\tif !ok || ix.st.Key(k).Role != state.RoleRoot || ix.introAt[k] != NoOp {', '\t\tif !ok && false {')],
}
MUTANTS.update(INDEX_MUTANTS)
PACKAGES.update({name: "./snapshot/" for name in INDEX_MUTANTS})

BUILD_MUTANTS = {
    'snapBuildNoRevokeAuthor': [('snapshot/closure.go', '\t\tcase EvRevoke:\n\t\t\tc.carry(ev.Op)\n\t\tcase EvCreate:', '\t\tcase EvRevoke:\n\t\t\tc.carried.set(ev.Op)\n\t\tcase EvCreate:')],
    'snapBuildNoPrevRevokes': [('snapshot/closure.go', '\t\tcase EvRevoke:\n\t\t\tc.carry(ev.Op)\n\t\tcase EvCreate:', '\t\tcase EvCreate:')],
    'snapBuildNoSubjectRevokes': [('snapshot/closure.go', '\t\tcase EvCreate:\n\t\t\tc.subjectRevokes(state.KID(ev.Aux))\n', '')],
    'snapBuildNoPrevIssuer': [('snapshot/closure.go', '\tc.needEra(prev)\n\tissuer, _, _ := c.ix.IssuerAt(prev, p)\n\tc.needEra(issuer)\n', '\tc.needEra(prev)\n')],
    'snapBuildNoAttachClosure': [('snapshot/closure.go', '\t\tc.fact(c.st.Attached(f).Node)\n', '')],
    'snapBuildNoAuthorClosure': [('snapshot/closure.go', '\tif c.carried.set(p) {\n\t\tc.author(p)\n\t}', '\tc.carried.set(p)')],
    'snapBuildNoOrphans': [('snapshot/closure.go', '\t\t} else if t < addSat(st.Death(e), w) {', '\t\t} else if false {')],
    'snapBuildOrphanFacts': [('snapshot/closure.go', '\t\t} else if t < addSat(st.Death(fact.Basis), w) {', '\t\t} else if false {')],
    'snapBuildRevokesInPlace': [('snapshot/build.go', 'if b.ix.Op(pos).Kind.IsRevoke() != (pass == 0) {', 'if pass == 1 && pos >= 0 {')],
    'snapBuildNoControl': [('snapshot/build.go', '\t\t\tb.c.Ops = append(b.c.Ops, Entry{Height: e.Height, Time: e.Time, Tx: bytes.Clone(e.Tx)})\n', '')],
    'snapBuildSourceUnchecked': [('snapshot/build.go', 'o.Height != e.Height || o.Time != e.Time || int(o.Len) != len(e.Tx) {', 'o == nil {')],
    'snapBuildNoTxHash': [('snapshot/build.go', '\tif maphash.Bytes(b.seed, e.Tx) != b.sums[b.seq] {', '\tif false {')],
    'snapBuildIndexAfterError': [('snapshot/build.go', 'func (b *Builder) indexEntry(e Entry) bool {\n\tif b.err != nil {', 'func (b *Builder) indexEntry(e Entry) bool {\n\tif false {')],
    'snapBuildPageAfterError': [('snapshot/build.go', 'func (b *Builder) pageEntry(e Entry) bool {\n\tif b.err != nil {', 'func (b *Builder) pageEntry(e Entry) bool {\n\tif false {')],
    'snapIndexTxNoPages': [('snapshot/index.go', '\tif int(o.Part) >= len(ix.pages) {\n\t\treturn nil\n\t}\n', '')],
    'snapBuildNoOrphanProofs': [('snapshot/closure.go', '\tc.needEra(x)\n\tc.needEra(c.st.Era(x).Issuer)\n', '')],
    'snapBuildNoOrphanIssuerProofs': [('snapshot/closure.go', '\tc.needEra(x)\n\tc.needEra(c.st.Era(x).Issuer)\n', '\tc.needEra(x)\n')],
    'snapBuildSourceLength': [('snapshot/build.go', '\tif err == nil && b.seq != len(b.bySeq) {', '\tif false {')],
}
MUTANTS.update(BUILD_MUTANTS)
PACKAGES.update({name: "./snapshot/" for name in BUILD_MUTANTS})

VERIFY_MUTANTS = {
    'snapNoAppHash': [('snapshot/verify.go', '\tif t.HasAppHash && m.AppHash != t.AppHash {', '\tif false {')],
    'snapVerifyNoTrustChainID': [('snapshot/verify.go', '\tif string(m.ChainID) != string(t.ChainID) {', '\tif false {')],
    'snapVerifyNotBound': [('snapshot/verify.go', 'Bound: t.HasAppHash,', 'Bound: true,')],
    'snapVerifyNoHeaderTime': [('snapshot/verify.go', '\tif m.Height != t.Height || m.Time != t.Time {', '\tif m.Height != t.Height {')],
    'snapVerifyNoHeaderHeight': [('snapshot/verify.go', '\tif m.Height != t.Height || m.Time != t.Time {', '\tif m.Time != t.Time {')],
    'snapVerifyNoOrigin': [('snapshot/verify.go', '\tif v.file.Control.GenesisHash != t.OriginGenesis {', '\tif false {')],
    'snapVerifyNoHeadChainID': [('snapshot/verify.go', '\tif string(m.ChainID) != string(st.ChainID()) {', '\tif false {')],
    'snapNoControlSig': [('snapshot/verify.go', '\tsigs, err := v.controlSigs(st)\n', '\tsigs, err := 0, error(nil)\n')],
    'snapRootKeysNow': [('snapshot/verify.go', '\tkeys, threshold := v.ix.RootAt(pos)\n', '\tkeys, threshold := v.ix.RootAt(uint32(v.ix.Len()))\n')],
    'snapVerifyControlSigCount': [('snapshot/verify.go', '\tif len(roots) != int(threshold) {', '\tif len(roots) < 0 && threshold > 0 {')],
    'snapVerifyNoRootSig': [('snapshot/verify.go', '\t\tif !verifySig(k.Alg, k.Raw(), v.msg, r.Sig) {', '\t\tif !verifySig(k.Alg, k.Raw(), v.msg, r.Sig) && false {')],
    'snapVerifyNoControlCosig': [('snapshot/verify.go', '\t\tif !verifySig(v.pubs[i].Alg, v.pubs[i].Bytes, v.msg, s) {', '\t\tif !verifySig(v.pubs[i].Alg, v.pubs[i].Bytes, v.msg, s) && false {')],
    'snapNoAnchorsPrev': [('snapshot/verify.go', '\tif !v.anchorsPrev(st, m) {', '\tif false {')],
    'snapVerifyAnchorsPrevAtH': [('snapshot/verify.go', 'return ops[i].Height >= m.Height })', 'return ops[i].Height > m.Height })')],
    'snapVerifyAnchorsPrevAnyKey': [('snapshot/verify.go', '\t\t\treturn set[i].Endpoint == a.Endpoint && st.Key(set[i].Freshness).ID == a.Freshness.ID()', '\t\t\treturn set[i].Endpoint == a.Endpoint')],
    'snapVerifyAnchorsPrevCount': [('snapshot/verify.go', '\tif m.AnchorsPrev.Len() != len(set) {\n\t\treturn false\n\t}\n', '')],
    'snapNoGenesisParams': [('snapshot/timeline.go', '\tif ix.st.Params() != o.params {', '\tif false {')],
    'snapNoAppVersion': [('snapshot/timeline.go', '\t\tix.tl.version.AppVersion != c.AppVersion, ix.tl.version.Next', '\t\tix.tl.version.Next')],
}
MUTANTS.update(VERIFY_MUTANTS)
PACKAGES.update({name: "./snapshot/" for name in VERIFY_MUTANTS})

SIG_MUTANTS = {
    'snapNoSig': [('snapshot/sigs.go', '\tif bad := ps.verify(); bad >= 0 {', '\tif bad := -1; bad >= 0 {')],
    'snapNoCosig': [('snapshot/sigs.go', '\tif want > 0 {\n\t\tps.add(pos, key.Alg, key.Bytes, at, n, sigs[0])', '\tif want > 0 && false {\n\t\tps.add(pos, key.Alg, key.Bytes, at, n, sigs[0])')],
    'snapNoTransferCosig': [('snapshot/sigs.go', '\t\tps.add(pos, k.Alg, k.Raw(), at, n, sigs[1])', '\t\t_ = k')],
    'snapNoTransferAlive': [('snapshot/sigs.go', '\t\tif !ps.holderAlive(st, c, old, true) {', '\t\tif false {')],
    'snapTransferStrict': [('snapshot/sigs.go', '\treturn c.Time < r || self && c.Time == r', '\treturn c.Time < r || self && false')],
    'snapRootAnyKey': [('snapshot/sigs.go', '\t\tkeys, threshold := ps.v.ix.RootAt(pos)', '\t\tkeys, threshold := ps.v.ix.RootAt(uint32(ps.v.ix.Len()))')],
    'snapPageRootCount': [('snapshot/sigs.go', '\t\tif len(roots) != int(threshold) {\n\t\t\treturn ErrOpSigner', '\t\tif len(roots) < 0 && threshold > 0 {\n\t\t\treturn ErrOpSigner')],
    'snapPageRootIndex': [('snapshot/sigs.go', '\t\t\tif int(r.Index) >= len(keys) {', '\t\t\tif false {')],
    'snapKeyBeforeGrant': [('snapshot/sigs.go', '\t\treturn ps.v.ix.GrantedBefore(c.Subject, pos) && ps.subjectAlive(st, pos, c, c.Subject)', '\t\treturn ps.subjectAlive(st, pos, c, c.Subject)')],
    'snapNoSubjectRevokeOp': [('snapshot/sigs.go', '\t\tif ev.Kind == EvRevoke {\n\t\t\treturn false', '\t\tif false {\n\t\t\treturn false')],
    'snapNoRevokedAt': [('snapshot/sigs.go', '\treturn r == 0 || c.Time < r || c.Time == r && c.Kind.IsRevoke()', '\treturn r >= 0')],
    'snapRevokedAtAnyKind': [('snapshot/sigs.go', '|| c.Time == r && c.Kind.IsRevoke()', '|| c.Time == r')],
    'snapRevokedAtNoRevoke': [('snapshot/sigs.go', '|| c.Time == r && c.Kind.IsRevoke()', '')],
    'snapNoHolderOp': [('snapshot/sigs.go', '\tif ps.removed[f] != NoOp {\n\t\treturn false', '\tif false {\n\t\treturn false')],
    'snapRemovesNoEnroll': [('snapshot/sigs.go', '\treturn (c.Kind == op.KindRetire || c.Kind == op.KindEnroll) && c.Target != NoOp', '\treturn c.Kind == op.KindRetire && c.Target != NoOp')],
    'snapNoNodeRemoval': [('snapshot/sigs.go', '\treturn c.Time < r || self && c.Time == r', '\treturn r > 0 || self')],
    'snapGranteeRevoked': [('snapshot/sigs.go', '\treturn ok && ps.subjectAlive(st, pos, c, k)\n}', '\treturn ok && k != state.NoKey\n}')],
    'snapBatchNoFallback': [('snapshot/sigs.go', '\t\tif wk.batch.Verify() {\n\t\t\tcontinue', '\t\tif wk.batch.Verify() || true {\n\t\t\tcontinue')],
    'snapBatchFirstFound': [('snapshot/sigs.go', '\t\tif b := ps.workers[i].bad; b >= 0 && (bad < 0 || b < bad) {', '\t\tif b := ps.workers[i].bad; b >= 0 && bad < 0 {')],
    'snapBatchFirstAnyBad': [('snapshot/sigs.go', '\t\tif b := ps.workers[i].bad; b >= 0 && (bad < 0 || b < bad) {', '\t\tif b := ps.workers[i].bad; bad < 0 || b < bad {')],
    'snapBatchFirstInBatch': [('snapshot/sigs.go', '\t\t\t\tif wk.bad < 0 || lo+j < wk.bad {', '\t\t\t\tif true {')],
}
MUTANTS.update(SIG_MUTANTS)
PACKAGES.update({name: "./snapshot/" for name in SIG_MUTANTS})

V1_MUTANTS = {
    'dailyOffByOne': [('fold/fold.go', 'uint64(f.s.DayCount(x.author, t)) >= f.budget(', 'uint64(f.s.DayCount(x.author, t)) > f.budget(')],
    'dailyUnchecked': [('fold/fold.go', 'if x.author != state.NoKey && uint64(f.s.DayCount(x.author, t)) >= f.budget(v, p.DailyOps, x.era) {', 'if false {')],
    'dailyRevokeCounted': [('fold/fold.go', '\trevoke := o.Kind.IsRevoke()\n', '\trevoke := false\n')],
    'dailyNoReset': [('state/ops.go', '\tif uint64(k.Day) != t/86400 {\n\t\treturn 0\n\t}\n', '')],
    'dailyNotKept': [('state/ops.go', '\t\tk.Day, k.DayCount = uint32(t/86400), n\n', '\t\tk.Day, k.DayCount = uint32(t/86400), n-1\n')],
    'restoreSubjectDeadUnchecked': [('state/restore.go', ' || subject && k.Dead != (k.RevokedAt != 0) {', ' {')],
}
MUTANTS.update(V1_MUTANTS)
PACKAGES.update({name: "./state/" for name in V1_MUTANTS if name.startswith("restore")})

DEPLOY_MUTANTS = {
    'runDirAnyOwner': [('cmd/writ-agent/instance.go', 'st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != owner || st.Mode&0o022 != 0 {', 'st.Mode&unix.S_IFMT != unix.S_IFDIR {')],
    'runDirFollowsLinks': [('cmd/writ-agent/instance.go', '\tif err := unix.Lstat(d, &st); err != nil {', '\tif err := unix.Stat(d, &st); err != nil {')],
    'runDirNotMade': [('cmd/writ-agent/instance.go', '\tif err := unix.Mkdir(d, 0o755); err != nil && !errors.Is(err, unix.EEXIST) {', '\tif err := error(nil); err != nil {')],
    'runDirAnyDepth': [('cmd/writ-agent/instance.go', '\tif d == base || filepath.Dir(d) != base {', '\tif d == base {')],
    'signLosesMode': [('cmd/writ-agent/main.go', '\t\terr = tmp.Chmod(info.Mode().Perm())', '\t\terr = tmp.Chmod(0o600)')],
    'signLosesGroup': [('cmd/writ-agent/main.go', '\t\tif err = keepOwner(tmp, info); err != nil {', '\t\tif err = error(nil); err != nil {')],
    'signDraftUnbounded': [('cmd/writ-agent/main.go', '\tif err == nil && len(b) > maxDraft {', '\tif false {')],
    'anchorLogUnfiltered': [('anchor/log.go', '\treturn log.NewFilter(next, opt)', '\t_ = opt\n\treturn next')],
    'anchorLogInfoAsDebug': [('anchor/log.go', '\tcase LogInfo:\n\t\treturn log.AllowInfo(), true', '\tcase LogInfo:\n\t\treturn log.AllowDebug(), true')],
    'controlSplitWrite': [('agent/control/control.go', '\t_, err := w.Write(append(m, b...))\n\treturn err', '\tif _, err := w.Write(m); err != nil {\n\t\treturn err\n\t}\n\t_, err := w.Write(b)\n\treturn err')],
    'anchorLogAnyLevel': [('anchor/node.go', '\tif _, ok := c.LogLevel.option(); !ok || c.Moniker == ""', '\tif c.Moniker == ""')],
}
MUTANTS.update(DEPLOY_MUTANTS)
PACKAGES.update({name: "cmd/writ-agent:Test(RunDir|WriteBack|ReadDraft).*" for name in DEPLOY_MUTANTS if not name.startswith("anchor")})
PACKAGES.update({name: "anchor:TestLogLevel.*" for name in DEPLOY_MUTANTS if name.startswith("anchor")})
PACKAGES["controlSplitWrite"] = "agent/control:Test(OneWrite|EmptyCall).*"


PEER_MUTANTS = {
    'endpointsIgnoreNewPeer': [('agent/run/run.go', '\t\t\t\tif wait := time.Until(last.Add(gap)); wait > 0 {\n\t\t\t\t\tsoon.Reset(wait)\n\t\t\t\t} else {\n\t\t\t\t\tnext = true\n\t\t\t\t}\n', '\t\t\t\t_, _ = gap, last\n')],
    'peerWatchNoWake': [('agent/run/peers.go', '\tif grew {\n\t\tselect {', '\tif false {\n\t\tselect {')],
    'peerWatchKeepsStale': [('agent/run/run.go', '\tif t.peers != nil {\n\t\tt.peers.forget()\n\t}\n', '')],
    'peerWatchFirstOnly': [('agent/run/peers.go', '\tw.known, w.next = w.next, w.known\n', '\tif len(w.known) == 0 {\n\t\tw.known, w.next = w.next, w.known\n\t}\n')],
}
PEER_MUTANTS['installedPeersOnly'] = [('agent/run/run.go', '\tif err == nil && t.peers != nil {\n\t\tt.peers.see(c.Peers)', '\tif t.peers != nil {\n\t\tt.peers.see(c.Peers)')]
PEER_MUTANTS['endpointsGapDropsWake'] = [('agent/run/run.go', '\t\t\t\t\tsoon.Reset(wait)\n', '\t\t\t\t\t_ = wait\n')]
PEER_MUTANTS['peerWatchForgetIgnored'] = [('agent/run/peers.go', '\tif w.reset.Swap(false) {\n\t\tw.known = w.known[:0]\n\t}\n', '')]
MUTANTS.update(PEER_MUTANTS)
PACKAGES["endpointsGapDropsWake"] = "agent/run:TestNewAllowWithoutEndpointRound"
PACKAGES["peerWatchForgetIgnored"] = "agent/run:TestAddressedPeers"
PACKAGES["installedPeersOnly"] = "agent/run:TestAddressedPeers"
PACKAGES.update({"endpointsIgnoreNewPeer": "agent/run:TestNewAllowWithoutEndpointRound", "peerWatchNoWake": "agent/run:TestPeerWatch.*",
                 "peerWatchKeepsStale": "agent/run:TestAddressedPeers", "peerWatchFirstOnly": "agent/run:TestPeerWatch.*"})

DIFF = "anchor/cmtblock:Test.*"
VERIFIER_MUTANTS = {
    "verifyQuorumAtTwoThirds": [("block/verify.go", "\t\tif tallied > needed {", "\t\tif tallied >= needed {")],
    "verifyQuorumHalf": [("block/verify.go", "\tneeded := int64(len(v.keys)) * 2 / 3\n", "\tneeded := int64(len(v.keys)) / 2\n")],
    "verifyAnyAddress": [("block/verify.go", "\t\tif !bytes.Equal(s.Address, v.addrs[i][:]) {", "\t\tif false {")],
    "verifyNoSignature": [("block/verify.go", " || !voi.VerifyExpandedWithOptions(x, msg, s.Signature, zip215) {", " || len(msg) < 0 {")],
    "verifyNotZip215": [("block/verify.go", "var zip215 = &voi.Options{Verify: voi.VerifyOptionsZIP_215}", "var zip215 = &voi.Options{Verify: voi.VerifyOptionsStdLib}")],
    "verifyCountsNil": [("block/verify.go", "\t\tif s.Flag != FlagCommit {", "\t\tif s.Flag == FlagAbsent {")],
    "verifyFewerSignatures": [("block/verify.go", "\tif len(c.Sigs) != len(v.keys) || !c.BlockID.valid() {", "\tif len(c.Sigs) > len(v.keys) || !c.BlockID.valid() {")],
    "verifyOddBlockID": [("block/verify.go", "\tif len(c.Sigs) != len(v.keys) || !c.BlockID.valid() {", "\tif len(c.Sigs) != len(v.keys) {")],
    "verifyAnyHeight": [("block/verify.go", "\tif height < 1 || height != c.Height || !id.Equal(&c.BlockID) {", "\tif height < 1 || !id.Equal(&c.BlockID) {")],
    "verifyHeightZero": [("block/verify.go", "\tif height < 1 || height != c.Height", "\tif height != c.Height")],
    "verifyAnyBlockID": [("block/verify.go", "\tif height < 1 || height != c.Height || !id.Equal(&c.BlockID) {", "\tif height < 1 || height != c.Height {")],
    "verifySkipsCommitBasic": [("block/verify.go", "\tif err := c.Validate(); err != nil {\n\t\treturn err\n\t}\n\tif height", "\tif height")],
    "verifyUnsortedSet": [("block/verify.go", "\tslices.SortFunc(order, func(a, b int) int { return bytes.Compare(addrs[a][:], addrs[b][:]) })\n", "")],
    "verifyPowerTen": [("block/hash.go", "\treturn appendUintField(dst, 2, 1)\n}", "\treturn appendUintField(dst, 2, 10)\n}")],
    "signedAnyChain": [("block/block.go", "\tif !bytes.Equal(h.ChainID, chainID) {", "\tif false {")],
    "signedAnyHeight": [("block/block.go", "\tif c.Height != h.Height || !ok || !bytes.Equal(c.BlockID.Hash, hash[:]) {", "\tif !ok || !bytes.Equal(c.BlockID.Hash, hash[:]) {")],
    "signedAnyBlock": [("block/block.go", "\tif c.Height != h.Height || !ok || !bytes.Equal(c.BlockID.Hash, hash[:]) {", "\tif c.Height != h.Height || !ok {")],
    "signedAnySet": [("block/block.go", "\tif !v.Names(h.Validators) {", "\tif false {")],
    "signedSkipsHeaderBasic": [("block/block.go", "\tif err := h.Validate(); err != nil {\n\t\treturn [HashSize]byte{}, err\n\t}\n", "")],
    "signedSkipsCommitBasic": [("block/block.go", "\tif err := c.Validate(); err != nil {\n\t\treturn [HashSize]byte{}, err\n\t}\n", "")],
    "sigNilUnsigned": [("block/block.go", " || len(s.Signature) == 0 || len(s.Signature) > MaxSignatureSize {", " || len(s.Signature) > MaxSignatureSize {")],
    "sigShortAddress": [("block/block.go", "\t\tif len(s.Address) != AddressSize || !s.Time.Valid()", "\t\tif !s.Time.Valid()")],
    "sigAbsentWithFields": [("block/block.go", "\t\tif len(s.Address) != 0 || !s.Time.IsZero() || len(s.Signature) != 0 {", "\t\tif false {")],
    "headerAnyProtocol": [("block/block.go", "\tif h.Block != Protocol || ", "\tif ")],
    "headerAnyProposer": [("block/block.go", " || len(h.Proposer) != AddressSize ||", " ||")],
    "hashNoNanos": [("block/hash.go", "\treturn appendUintField(appendUintField(dst, 1, uint64(t.Seconds)), 2, uint64(t.Nanos))", "\treturn appendUintField(dst, 1, uint64(t.Seconds))")],
    "hashEmptyEmitted": [("block/hash.go", "func appendBytesField(dst []byte, field byte, b []byte) []byte {\n\tif len(b) == 0 {\n\t\treturn dst\n\t}\n", "func appendBytesField(dst []byte, field byte, b []byte) []byte {\n")],
    "hashEmptyPartsOmitted": [("block/hash.go", "\tdst = appendMessageField(dst, 2, partsSize(&id.Parts))\n", "\tif partsSize(&id.Parts) > 0 {\n\t\tdst = appendMessageField(dst, 2, partsSize(&id.Parts))\n\t}\n")],
    "hashLeavesSwapped": [("block/hash.go", "[...][]byte{h.LastCommit, h.Data, h.Validators", "[...][]byte{h.Data, h.LastCommit, h.Validators")],
    "hashOddLeafHashed": [("block/hash.go", "\t\t\t\tleaves[w] = leaves[r]\n", "\t\t\t\tleaves[w] = innerHash(&leaves[r], &leaves[r])\n")],
    "hashNoLeafPrefix": [("block/hash.go", "\tbuf[0] = leafPrefix\n\treturn buf[:1:leafBuffer]", "\tbuf[0] = innerPrefix\n\treturn buf[:1:leafBuffer]")],
    "hashTxNotHashed": [("block/hash.go", "\t\ts := sha256.Sum256(tx)\n", "\t\ts := sha256.Sum256(nil)\n\t\t_ = tx\n")],
    "voteNoLength": [("block/hash.go", "\tdst = appendVarint(dst, uint64(voteSize(chainID, c, t)))\n", "")],
    "voteRoundVarint": [("block/hash.go", "\tdst = appendFixedField(dst, 3, uint64(c.Round))", "\tdst = appendUintField(dst, 3, uint64(c.Round))")],
    "voteNoChainID": [("block/hash.go", "\treturn appendBytesField(dst, 6, chainID)\n}", "\treturn dst\n}")],
    "voteNoTimestamp": [("block/hash.go", "\tdst = appendMessageField(dst, 5, timeSize(t))\n\tdst = appendTime(dst, t)\n", "")],
    "wireFlagWraps": [("block/wire.go", "\tif err != nil || flag > uint64(FlagNil) {", "\tif err != nil {")],
    "wireAnyShape": [("block/wire.go", "\tcase items == absentItems && s.Flag == FlagAbsent:", "\tcase items == absentItems:")],
    "wireRoundWraps": [("block/wire.go", "\tround, err := decodeInt(d, maxInt32)", "\tround, err := decodeInt(d, maxInt64)")],
    "wireNoBudget": [("block/wire.go", "\t\tif !spend(budget, sigCost) {", "\t\tif false {")],
    "wireNoTxBudget": [("block/wire.go", "\t\tif !spend(budget, txCost) {", "\t\tif false {")],
    "blocksWithToIgnored": [("anchor/blocks.go", "\tif withTo && len(picked) < x.cfg.MaxBlocks", "\tif false && len(picked) < x.cfg.MaxBlocks")],
    "blocksWithToAlways": [("anchor/blocks.go", "\tif withTo && len(picked) < x.cfg.MaxBlocks", "\tif len(picked) < x.cfg.MaxBlocks")],
    "blocksWithToTwice": [("anchor/blocks.go", " && (len(picked) == 0 || picked[len(picked)-1].height != to) {", " {")],
    "blocksWithToPastCount": [("anchor/blocks.go", " && len(picked) < x.cfg.MaxBlocks && (len(picked) == 0 ||", " && (len(picked) == 0 ||")],
    "throughNoTail": [("snapstart/blocks.go", "\tif p.Last == to && (len(p.Blocks) == 0 || p.Blocks[len(p.Blocks)-1].Header.Height != to) {", "\tif false {")],
}
MUTANTS.update(VERIFIER_MUTANTS)
PACKAGES.update({name: DIFF for name, e in VERIFIER_MUTANTS.items() if e[0][0].startswith("block/")})
PACKAGES.update({name: "./block/" for name in ("sigAbsentWithFields", "wireFlagWraps", "wireAnyShape", "wireRoundWraps", "verifyOddBlockID", "wireNoBudget", "wireNoTxBudget")})
PACKAGES.update({name: "anchor:TestBlocks.*" for name in VERIFIER_MUTANTS if name.startswith("blocksWithTo")})
PACKAGES["throughNoTail"] = "follow:TestHTTPBlocks"
PACKAGES["followAppHashFirst"] = "follow:Test(UnsignedStateIsNotWithholding|CatchUpIgnoresUnsignedHeaders|RefusesBadBlocks)"
PACKAGES["followNoCommitCheck"] = "follow:Test(RefusesBadBlocks|UnsignedStateIsNotWithholding|CatchUpIgnoresUnsignedHeaders)"
PACKAGES["followBlockBelowLedger"] = "follow:Test(AppliedBlocksAreRefused|RefusesBadBlocks)"

FIRST_ACCESS_MUTANTS = {
    "tunnelFirstNoExpire": [("agent/tunnel/tunnel.go", "\t\tif first && p != nil {\n\t\t\tp.ExpireCurrentKeypairs()\n\t\t}\n", "\t\t_ = p\n")],
    "tunnelFirstAlways": [("agent/tunnel/tunnel.go", "\tfirst := !t.known[i]\n", "\tfirst := true\n")],
    "tunnelForgetsKnown": [("agent/tunnel/tunnel.go", "\t\tt.known[i] = true\n\t\tt.kick(&e.WireGuard)\n", "\t\tt.kick(&e.WireGuard)\n")],
    "tunnelApplyForgetsKnown": [("agent/tunnel/tunnel.go", "\t\t\tknown[j] = t.known[i]\n", "")],
    "tunnelBookNotKnown": [("agent/tunnel/tunnel.go", "\t\t\tknown[j] = t.peer(&add, &cur[j])\n\t\t\tj++\n", "\t\t\tt.peer(&add, &cur[j])\n\t\t\tj++\n")],
    "tunnelNoRetry": [("agent/tunnel/tunnel.go", "\t\tif first {\n\t\t\tt.retryAfter(&e.WireGuard)\n\t\t}\n", "")],
    "tunnelFirstExpiresLive": [("agent/tunnel/tunnel.go", "\t\t\tif last := t.reached(&e.WireGuard, time.Now()); !last.IsZero() {\n", "\t\t\tif last := t.reached(&e.WireGuard, time.Now()); false && !last.IsZero() {\n")],
    "tunnelFirstOverwritesLive": [("agent/tunnel/tunnel.go", "\"\\nupdate_only=true\\n\" + t.keepalive); err != nil {", "\"\\nupdate_only=true\\nendpoint=\" + e.Addr + \"\\n\" + t.keepalive); err != nil {")],
    "tunnelLiveAnyAge": [("agent/tunnel/tunnel.go", "!s.Last.IsZero() && age >= 0 && age < device.RejectAfterTime", "!s.Last.IsZero() && age == age")],
    "tunnelReachedByRx": [("agent/tunnel/tunnel.go", "\t\treturn s.Last\n\t}\n\treturn time.Time{}\n}\n", "\t\treturn s.Last\n\t}\n\tif s.Last.IsZero() && s.Rx != 0 {\n\t\treturn now\n\t}\n\treturn time.Time{}\n}\n")],
    "tunnelLiveReportsNow": [("agent/tunnel/tunnel.go", "\t\t\t\t\tlive[n] = last\n", "\t\t\t\t\tlive[n] = time.Now()\n")],
    "tunnelLiveNoKeepalive": [("agent/tunnel/tunnel.go", "\"\\nupdate_only=true\\n\" + t.keepalive); err != nil {", "\"\\nupdate_only=true\\n\"); err != nil {")],
    "tunnelUnsortedSnapshot": [("agent/tunnel/tunnel.go", "\t\t\tslices.SortFunc(t.fstats, func(a, b Stat) int { return bytes.Compare(a.WireGuard[:], b.WireGuard[:]) })\n\t\t\ttook = true\n", "\t\t\ttook = true\n")],
    "tunnelStaleKeepsOrder": [("agent/tunnel/tunnel.go", "t.view, t.retries = nil, nil, nil, nil, t.retries[:0]\n\tt.sortPeers()\n", "t.view, t.retries = nil, nil, nil, nil, t.retries[:0]\n")],
    "tunnelPeersNotSorted": [("agent/tunnel/tunnel.go", "\tt.peers, t.known = c.Peers, known\n\tt.sortPeers()\n", "\tt.peers, t.known = c.Peers, known\n")],
    "tunnelStatsPerPeer": [("agent/tunnel/tunnel.go", "\t\tif first && !took {\n", "\t\tif first || took && false {\n")],
    "reachHeldNotSeen": [("agent/reach/reach.go", "if b, ok := w.best[w.ids[j]]; ok && !last.IsZero() {", "if b, ok := w.best[w.ids[j]]; ok && false && !last.IsZero() {")],
    "reachHeldSeenAtInstall": [("agent/reach/reach.go", "\t\t\tb.seen, b.last = at, last\n", "\t\t\tb.seen, b.last = now, last\n")],
    "reachHeldNoLast": [("agent/reach/reach.go", "\t\t\tb.seen, b.last = at, last\n", "\t\t\tb.seen = at\n")],
    "reachHeldWallClock": [("agent/reach/reach.go", "\t\t\tat := now.Add(last.Sub(now))\n", "\t\t\tat := last.Add(now.Sub(now))\n")],
    "reachHeldFromFuture": [("agent/reach/reach.go", "\t\t\tif at.After(now) {\n\t\t\t\tat = now\n\t\t\t}\n", "")],
    "reachHeldSameInstant": [("agent/reach/reach.go", "\t\tif !st.Last.Equal(b.last) {\n", "\t\tif st.Last != b.last {\n")],
    "reachHeldKeepsSet": [("agent/reach/reach.go", "\t\t\tif at.Before(b.set) {\n\t\t\t\tb.set = at\n\t\t\t}\n", "")],
    "tunnelRetriesAnswered": [("agent/tunnel/tunnel.go", " || t.rstats[k].Rx != 0 {", " {")],
    "tunnelNoRx": [("agent/tunnel/tunnel.go", "\t\t\t\tdst[len(dst)-1].Rx, _ = strconv.ParseUint(v, 10, 64)\n", "")],
    "runNoQueryRetry": [("agent/run/run.go", "\t\t\t\twait = retry.next()\n", "\t\t\t\t_ = retry.next()\n")],
    "backoffNoDouble": [("agent/run/run.go", "\tb.cur = min(max(2*b.cur, b.base), b.max)\n", "\tb.cur = min(b.base, b.max)\n")],
    "backoffNoCap": [("agent/run/run.go", "\tb.cur = min(max(2*b.cur, b.base), b.max)\n", "\tb.cur = max(2*b.cur, b.base)\n")],
    "backoffNoReset": [("agent/run/run.go", "func (b *backoff) reset() { b.cur = 0 }", "func (b *backoff) reset() {}")],
    "configRetryUnchecked": [("agent/config/config.go", "c.Tunnel.Retry <= 0, c.Tunnel.Retry >= Duration(5*time.Second), ", "")],
}
MUTANTS.update(FIRST_ACCESS_MUTANTS)
PACKAGES.update({"tunnelFirstNoExpire": "agent/tunnel:TestFirstEndpointSendsStagedPackets", "tunnelNoRetry": "agent/tunnel:TestHandshakeRetriedForAPeerThatLearnsLate",
                 "runNoQueryRetry": "agent/run:TestFreshAtStart", "configRetryUnchecked": "agent/config:Test.*"})
PACKAGES.update({name: "agent/tunnel:TestEndpointOnALiveSessionKeepsIt" for name in ("tunnelFirstAlways", "tunnelForgetsKnown", "tunnelApplyForgetsKnown", "tunnelBookNotKnown", "tunnelRetriesAnswered", "tunnelNoRx")})
PACKAGES.update({name: "agent/run:TestBackoff" for name in ("backoffNoDouble", "backoffNoCap", "backoffNoReset")})
PACKAGES["tunnelStaleKeepsOrder"] = "agent/tunnel:TestSetEndpoint.*"
PACKAGES.update({name: "agent/tunnel:Test(FirstEndpoint|LaterEndpoint|EndpointOnALiveSessionKeepsIt|ReplayedInitiation).*" for name in ("tunnelForgetsKnown", "tunnelApplyForgetsKnown", "tunnelBookNotKnown", "tunnelFirstAlways", "tunnelFirstExpiresLive", "tunnelFirstOverwritesLive", "tunnelLiveAnyAge", "tunnelReachedByRx", "tunnelLiveReportsNow", "tunnelUnsortedSnapshot", "tunnelPeersNotSorted", "tunnelLiveNoKeepalive", "tunnelStatsPerPeer")})
PACKAGES["reachHeldNotSeen"] = "agent/reach:Test.*"
PACKAGES.update({name: "agent/reach:TestPairThePeerReachedFirst.*" for name in ("reachHeldSeenAtInstall", "reachHeldNoLast", "reachHeldKeepsSet", "reachHeldFromFuture", "reachHeldSameInstant")})
PACKAGES["reachHeldWallClock"] = "agent/reach:TestLeftPairCounts.*"
PINNED_MUTANTS = {
    "pinnedAnyHead": [("follow/pinned.go", "\t\tif hash != want && a == aimExact {", "\t\tif false && a == aimExact {")],
    "pinnedRootUnchecked": [("follow/pinned.go", "\tif hash != want {\n\t\tif f.signed(l, top) {", "\tif false {\n\t\tif f.signed(l, top) {")],
    "pinnedRootUnsigned": [("follow/pinned.go", "\t\tif f.signed(l, top) {\n\t\t\treturn n, nil, ErrRoot", "\t\tif true {\n\t\t\treturn n, nil, ErrRoot")],
    "pinnedTrustedAtStart": [("follow/pinned.go", "\tif int64(l.Height()) >= root.Height {\n\t\tp.verdict.Store(&verdict{standing: Trusted})", "\tif true {\n\t\tp.verdict.Store(&verdict{standing: Trusted})")],
    "pinnedLedgerNoAge": [("follow/pinned.go", "\tif p.f.now().Sub(time.Unix(int64(p.since()), 0)) >= p.f.trust {", "\tif p.f.now().Sub(time.Unix(int64(p.since()), 0)) > 2*p.f.trust {")],
    "pinnedRootNoAge": [("follow/pinned.go", "\t\tif p.f.now().Sub(time.Unix(top.Time.Seconds, 0)) >= p.f.trust {", "\t\tif p.f.now().Sub(time.Unix(top.Time.Seconds, 0)) > 2*p.f.trust {")],
    "pinnedRefusalForgotten": [("follow/pinned.go", "\tcase Refused:\n\t\treturn v.refusal\n", "")],
    "pinnedSkipsRoot": [("follow/pinned.go", "\tif err := p.trusted(ctx); err != nil {\n\t\treturn fresh.Head{}, err\n\t}\n", "")],
    "pinnedEmptyHeadUnchecked": [("follow/pinned.go", "\t\tif err := f.check(l, top, &ceiling, &hash, to.Height, prev); err != nil {\n\t\t\treturn n, nil, err\n\t\t}\n", "\t\t_ = prev\n")],
    "pinnedWithheldNotDiverged": [("follow/pinned.go", "\tif withheld == len(p.sources) && a != aimRoot {", "\tif false {")],
    "pinnedRootDivergesOnWithheld": [("follow/pinned.go", "\tif withheld == len(p.sources) && a != aimRoot {", "\tif withheld == len(p.sources) {")],
    "pinnedRootInLedger": [("follow/pinned.go", "\t\ttop, err = p.reach(ctx, p.f.catch, p.root, aimRoot)", "\t\ttop, err = p.reach(ctx, p.f.l, p.root, aimRoot)")],
    "pinnedConflictRefusesAtOnce": [("follow/pinned.go", "\tif slices.Contains(p.conflict, false) {", "\tif false {")],
    "pinnedBehindAnyHash": [("follow/pinned.go", "\tif hash, ok := h.Hash(); !ok || hash != to.Hash {", "\tif _, ok := h.Hash(); !ok {")],
    "pinnedBehindUnsigned": [("follow/pinned.go", "\tif !f.signed(l, d) {\n\t\treturn nil, ErrSource", "\tif false {\n\t\treturn nil, ErrSource")],
    "pinnedBehindAnyState": [("follow/pinned.go", "\tif own := l.State().AppHash(); !bytes.Equal(h.AppHash, own[:]) {\n\t\treturn nil, ErrBlock", "\tif own := l.State().AppHash(); len(own) < 0 {\n\t\treturn nil, ErrBlock")],
    "pinnedBehindAnyTime": [("follow/pinned.go", " || uint64(t) > l.Time() {\n\t\treturn nil, ErrSource", " {\n\t\treturn nil, ErrSource")],
    "pinnedBehindRefused": [("follow/pinned.go", "\t\ttop, err = p.behind(ctx, &to)", "\t\terr = ErrBlock")],
    "pinnedEquivocationCounted": [("follow/pinned.go", "\tif to.Height == p.last.Height || ahead && p.disputed(ctx, &to) {", "\tif ahead && p.disputed(ctx, &to) {")],
    "pinnedConflictsUncounted": [("follow/pinned.go", "\t\tp.ignored.Add(1)\n", "")],
    "pinnedReopenForgetsRoot": [("follow/pinned.go", "\tif int64(l.Height()) == root.Height {\n\t\tp.last, p.lastTime = root, l.Time()\n\t}\n", "")],
    "followImportsComet": [("follow/follow.go", "\t\"github.com/crn4/writ/block\"\n", "\t_ \"github.com/cometbft/cometbft/types\"\n\t\"github.com/crn4/writ/block\"\n")],
    "fatalNoRoot": [("follow/follow.go", " ||\n\t\terrors.Is(err, ErrRoot) || errors.Is(err, ErrOld)", " ||\n\t\terrors.Is(err, ErrOld)")],
}
MUTANTS.update(PINNED_MUTANTS)
PACKAGES.update({name: "follow:TestPinned(Root|RefusalSticks|UnsignedTrustedBlock|LedgerPastTheTrustedBlock|Ages|Heads|HeadMustBeSigned|Withheld|Config|RootConflictFromOneSource|ReopenAtABlockWithTransactions)" for name in PINNED_MUTANTS if name.startswith("pinned")})
PACKAGES.update({"fatalNoRoot": "follow:Test(Fatal|PinnedRefusalSticks)",
                 "followImportsComet": "follow:TestIOSBuildGate"})

CLIMB_MUTANTS = {
    "followNoDrift": [("follow/follow.go", "\tif err := f.ahead(h.Time); err != nil {\n\t\treturn err\n", "\tif err := f.ahead(h.Time); false && err != nil {\n\t\treturn err\n")],
    "pinnedBehindNoDrift": [("follow/pinned.go", "\tif err := f.ahead(h.Time); err != nil {\n\t\treturn nil, err", "\tif err := f.ahead(h.Time); false && err != nil {\n\t\treturn nil, err")],
    "driftLoose": [("follow/follow.go", "\t\tif t.After(timeOf(f.now().Add(f.drift))) {", "\t\tif t.After(timeOf(f.now().Add(2 * f.drift))) {")],
    "pinnedNoDriftConfig": [("follow/pinned.go", " || trust <= 0 || drift <= 0 {", " || trust <= 0 {")],
    "climbSkipsTrust": [("follow/climb.go", "\tif err := p.trusted(ctx); err != nil {\n\t\treturn false, err\n\t}\n\tfrom := p.f.l.Height()", "\tfrom := p.f.l.Height()")],
    "climbAnyHeight": [("follow/climb.go", "\tif height < 1 || height > 1<<62 {\n\t\treturn false, ErrBlock", "\tif height < 0 {\n\t\treturn false, ErrBlock")],
    "climbFatalNotRefused": [("follow/climb.go", "\t\tif Fatal(err) {\n\t\t\treturn moved, p.refuse(err)", "\t\tif Fatal(err) {\n\t\t\treturn moved, err")],
    "climbLastNotSet": [("follow/climb.go", "\tp.last, p.lastTime = to, uint64(top.Time.Seconds)\n\treturn true, nil", "\treturn true, nil")],
    "climbNoDispute": [("follow/climb.go", "\tif p.disputed(ctx, &to) {", "\tif false && p.disputed(ctx, &to) {")],
    "climbOpenAsExact": [("follow/pinned.go", "\t\tif a == aimOpen {\n\t\t\twant = hash\n\t\t}\n", "")],
    "climbOpenUnchecked": [("follow/pinned.go", "\t\tif hash != want && a == aimExact {", "\t\tif a == aimOpen {\n\t\t\treturn n0(l, top)\n\t\t}\n\t\tif hash != want && a == aimExact {"),
                           ("follow/pinned.go", "func (f *replay) signed(", "func n0(l *ledger.Ledger, top *Delivered) (int, *block.Header, error) {\n\tif err := l.Tick(uint64(top.Header.Height), uint64(top.Header.Time.Seconds)); err != nil {\n\t\treturn 0, nil, err\n\t}\n\treturn 0, &top.Header, nil\n}\n\nfunc (f *replay) signed(")],
    "disputeAnyBlock": [("follow/climb.go", "\t_, err = block.VerifySigned(p.f.chainID, &d.Header, &d.Commit, p.f.head)\n\treturn err == nil\n", "\t_ = block.VerifySigned\n\treturn true\n")],
    "disputeAppliedSet": [("follow/climb.go", "\t_, err = block.VerifySigned(p.f.chainID, &d.Header, &d.Commit, p.f.head)\n\treturn err == nil\n", "\t_ = block.VerifySigned\n\treturn p.f.signed(p.f.l, d)\n")],
    "headNotDisputed": [("follow/pinned.go", " || ahead && p.disputed(ctx, &to) {", " || ahead && false && p.disputed(ctx, &to) {")],
    "headSetNotKept": [("follow/follow.go", "\tif k == top.Height {\n\t\tf.head = vals\n\t}\n", "")],
    "disputeSameSource": [("follow/climb.go", "p.sources[(p.next+1)%len(p.sources)]", "p.sources[p.next]")],
    "disputeAlone": [("follow/climb.go", "\tif len(p.sources) < 2 {\n\t\treturn false", "\tif len(p.sources) < 1 {\n\t\treturn false")],
    "disputeUnbounded": [("follow/climb.go", "\t\tctx, cancel = context.WithTimeout(ctx, p.witness)\n", "\t\tctx, cancel = context.WithCancel(ctx)\n")],
    "disputeAnyHeight": [("follow/climb.go", "!ok || d.Header.Height != to.Height || hash == to.Hash", "!ok || hash == to.Hash")],
    "resumeAnyHeight": [("follow/climb.go", " || t.Height < 1 || t.Height != int64(p.f.l.Height()) {", " || t.Height < 1 {")],
    "resumePending": [("follow/climb.go", "v.standing != Trusted || p.last.Height != 0", "v == nil || p.last.Height != 0")],
    "resumeTwice": [("follow/climb.go", "v.standing != Trusted || p.last.Height != 0", "v.standing != Trusted")],
    "untilWaitsOutFatal": [("follow/climb.go", "\t\t\tif Fatal(err) {\n\t\t\t\treturn Trust{}, err", "\t\t\tif false {\n\t\t\t\treturn Trust{}, err")],
    "untilBusy": [("follow/climb.go", "\t\tcase <-time.After(poll):\n", "\t\tdefault:\n")],
    "untilEarly": [("follow/climb.go", "\t\tif err == nil && h >= need {", "\t\tif err == nil {")],
    "targetMax": [("follow/tip.go", "heads[min((n-1)/3, len(heads)-1)]", "heads[0]")],
    "targetBelow": [("follow/tip.go", "heads[min((n-1)/3, len(heads)-1)]", "heads[min((n-1)/3, len(heads)-1)] - 1")],
    "targetSafer": [("follow/tip.go", "heads[min((n-1)/3, len(heads)-1)]", "heads[min((n-1)/3+1, len(heads)-1)]")],
    "targetWaitsAll": [("follow/tip.go", "\t\tif len(heads) >= need {", "\t\tif len(heads) >= need+n {")],
    "targetCountsZero": [("follow/tip.go", "\t\t\tif h > 0 {\n\t\t\t\theads = append(heads, h)", "\t\t\tif h >= 0 {\n\t\t\t\theads = append(heads, h)")],
    "targetUnbounded": [("follow/tip.go", "\t\t\tif err != nil || h < 1 || h > 1<<62 {\n\t\t\t\th = 0", "\t\t\tif err != nil || h < 1 {\n\t\t\t\th = 0")],
    "targetNoTimeout": [("follow/tip.go", "\tctx, cancel := context.WithTimeout(ctx, timeout)\n", "\tctx, cancel := context.WithCancel(ctx)\n")],
    "statusUnbounded": [("follow/tip.go", "\tif err != nil || h < 1 || h > 1<<62 {\n\t\treturn 0, ErrAnswer", "\tif err != nil || h < 1 {\n\t\treturn 0, ErrAnswer")],
    "statusZero": [("follow/tip.go", "\tif err != nil || h < 1 || h > 1<<62 {\n\t\treturn 0, ErrAnswer", "\tif err != nil || h < 0 || h > 1<<62 {\n\t\treturn 0, ErrAnswer")],
    "tipNoLimit": [("follow/tip.go", "\tif int64(len(body)) > t.max {", "\tif false {")],
    "tipAnyStatus": [("follow/tip.go", "\tif res.StatusCode != http.StatusOK {\n\t\treturn 0, errors.New(\"follow: status: \"", "\tif false {\n\t\treturn 0, errors.New(\"follow: status: \"")],
    "savedAnyRoot": [("follow/saved.go", "r == 0 || r > 1<<62 || ", "")],
    "savedAnyHead": [("follow/saved.go", "h > 1<<62 || d.FixedBytes(s.Head.Hash[:])", "d.FixedBytes(s.Head.Hash[:])")],
    "savedAnyVersion": [("follow/saved.go", "err != nil || v != savedVersion {", "err != nil || v > 1<<62 {")],
    "savedTrailing": [("follow/saved.go", " || d.Done() != nil {\n\t\treturn Saved{}, ErrSaved", " {\n\t\treturn Saved{}, ErrSaved")],
    "boundAnyRoot": [("follow/saved.go", "saved == nil || saved.Root == root || root.Height > int64(l.Height())", "true")],
    "boundAtLedgerHeight": [("follow/saved.go", "root.Height > int64(l.Height())", "root.Height >= int64(l.Height())")],
    "savedPending": [("follow/saved.go", "\tif st, _ := p.Standing(); st != Trusted {\n\t\treturn prev\n\t}\n", "")],
    "bindKeepsFresh": [("agent/chain/chain.go", "[]string{freshPath, dir, headPath}", "[]string{dir, headPath}")],
    "chainNoRebuild": [("agent/chain/chain.go", "\tif follow.Bound(l, root, have) == nil {", "\tif true || follow.Bound(l, root, have) == nil {")],
    "chainDamagedTrusted": [("agent/chain/chain.go", "\t\tsaved, have = follow.Saved{}, &follow.Saved{}\n", "\t\tsaved = follow.Saved{Root: root}\n")],
    "cliNoBound": [("agent/clichain/clichain.go", "\tcase err == nil:\n\t\thave = &saved\n", "\tcase err == nil:\n")],
    "cliTrustBelow": [("cli/chain.go", "\tif h <= l.Height() {", "\tif h < l.Height() {")],
    "chainKeysStale": [("agent/chain/live.go", "\tif h == l.rostered && trusted == l.unpinned {\n\t\treturn nil", "\tif true || h == l.rostered && trusted == l.unpinned {\n\t\treturn nil")],
    "chainHeadNotSaved": [("agent/chain/chain.go", "\t\tif err := follow.SaveSaved(c.headPath, next); err != nil {", "\t\tif err := error(nil); err != nil {")],
    "chainTrustedEmpty": [("agent/chain/chain.go", "\tif last.Height < 1 {\n\t\treturn 0, [32]byte{}, follow.ErrBlock", "\tif false {\n\t\treturn 0, [32]byte{}, follow.ErrBlock")],
    "agentImportsComet": [("agent/chain/chain.go", "\t\"github.com/crn4/writ/follow\"\n", "\t\"github.com/crn4/writ/follow\"\n\t_ \"github.com/cometbft/cometbft/types\"\n")],
    "classifyFatalUnreachable": [("agent/clichain/clichain.go", "\tcase follow.Fatal(err):\n\t\treturn err\n", "")],
    "classifyNoHint": [("agent/clichain/clichain.go", "\tcase errors.Is(err, follow.ErrOld), errors.Is(err, follow.ErrExpired):", "\tcase errors.Is(err, follow.ErrOld):")],
    "configNoHeadTimeout": [("agent/config/config.go", "!pos(l.TrustPeriod, l.ClockDrift, l.Timeout, l.HeadTimeout), l.HeadTimeout > l.Timeout,", "!pos(l.TrustPeriod, l.ClockDrift, l.Timeout),")],
    "configNoStatusLimit": [("agent/config/config.go", " l.MaxAnswer < 1, l.MaxStatus < 1,", " l.MaxAnswer < 1,")],
}
MUTANTS.update(CLIMB_MUTANTS)
PACKAGES.update({name: "follow:Test(Climbs(SparseBlocks|InPages)|Climb(TimeoutIsNotAMissingBlock|AsksASecondSource|FromBelowTheRoot)|QuietChainClimbsInOneRequest|NonEmptyHead|LaggingHeadIsIgnored|RefusesBadBlocks|HeadWithinTheDrift|TimeRisesWithinAPage|UnsignedStateIsNotWithholding|AppliedBlocksAreRefused|BlocksWithinOneSecond|WithheldBlocks|KeepsBlocksBeforeABadOne|UnreachableSourcesRotate|Resume|FirstSourceIsRandom|Target|DecodeStatus|HTTPTip|Until|Saved|Bound|DisputedHeads|PinnedSaved|HTTPBlocks|DecodePage.*|Fatal|Root|Pinned(Root|RefusalSticks|UnsignedTrustedBlock|LedgerPastTheTrustedBlock|Ages|Heads|HeadMustBeSigned|Withheld|Config|RootConflictFromOneSource|ReopenAtABlockWithTransactions|HeadsWithinTheDrift))" for name in CLIMB_MUTANTS})
PACKAGES.update({name: "agent/chain:Test.*" for name in ("chainKeysStale", "chainHeadNotSaved", "chainTrustedEmpty", "chainNoRebuild", "chainDamagedTrusted", "bindKeepsFresh")})
PACKAGES.update({"cliNoBound": "agent/clichain:TestFollowRefusesAnUncheckableTrustedBlock", "cliTrustBelow": "./cli/"})
PACKAGES.update({"agentImportsComet": "follow:TestBinariesWithoutComet", "classifyFatalUnreachable": "agent/clichain:TestClassify",
                 "classifyNoHint": "agent/clichain:TestClassify", "configNoHeadTimeout": "agent/config:Test.*", "configNoStatusLimit": "agent/config:Test.*"})
PACKAGES.update({name: "follow:Test(Climbs(SparseBlocks|InPages)|Climb(TimeoutIsNotAMissingBlock|AsksASecondSource|FromBelowTheRoot)|QuietChainClimbsInOneRequest|NonEmptyHead|LaggingHeadIsIgnored|RefusesBadBlocks|HeadWithinTheDrift|TimeRisesWithinAPage|UnsignedStateIsNotWithholding|AppliedBlocksAreRefused|BlocksWithinOneSecond|WithheldBlocks|KeepsBlocksBeforeABadOne|UnreachableSourcesRotate|Resume|FirstSourceIsRandom|Target|DecodeStatus|HTTPTip|Until|Saved|Bound|DisputedHeads|PinnedSaved|HTTPBlocks|DecodePage.*|Fatal|Root|Pinned(Root|RefusalSticks|UnsignedTrustedBlock|LedgerPastTheTrustedBlock|Ages|Heads|HeadMustBeSigned|Withheld|Config|RootConflictFromOneSource|ReopenAtABlockWithTransactions|HeadsWithinTheDrift))" for name in FOLLOW_MUTANTS if name in MUTANTS and MUTANTS[name][0][0].startswith(("follow/", "snapstart/"))})
PACKAGES.update({name: "follow:Test(Climbs(SparseBlocks|InPages)|Climb(TimeoutIsNotAMissingBlock|AsksASecondSource|FromBelowTheRoot)|QuietChainClimbsInOneRequest|NonEmptyHead|LaggingHeadIsIgnored|RefusesBadBlocks|HeadWithinTheDrift|TimeRisesWithinAPage|UnsignedStateIsNotWithholding|AppliedBlocksAreRefused|BlocksWithinOneSecond|WithheldBlocks|KeepsBlocksBeforeABadOne|UnreachableSourcesRotate|Resume|FirstSourceIsRandom|Target|DecodeStatus|HTTPTip|Until|Saved|Bound|DisputedHeads|PinnedSaved|HTTPBlocks|DecodePage.*|Fatal|Root|Pinned(Root|RefusalSticks|UnsignedTrustedBlock|LedgerPastTheTrustedBlock|Ages|Heads|HeadMustBeSigned|Withheld|Config|RootConflictFromOneSource|ReopenAtABlockWithTransactions|HeadsWithinTheDrift))" for name in PINNED_MUTANTS if name.startswith("pinned")})
PACKAGES["followFirstSourceFixed"] = "follow:TestFirstSourceIsRandom"

PHONE_MUTANTS = {
    "phoneKeepsForeignLedger": [("agent/mobile/root.go", "err == nil && r.identity == id {", "err == nil || r.identity == id {")],
    "phoneLowerTrustTaken": [("agent/mobile/root.go", "\tif saved.Height == 0 || n.TrustHeight > ledger && n.TrustHeight > uint64(saved.Height) {", "\tif saved.Height == 0 || n.TrustHeight > ledger && n.TrustHeight >= uint64(saved.Height) {")],
    "phoneNewTrustIgnored": [("agent/mobile/root.go", "\tif saved.Height == 0 || n.TrustHeight > ledger && n.TrustHeight > uint64(saved.Height) {", "\tif false {")],
    "phoneTrustBelowLedger": [("agent/mobile/root.go", "\tif saved.Height == 0 || n.TrustHeight > ledger && n.TrustHeight > uint64(saved.Height) {", "\tif saved.Height == 0 || n.TrustHeight > uint64(saved.Height) {")],
    "phonePackageWritesRoot": [("agent/mobile/root.go", "r.identity == id {\n\t\treturn r, false, nil\n", "r.identity == id {\n\t\tr.trust = trustFor(n, r.trust, 0)\n\t\treturn r, false, saveRoot(dir, &r)\n")],
    "phonePackageNotToFollower": [("agent/mobile/mobile.go", "follow.NewPinned(c.l, c.trust, ", "follow.NewPinned(c.l, c.root.trust, ")],
    "phonePackageIgnoredAtStart": [("agent/mobile/mobile.go", "\tc.trust = trustFor(n, r.trust, c.l.Height())\n", "\tc.trust = r.trust\n\tif c.trust.Height == 0 {\n\t\tc.trust = follow.Trust{Height: int64(n.TrustHeight), Hash: n.TrustHash}\n\t}\n")],
    "phoneFreshRootTakesPackage": [("agent/mobile/root.go", "\tr := root{identity: id}\n", "\tr := root{identity: id, trust: follow.Trust{Height: int64(n.TrustHeight), Hash: n.TrustHash}}\n")],
    "phoneNoUnverifiedRoot": [("agent/mobile/root.go", "\tif saved.Height == 0 || n.TrustHeight > ledger", "\tif n.TrustHeight > ledger")],
    "phoneUnverifiedKept": [("agent/mobile/root.go", "return r.trust.Height == 0 && ledger > 0 }", "return false }")],
    "phoneRootZeroWithHash": [("agent/mobile/root.go", " || h == 0 && r.trust.Hash != [32]byte{}", "")],
    "phoneIdentityNoWireGuard": [("agent/mobile/root.go", "\th.Write(wg[:])\n", "\t_ = wg\n")],
    "phoneEndpointAnyPeer": [("agent/mobile/mobile.go", "if s := e.key.Load(); s != nil && *s == *key {", "if s := e.key.Load(); s != nil {")],
    "phoneAnswerUnbounded": [("agent/mobile/settings.go", " || s.MaxAnswer > 64<<20 ||", " ||")],
    "phoneWakeKeepsTunnel": [("agent/mobile/mobile.go", "\tc.d.Lapse()\n", "")],
    "phoneNoRoundRetry": [("agent/mobile/mobile.go", "return r.force.Swap(false) || retry || r.g.Due(applied)", "return r.force.Swap(false) || retry && false || r.g.Due(applied)")],
    "phoneServerAnyPeer": [("agent/mobile/mobile.go", "\t\tif id(peers[j].Node) == server {", "\t\tif id(peers[j].Node) == server || true {")],
    "phoneForgetsHead": [("agent/mobile/mobile.go", "\tif last == c.root.trust {\n", "\tif true {\n")],
    "phoneRefusalIgnored": [("agent/mobile/mobile.go", "st == follow.Refused {\n\t\treturn false, err", "st == follow.Refused && false {\n\t\treturn false, err")],
    "bundleAnyAddress": [("bundle/bundle.go", "err != nil || a != n.Address {", "err != nil || a != n.Address && false {")],
    "bundleAnyName": [("bundle/bundle.go", "\tif !validName(b.Server.Name, b.Network) {", "\tif false {")],
    "bundleAnyEndpoint": [("bundle/bundle.go", "err != nil || !endpoint.Valid(n.Endpoint) {", "err != nil || !endpoint.Valid(n.Endpoint) && false {")],
    "cliBundleAnyFact": [("cli/bundle.go", "if !found || s.Fact(f).Kind != state.FactNode || !s.FactInForce(f, e.chainTime(l)) {", "if !found {")],
    "cliBundleNoHead": [("cli/bundle.go", "\tif head.Height == 0 {\n\t\treturn nil, nil, errNoHead", "\tif false {\n\t\treturn nil, nil, errNoHead")],
}
MUTANTS.update(PHONE_MUTANTS)
PACKAGES.update({name: "agent/mobile:Test(StartingOver|PackageNever|TrustFor|BogusFirst|DecodeRoot|Unverified).*" for name in ("phoneLowerTrustTaken", "phoneNewTrustIgnored", "phoneTrustBelowLedger", "phonePackageWritesRoot", "phoneFreshRootTakesPackage", "phoneNoUnverifiedRoot", "phoneUnverifiedKept", "phoneRootZeroWithHash")})
PACKAGES.update({name: "agent/mobile:TestPhoneBackAfterTheTrustingPeriod" for name in ("phonePackageNotToFollower", "phonePackageIgnoredAtStart")})
PACKAGES.update({"phoneKeepsForeignLedger": "agent/mobile:Test(StartingOver|PackageNever|TrustFor|BogusFirst|DecodeRoot|Unverified).*", "phoneIdentityNoWireGuard": "agent/mobile:TestStartingOver",
                 "phoneEndpointAnyPeer": "agent/mobile:TestEndpointOnlyForTheServer", "phoneAnswerUnbounded": "agent/mobile:TestSettings",
                 "phoneWakeKeepsTunnel": "agent/mobile:TestPhone", "phoneNoRoundRetry": "agent/mobile:TestRoundRetry", "phoneServerAnyPeer": "agent/mobile:TestServerKeyByNode", "phoneForgetsHead": "agent/mobile:TestPhone",
                 "phoneRefusalIgnored": "agent/mobile:TestPhoneRefusesForgedHistory",
                 "bundleAnyAddress": "./bundle/", "bundleAnyName": "./bundle/", "bundleAnyEndpoint": "./bundle/",
                 "cliBundleAnyFact": "cli:TestChainBundle", "cliBundleNoHead": "cli:TestChainBundle"})

STATUS_MUTANTS = {
    "statusConfigUnchecked": [("agent/config/config.go", "\t\t!c.Pool.valid(), !c.Member.valid(), !c.Status.valid():", "\t\t!c.Pool.valid(), !c.Member.valid():")],
    "statusSocketAnyDepth": [("agent/config/config.go", "filepath.Dir(filepath.Dir(s.Socket)) == filepath.Clean(RunDir)", "strings.HasPrefix(s.Socket, RunDir)")],
    "statusNoDirCheck": [("agent/statusd/statusd.go", "\tif err := control.CheckDir(dir); err != nil {", "\tif err := control.CheckDir(dir); false && err != nil {")],
    "statusRemovesAnyFile": [("agent/statusd/statusd.go", "\t\tif info.Mode()&os.ModeSocket == 0 {", "\t\tif info.Mode()&os.ModeSocket == 0 && false {")],
    "statusUnlinksOnClose": [("agent/statusd/statusd.go", "\tl.SetUnlinkOnClose(false)\n", "")],
    "statusOwnerOnly": [("agent/statusd/statusd.go", "os.Chmod(path, 0o600)", "os.Chmod(path, 0o666)")],
    "statusAnyPeer": [("agent/statusd/statusd.go", "return err == nil && (uid == 0 || uid == s.cfg.Reader)", "return err == nil && (uid == 0 || uid == s.cfg.Reader || true)")],
    # statusNoSendBuffer is caught on macOS only: the default Linux send buffer of a unix stream socket already holds the test's answer
    "statusNoSendBuffer": [("agent/statusd/statusd.go", "\t\tuc.SetWriteBuffer(2*len(b) + spare)\n", "\t\t_ = uc\n")],
    "statusNoWriteDeadline": [("agent/statusd/statusd.go", "\tif w := time.Now().Add(s.cfg.Write); w.Before(end) {\n\t\tc.SetWriteDeadline(w)\n\t}\n", "")],
    "statusTimeoutIgnored": [("agent/statusd/statusd.go", "; w.Before(end) {", "; true {")],
    "statusReaderByName": [("agent/statusd/statusd.go", "\tif uid, err := strconv.ParseUint(name, 10, 32); err == nil {", "\tif uid, err := strconv.ParseUint(name, 10, 32); false && err == nil {")],
    "statusNoCap": [("agent/statusd/statusd.go", "\t\tdefault:\n\t\t\tc.Close()\n", "\t\tdefault:\n\t\t\tgo s.answer(c)\n")],
    "statusErrorUncut": [("agent/statusd/statusd.go", "\tif len(st.Error) > maxError {", "\tif false {")],
    "statusNullPeers": [("agent/statusd/statusd.go", "\tif st.Peers == nil {\n\t\tst.Peers = []Peer{}\n\t}\n", "")],
    "statusNoCache": [("agent/statusd/statusd.go", "\tif s.last != nil && time.Since(s.at) < s.cfg.Refresh {", "\tif false {")],
    "statusCacheForever": [("agent/statusd/statusd.go", "\tif s.last != nil && time.Since(s.at) < s.cfg.Refresh {", "\tif s.last != nil {")],
    "statusForMembers": [("cmd/writ-agent/serve.go", "\tif !serves || path == \"\" {", "\tif path == \"\" {")],
    "daemonFollowErrSticky": [("agent/daemon/daemon.go", "\t\td.errs[0] = err\n", "\t\tif err != nil {\n\t\t\td.errs[0] = err\n\t\t}\n")],
    "daemonRoundErrSticky": [("agent/daemon/daemon.go", "\t\tif d.errs[1] = err; err != nil {", "\t\tif err != nil {\n\t\t\td.errs[1] = err")],
    "publicPeersByKey": [("agent/statusd/peers.go", "\tslices.SortStableFunc(peers, order)\n", "\tslices.SortStableFunc(peers[:0], order)\n")],
    "publicRelayedAny": [("agent/peerview/peerview.go", "out[j].Relayed = strings.HasPrefix(stats[i].Endpoint, relay.TargetPrefix)", "out[j].Relayed = strings.HasPrefix(stats[i].Endpoint, \"\") && relay.TargetPrefix != \"\"")],
    "publicUnknownPeer": [("agent/peerview/peerview.go", "\t\tif !ok {\n\t\t\tcontinue\n\t\t}\n\t\tif !stats", "\t\t_ = ok\n\t\tif !stats")],
    "publicNameAnyAddress": [("agent/peerview/peerview.go", "\tif i, ok := slices.BinarySearchFunc(names, v6, func(n named, k [16]byte) int { return bytes.Compare(n.v6[:], k[:]) }); ok {",
                              "\tif i, _ := slices.BinarySearchFunc(names, v6, func(n named, k [16]byte) int { return bytes.Compare(n.v6[:], k[:]) }); i < len(names) {")],
    "publicDNSAsksParent": [("agent/run/run.go", "\treturn dnsStates[p.dns.Load()]\n}", "\tp.checkDNS()\n\treturn dnsStates[p.dns.Load()]\n}")],
    "dnsNamesNil": [("dns/table.go", "\t\tif t == nil {\n\t\t\treturn\n\t\t}\n\t\tfor i := range t.entries {", "\t\tfor i := range t.entries {")],
    "dnsNamesNoStop": [("dns/table.go", "\t\t\tif !yield(t.fqdn(&t.entries[i]), t.entries[i].v6) {\n\t\t\t\treturn\n\t\t\t}", "\t\t\tyield(t.fqdn(&t.entries[i]), t.entries[i].v6)")],
}
MUTANTS.update(STATUS_MUTANTS)
PACKAGES.update({name: "agent/statusd:Test.*" for name in STATUS_MUTANTS if name.startswith("status")})
PACKAGES.update({"statusConfigUnchecked": "agent/config:Test.*", "statusSocketAnyDepth": "agent/config:Test.*", "statusForMembers": "cmd/writ-agent:TestStatusFile",

                 "daemonFollowErrSticky": "agent/daemon:TestStatusError", "daemonRoundErrSticky": "agent/daemon:TestStatusError",
                 "publicPeersByKey": "agent/statusd:TestJudge.*", "publicRelayedAny": "agent/peerview:Test.*",
                 "publicUnknownPeer": "agent/peerview:Test.*", "publicNameAnyAddress": "agent/peerview:Test.*", "publicDNSAsksParent": "agent/run:TestDNSStateIsReadNotAsked",
                 "dnsNamesNil": "dns:TestNames", "dnsNamesNoStop": "dns:TestNames"})

MAC_GATEWAY_MUTANTS = {
    'pfGwNoTag': [('agent/pf/ruleset.go', '\t\tline("pass in quick on %s inet from %s to ! <writ-local> tag %s no state", r.Tun, params.CarrierGrade, forwardTag)\n', '')],
    'pfGwTagAnySource': [('agent/pf/ruleset.go', 'line("pass in quick on %s inet from %s to ! <writ-local> tag %s no state", r.Tun, params.CarrierGrade, forwardTag)', 'line("pass in quick on %s inet from any to ! <writ-local> tag %s no state", r.Tun, forwardTag)')],
    'pfGwTagToHost': [('agent/pf/ruleset.go', 'line("pass in quick on %s inet from %s to ! <writ-local> tag %s no state", r.Tun, params.CarrierGrade, forwardTag)', 'line("pass in quick on %s inet from %s to any tag %s no state", r.Tun, params.CarrierGrade, forwardTag)')],
    'pfGwFragmentsOut': [('agent/pf/ruleset.go', '\t\tline("block drop out quick on ! %s inet from %s to any fragment", r.Tun, params.CarrierGrade)\n', '')],
    'pfGwV6Out': [('agent/pf/ruleset.go', '\t\tline("block drop out quick on ! %s inet6 from %s to any", r.Tun, r.Network)\n', '')],
    'pfGwNoEgressReassembly': [('agent/pf/ruleset.go', '\t\t\tline("scrub in on %s inet proto { udp icmp } all fragment reassemble", ifc)\n', '\t\t\t_ = ifc\n')],
    'pfNatHookAny': [('agent/pf/parse.go', '\treturn l == "nat-anchor "+hook', '\treturn l != ""')],
    'pfScrubHookAny': [('agent/pf/parse.go', '\treturn strings.HasPrefix(l, "scrub-anchor "+hook)', '\treturn l != ""')],
    'pfForwardsWhenOff': [('agent/pf/pfctl_darwin.go', 'return s.Enabled && s.Filter && s.Nat && s.Scrub', 'return s.Filter && s.Nat && s.Scrub')],
    'pfForwardsNoNat': [('agent/pf/pfctl_darwin.go', 'return s.Enabled && s.Filter && s.Nat && s.Scrub', 'return s.Enabled && s.Filter')],
    'pfGwNatUntagged': [('agent/pf/ruleset.go', 'line("nat on %s inet tagged %s -> (%s:0)", ifc, forwardTag, ifc)', 'line("nat on %s inet from any to any -> (%s:0)", ifc, ifc)')],
    'pfGwNatAliases': [('agent/pf/ruleset.go', 'line("nat on %s inet tagged %s -> (%s:0)", ifc, forwardTag, ifc)', 'line("nat on %s inet tagged %s -> (%s)", ifc, forwardTag, ifc)')],
    'pfGwNoReassembly': [('agent/pf/ruleset.go', '\t\tline("scrub in on %s inet all fragment reassemble", r.Tun)\n', '')],
    'pfGwNoUntaggedTag': [('agent/pf/ruleset.go', '\t\tline("pass in on %s inet from %s to any tag %s no state", r.Tun, params.CarrierGrade, forwardTag)\n', '')],
    'pfGwVirtualOpen': [('agent/pf/ruleset.go', '\t\t\tline("block drop in quick on %s from any to %s", ifc, list([]netip.Prefix{params.CarrierGrade, r.Network}))\n', '\t\t\t_ = ifc\n')],
    'pfGatewayNoTagCheck': [('agent/pf/pfctl_darwin.go', 'return s.Forwards() && strings.Contains(loaded, "tag "+forwardTag)', 'return s.Forwards()')],
    'gwBroadcastAnyInterface': [('agent/clientroute/gateway_darwin.go', 'ok && ifc.Broadcast && !slices.Contains', 'ok && !slices.Contains')],
    'ipv4SuspendUnrecorded': [('agent/forwarding/ipv4.go', '\treturn true, f.mark("0")\n', '\treturn true, nil\n')],
    'ipv4ResumeUnrecorded': [('agent/forwarding/ipv4.go', '\tif err := f.mark("1"); err != nil {\n\t\treturn "", err\n\t}\n', '')],
    'pfGwNoFailClosed': [('agent/pf/ruleset.go', '\t\tline("block drop out quick on ! %s inet from %s to any tagged %s", r.Tun, params.CarrierGrade, forwardTag)\n', '')],
    'pfGwNatUnlinked': [('agent/pf/ruleset.go', '\tif gw != nil && gw.Forward {\n\t\tline("scrub in', '\tif gw != nil {\n\t\tline("scrub in')],
    'pfGwTagUnlinked': [('agent/pf/ruleset.go', '\tif gw != nil && gw.Forward {\n\t\tline("pass in on', '\tif gw != nil {\n\t\tline("pass in on')],
    'pfGwIcmpAnywhere': [('agent/pf/ruleset.go', '\tif gw != nil {\n\t\tto = "self"\n\t}\n', '')],
    'pfGwOwnAfterIcmp': [('agent/pf/ruleset.go', '\tif gw != nil && len(own) > 0 {\n\t\tline("block drop in quick on ! %s from any to %s", r.Tun, list(own))\n\t}\n', ''),
                         ('agent/pf/ruleset.go', '\tif gw == nil && len(own) > 0 {', '\tif len(own) > 0 {')],
    'pfGwNoIsolation': [('agent/pf/ruleset.go', '\t\t\tline("block drop in quick on %s inet from any to ! <writ-local>", ifc)\n', '')],
    'pfGwDHCPAnyPort': [('agent/pf/ruleset.go', 'line("pass in quick on %s inet proto udp from any port 67 to any port 68 no state", ifc)', 'line("pass in quick on %s inet proto udp from any to any no state", ifc)')],
    'pfGwLocalNoSelf': [('agent/pf/ruleset.go', '\ts := []string{"self", "255.255.255.255", "224.0.0.0/4"}', '\ts := []string{"255.255.255.255", "224.0.0.0/4"}')],
    'pfGwLocalNoBroadcasts': [('agent/pf/ruleset.go', '\tfor _, a := range r.Gateway.Broadcasts {\n\t\ts = append(s, a.String())\n\t}\n', '')],
    'gwRulesOff': [('agent/clientroute/apply_darwin.go', '\tif c.Gateway {\n\t\tifcs, err := interfaces()', '\tif false {\n\t\tifcs, err := interfaces()')],
    'gwInterfacesIgnored': [('agent/clientroute/apply_darwin.go', '\t\tif err != nil {\n\t\t\treturn nil, fmt.Errorf("gateway: interfaces: %w", err)', '\t\tif false {\n\t\t\treturn nil, fmt.Errorf("gateway: interfaces: %w", err)')],
    'ipv4ForgetsCrashRecord': [('agent/forwarding/ipv4.go', '\tif !ok || rec.Before == rec.Wrote {', '\tif !ok || true {')],
    'ipv4ReRecordsNever': [('agent/forwarding/ipv4.go', '\tif !ok || rec.Before == rec.Wrote {', '\tif !ok {')],
    'ipv4SuspendOnBefore': [('agent/forwarding/ipv4.go', '\tif err != nil || now == "0" {\n\t\treturn false, err\n\t}\n\tif err := f.k.write("0")', '\tif err != nil || now == "0" || f.rec.Before == "1" {\n\t\treturn false, err\n\t}\n\tif err := f.k.write("0")')],
    'ipv4RestoreFailDropsRecord': [('agent/forwarding/ipv4.go', '\t\tif err := k.write(rec.Before); err != nil {\n\t\t\treturn err\n\t\t}', '\t\tk.write(rec.Before)')],
    'ipv4SuspendMarksFirst': [('agent/forwarding/ipv4.go', '\tif err := f.k.write("0"); err != nil {\n\t\treturn false, err\n\t}\n\treturn true, f.mark("0")\n', '\tif err := f.mark("0"); err != nil {\n\t\treturn false, err\n\t}\n\treturn true, f.k.write("0")\n')],
    'startFailureKeepsLinked': [('cmd/writ-agent/serve.go', '\t\ts.stopped(s.restore() == nil)\n', '')],
    'startFailureAssumesRestored': [('cmd/writ-agent/serve.go', '\t\ts.stopped(s.restore() == nil)\n', '\t\ts.stopped(true)\n')],
    'startInstallsUnready': [('cmd/writ-agent/serve.go', '\tif err == nil {\n\t\tgw, err = s.install()', '\tif true {\n\t\tgw, err = s.install()')],
    'stopAlwaysDropsIsolation': [('cmd/writ-agent/serve.go', '\ts.stopped(err == nil)\n', '\ts.stopped(true)\n')],
    'stopAlwaysKeepsIsolation': [('cmd/writ-agent/serve.go', '\ts.stopped(err == nil)\n', '\ts.stopped(false)\n')],
    'stoppedInverted': [('cmd/writ-agent/gateway_darwin.go', 'rt.unlink(!restored)', 'rt.unlink(restored)')],
    'unlinkKeepsGateway': [('cmd/writ-agent/routes_parent.go', '\tr.cfg.Gateway = gateway\n', '')],
    'unlinkKeepsTunnel': [('cmd/writ-agent/routes_parent.go', '\tr.want.Link = 0\n\tr.cfg.Gateway = gateway\n', '\tr.cfg.Gateway = gateway\n')],
    'tickNoSuspend': [('cmd/writ-agent/serve.go', '\toff, serr := gw.Suspend()', '\toff, serr := false, error(nil)')],
    'tickRecheckAlways': [('cmd/writ-agent/serve.go', '\tif err == nil && ok {\n\t\twas, err := gw.Recheck()', '\tif true || ok {\n\t\twas, err := gw.Recheck()')],
    'tickSuspendsOnPfError': [('cmd/writ-agent/serve.go', '\t\tif s.failed++; s.failed < s.unread {', '\t\tif s.failed++; false {')],
    'tickNeverSuspendsOnPfError': [('cmd/writ-agent/serve.go', '\t\tif s.failed++; s.failed < s.unread {', '\t\tif s.failed++; true {')],
    'tickFailuresNotReset': [('cmd/writ-agent/serve.go', '\t} else {\n\t\ts.failed = 0\n\t}\n', '\t}\n')],
    'tickUnreadUnchecked': [('agent/config/config.go', ' c.Gateway.Unread < 1,', '')],
    'startUnhooked': [('cmd/writ-agent/serve.go', '\tif err == nil && !ok {\n\t\terr = errGatewayUnhooked', '\tif false && !ok {\n\t\terr = errGatewayUnhooked')],
    'gwForwardUnlinked': [('agent/clientroute/gateway_darwin.go', '\tg := &pf.Gateway{Forward: linked}', '\tg := &pf.Gateway{Forward: true}')],
    'gwTunnelIsolated': [('agent/clientroute/gateway_darwin.go', 'if ifc.Loopback || !pfName(ifc.Name) || linked && ifc.Name == tun {', 'if ifc.Loopback || !pfName(ifc.Name) {')],
    'gwLoopbackIncluded': [('agent/clientroute/gateway_darwin.go', 'if ifc.Loopback || !pfName(ifc.Name) || linked && ifc.Name == tun {', 'if !pfName(ifc.Name) || linked && ifc.Name == tun {')],
    'gwAnyName': [('agent/clientroute/gateway_darwin.go', 'if ifc.Loopback || !pfName(ifc.Name) || linked && ifc.Name == tun {', 'if ifc.Loopback || linked && ifc.Name == tun {')],
    'gwEgressWithoutV4': [('agent/clientroute/gateway_darwin.go', '\t\tif linked && len(ifc.V4) > 0 {', '\t\tif linked {')],
    'gwEgressUnlinked': [('agent/clientroute/gateway_darwin.go', '\t\tif linked && len(ifc.V4) > 0 {', '\t\tif len(ifc.V4) > 0 {')],
    'gwVmenetIsolated': [('agent/clientroute/gateway_darwin.go', '\t\tif strings.HasPrefix(ifc.Name, "vmenet") || virtualBridge(ifc.Name, virtual) {', '\t\tif virtualBridge(ifc.Name, virtual) {')],
    'gwVirtualBridgeIsolated': [('agent/clientroute/gateway_darwin.go', '\t\tif strings.HasPrefix(ifc.Name, "vmenet") || virtualBridge(ifc.Name, virtual) {', '\t\tif strings.HasPrefix(ifc.Name, "vmenet") {')],
    'gwAnyVirtualKind': [('agent/clientroute/gateway_darwin.go', '\treturn strings.HasPrefix(name, "bridge") && virtual(name)', '\treturn virtual(name)')],
    'gwBroadcastOfHost': [('agent/clientroute/gateway_darwin.go', '\tif !p.Addr().Is4() || p.Bits() > 30 {', '\tif !p.Addr().Is4() {')],
    'gwNameAnyByte': [('agent/clientroute/gateway_darwin.go', "\t\tif !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {", "\t\tif c == '}' {")],
    'ipv4NoRecord': [('agent/forwarding/ipv4.go', '\tif err := saveRecord(state, rec); err != nil {\n\t\treturn nil, err\n\t}\n', '')],
    'ipv4RestoreOverwrites': [('agent/forwarding/ipv4.go', '\tif now == rec.Wrote && rec.Before != rec.Wrote {', '\tif now == now && rec.Before != rec.Wrote {')],
    'ipv4AnyBoot': [('agent/forwarding/ipv4.go', '\tif r.Boot != boot || r.Boot == "" ||', '\tif r.Boot == "" ||')],
    'ipv4RecordUnchecked': [('agent/forwarding/ipv4.go', ' || value(r.Before) != nil || value(r.Wrote) != nil {', ' {')],
    'ipv4NoRecheck': [('agent/forwarding/ipv4.go', '\treturn now, f.k.write("1")\n', '\treturn "", nil\n')],
    'ipv4FollowsLinks': [('agent/forwarding/ipv4.go', '\tfd, err := unix.Open(state, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)', '\tfd, err := unix.Open(state, unix.O_RDONLY|unix.O_CLOEXEC, 0)')],
    'ipv4StaleKept': [('agent/forwarding/ipv4.go', '\tif !ok {\n\t\tif err := os.Remove(state); err != nil && !errors.Is(err, os.ErrNotExist) {\n\t\t\treturn err\n\t\t}\n\t\treturn nil\n\t}\n', '\tif !ok {\n\t\treturn nil\n\t}\n')],
    'ipv4AnyValue': [('agent/forwarding/ipv4.go', '\treturn v, value(v)\n', '\treturn v, nil\n')],
    'gwMacWithoutSNAT': [('agent/config/config.go', '\t\treturn !g.Enabled || g.SNAT\n', '\t\treturn true\n')],
    'gwAnySystem': [('agent/config/config.go', '\treturn !g.Enabled\n}', '\treturn true\n}')],
    'gwMacIPv6Routes': [('agent/run/gateway.go', '\tif g.v4only {', '\tif false {')],
}
MUTANTS.update(MAC_GATEWAY_MUTANTS)
PACKAGES.update({name: "agent/pf:Test.*" for name in MAC_GATEWAY_MUTANTS if name.startswith("pf")})
PACKAGES.update({name: "agent/clientroute:Test.*" for name in MAC_GATEWAY_MUTANTS if name.startswith("gw") and not name in ("gwMacWithoutSNAT", "gwAnySystem", "gwMacIPv6Routes")})
PACKAGES.update({name: "agent/forwarding:Test.*" for name in MAC_GATEWAY_MUTANTS if name.startswith("ipv4")})
PACKAGES.update({name: "cmd/writ-agent:Test(Gateway|Unlink).*" for name in ("tickNoSuspend", "tickRecheckAlways", "tickSuspendsOnPfError", "tickNeverSuspendsOnPfError", "tickFailuresNotReset", "startUnhooked", "startFailureKeepsLinked",
                                                                           "startFailureAssumesRestored", "startInstallsUnready", "stopAlwaysDropsIsolation",
                                                                           "stopAlwaysKeepsIsolation", "stoppedInverted", "unlinkKeepsGateway", "unlinkKeepsTunnel")})
PACKAGES.update({"gwMacWithoutSNAT": "agent/config:Test.*", "gwAnySystem": "agent/config:Test.*", "gwMacIPv6Routes": "agent/run:TestGateway.*", "tickUnreadUnchecked": "agent/config:Test.*"})


ROUTE_DNS_MUTANTS = {
    'dnsUnchecked': [('fold/facts.go', 'if b.Kind == op.FactRoute && !authz.RouteDNS(', 'if false && b.Kind == op.FactRoute && !authz.RouteDNS(')],
    'dnsOutside': [('authz/bounds.go', '\t\tif !inside {\n\t\t\treturn false\n\t\t}\n', '')],
    'dnsReserved': [('params/params.go', 'inPrefixes(a, reserved[:])', 'inPrefixes(a, reserved[:0])')],
    'dnsUnroutable': [('params/params.go', 'inPrefixes(a, unroutable[:])', 'inPrefixes(a, unroutable[:0])')],
    'dnsNoNetwork': [('params/params.go', 'return !a.In(&own) && !inPrefixes(', 'return !inPrefixes(')],
    'dnsInPartialByte': [('op/values.go', '\treturn rest == 0 || (a.Addr[full]^p.Addr[full])&^(0xff>>rest) == 0', '\treturn rest == 0 || true')],
    'dnsInAnySize': [('op/values.go', '\tif a.Size != p.Size {\n\t\treturn false\n\t}\n\tfull, rest := int(p.Bits)/8, p.Bits%8\n\tif string(a.Addr', '\tfull, rest := int(p.Bits)/8, p.Bits%8\n\tif string(a.Addr')],
    'dnsDecodeEmpty': [('op/area.go', 'err := a.decode(d, &bound, elemAddress, setNonEmpty)', 'err := a.decode(d, &bound, elemAddress, set)')],
    'dnsDecodeUnbounded': [('op/area.go', 'MaxList: min(lim.MaxList, MaxDNS)', 'MaxList: lim.MaxList')],
    'dnsDecodeMapped': [('op/values.go', 'if len(b) != 4 && len(b) != 16 || len(b) == 16 && [12]byte(b[:12]) == v4InV6 {', 'if len(b) != 4 && len(b) != 16 {')],
    'dnsUnhashed': [('state/hash.go', '\t\tif a.DNS.n == 0 {\n\t\t\tdst = codec.AppendUint(codec.AppendArray(dst, 2), uint64(a.Node))', '\t\tif true {\n\t\t\tdst = codec.AppendUint(codec.AppendArray(dst, 2), uint64(a.Node))')],
    'dnsNotStored': [('state/ops.go', '\tif dns.Len() > 0 {\n\t\ta.DNS = s.store(dns.Bytes())\n\t}\n', '')],
    'dnsNotRestored': [('state/restore.go', '\t\t\ta.DNS = s.store(dns.Bytes())\n', '\t\t\t_ = dns\n')],
}
MUTANTS.update(ROUTE_DNS_MUTANTS)
PACKAGES.update({name: "./op/" for name in ("dnsInPartialByte", "dnsInAnySize", "dnsDecodeEmpty", "dnsDecodeUnbounded", "dnsDecodeMapped")})
PACKAGES.update({name: "fold:Test(RouteDNS|SnapshotKeepsRouteDNS).*" for name in ("dnsUnchecked", "dnsOutside", "dnsReserved", "dnsUnroutable", "dnsNoNetwork", "dnsUnhashed", "dnsNotStored", "dnsNotRestored")})
LIMIT_MUTANTS = {
    "limitNoPerSource": [("anchor/limit/limit.go", "if l.open >= l.total+l.shared || n >= l.burst {", "if l.open >= l.total+l.shared {"),
                         ("anchor/limit/limit.go", "\tif n >= l.perSource {\n\t\tif l.extra >= l.shared {", "\tif false {\n\t\tif l.extra >= l.shared {")],
    "limitNoTotal": [("anchor/limit/limit.go", "if l.open >= l.total+l.shared || n >= l.burst {", "if n >= l.burst {")],
    "limitNoRelease": [("anchor/limit/limit.go", "c.once.Do(func() { c.l.Release(c.src) })", "c.once.Do(func() {})")],
    "limitReleaseEveryClose": [("anchor/limit/limit.go", "c.once.Do(func() { c.l.Release(c.src) })", "c.l.Release(c.src)")],
    "limitRefusalStopsAccept": [("anchor/limit/limit.go", "\t\tc.Close()\n\t}\n}", "\t\tc.Close()\n\t\treturn nil, net.ErrClosed\n\t}\n}")],
    "limitV6ByAddress": [("anchor/limit/limit.go", "p, _ := a.Prefix(64)", "p, _ := a.Prefix(128)")],
    "limitNoUnmap": [("anchor/limit/limit.go", "\ta = a.Unmap()\n", "")],
    "limitPlainAddrIgnored": [("anchor/limit/limit.go", "\treturn sourceNet(p.Addr())\n", "\t_ = p\n\treturn netip.Addr{}\n")],
    "serviceUnlimited": [("anchor/node.go", "serve(tls.NewListener(limit.Listen(l, n.cfg.ServiceMaxConns, n.cfg.ServiceSourceConns), ", "serve(tls.NewListener(l, ")],
    "serviceConnsUnchecked": [("anchor/node.go", "\tif c.ServiceSourceConns < 1 {", "\tif false {")],
    "testnetPublishIgnored": [("anchor/testnet.go", "\t\tnc.Endpoints.PublishIntervalMS = tn.PublishMS\n", "")],
}
MUTANTS.update(LIMIT_MUTANTS)
PACKAGES.update({name: "anchor/limit" for name in LIMIT_MUTANTS if name.startswith("limit")})
PACKAGES.update({"serviceUnlimited": "anchor:TestServiceLimitsConnectionsPerSource", "serviceConnsUnchecked": "anchor:TestServiceConnsConfig", "testnetPublishIgnored": "anchor:TestTestnetPublish"})
BURST_MUTANTS = {
    "burstFromShared": [("anchor/limit/limit.go", "\t\tif l.extra >= l.shared {", "\t\tif l.open >= l.total {")],
    "burstNoReturn": [("anchor/limit/limit.go", "\tif n > l.perSource {\n\t\tl.extra--\n\t}\n", "")],
    "burstOff": [("anchor/limit/limit.go", "\tl.burst, l.shared = burst, shared\n", "\tl.burst, l.shared = perSource, shared\n")],
    "burstOnBodies": [("anchor/limit/limit.go", "l.bodies = bodyWait, bodyMost, New(total, perSource)", "l.bodies = bodyWait, bodyMost, func() *Sources { b := New(total, perSource); b.burst, b.shared = burst, shared; return b }()")],
    "burstConfigUnchecked": [("anchor/node.go", "\tif c.RPCMaxRequests/minSources < c.RPCSourceRequests {", "\tif false {")],
    "burstFloorUnchecked": [("anchor/node.go", "\tif c.RPCBurstRequests < c.RPCSourceRequests {", "\tif false {")],
    "sharedRangeUnchecked": [("anchor/node.go", "\tif c.RPCSharedRequests < 0 || c.RPCSharedRequests >= c.ServiceMaxConns-c.RPCMaxRequests {", "\tif false {")],
    "bodiesWithReserve": [("anchor/limit/limit.go", "l.bodies = bodyWait, bodyMost, New(total, perSource)", "l.bodies = bodyWait, bodyMost, New(total+shared, perSource)")],
    "defaultReserveOff": [("anchor/node.go", "RPCBurstRequests: 16, RPCSharedRequests: 64,", "RPCBurstRequests: 4, RPCSharedRequests: 0,")],
    "connsBoundaryUnchecked": [("anchor/node.go", "\tif c.ServiceMaxConns/minSources < c.ServiceSourceConns {", "\tif false {")],
}
MUTANTS.update(BURST_MUTANTS)
PACKAGES.update({name: "anchor/limit" for name in BURST_MUTANTS if BURST_MUTANTS[name][0][0] == "anchor/limit/limit.go"})
PACKAGES.update({name: "anchor:TestRPCLimitsConfig" for name in ("burstConfigUnchecked", "burstFloorUnchecked", "sharedRangeUnchecked", "defaultReserveOff")})
PACKAGES["connsBoundaryUnchecked"] = "anchor:TestServiceConnsConfig"

INVITE_MUTANTS = {
    "inviteNoCommit": [("invite/guest.go", "if err != nil || commit(&g.ticket.Host, &o.nonce) != g.ticket.Commit {", "if err != nil {")],
    "inviteCodeHasOffer": [("invite/guest.go", "return g.s.code(labelCode, g.hello, g.nonce[:])", "return g.s.code(labelCode, g.hello, g.nonce[:], g.box)"),
                           ("invite/host.go", "if !sameCode(code, h.s.code(labelCode, h.hello, h.nonce[:])) {", "if !sameCode(code, h.s.code(labelCode, h.hello, h.nonce[:], h.box)) {")],
    "inviteSignWithoutConfirm": [("invite/guest.go", "if err := g.live(guestConfirmed); err != nil {\n\t\treturn nil, err", "if err := g.live(guestOffered); err != nil {\n\t\treturn nil, err")],
    "inviteWrongCodeKeepsOpen": [("invite/host.go", "\t\th.step = hostRefused\n", "")],
    "inviteRefusedNoticeAdded": [("invite/host.go", " || h.step == hostRefused && n.Outcome != Cancelled {", " {")],
    "inviteSecondRequest": [("invite/host.go", "\tif h.step != want {\n\t\th.Close()", "\tif h.step != want && want != hostWaiting {\n\t\th.Close()")],
    "inviteAnyNode": [("invite/guest.go", "\t\te.Node.Alg == g.req.Node.Alg && bytes.Equal(e.Node.Bytes, g.req.Node.Bytes) &&\n", "")],
    "inviteReplaceSigned": [("invite/guest.go", " && !e.HasReplace", "")],
    "inviteAnyName": [("invite/guest.go", " && bytes.Equal(e.Name, g.req.Name)", "")],
    "inviteAnyAnchor": [("invite/guest.go", "\treturn slices.ContainsFunc(n.Keys,", "\treturn len(n.Keys) > 0 || slices.ContainsFunc(n.Keys,")],
    "inviteNoExpiry": [("invite/host.go", "\tif uint64(h.now().Unix()) >= h.ticket.Expires {", "\tif false {")],
    "inviteOneLabel": [("invite/session.go", "return a.Seal(nil, nonce[:], plain, []byte(label))", "return a.Seal(nil, nonce[:], plain, nil)"),
                       ("invite/session.go", "plain, err := a.Open(nil, nonce[:], box, []byte(label))", "plain, err := a.Open(nil, nonce[:], box, nil)"),
                       ("invite/session.go", "k, err := hkdf.Expand(sha256.New, s.prk, label, chacha20poly1305.KeySize)", "k, err := hkdf.Expand(sha256.New, s.prk, \"\", chacha20poly1305.KeySize)")],
    "inviteNameUnchecked": [("invite/message.go", "return err == nil && codec.ValidLabel(r.Name) && ", "return err == nil && ")],
    "inviteCodeNoNonce": [("invite/guest.go", "return g.s.code(labelCode, g.hello, g.nonce[:])", "return g.s.code(labelCode, g.hello)"),
                          ("invite/host.go", "if !sameCode(code, h.s.code(labelCode, h.hello, h.nonce[:])) {", "if !sameCode(code, h.s.code(labelCode, h.hello)) {")],
    "inviteLowOrderIgnored": [("invite/session.go", "\tshared, err := priv.ECDH(pub)\n\tif err != nil {\n\t\treturn nil, ErrMessage\n\t}\n", "\tshared, _ := priv.ECDH(pub)\n\tif shared == nil {\n\t\tshared = make([]byte, 32)\n\t}\n")],
    "inviteConfirmIsCode": [("invite/host.go", "return h.s.code(labelConfirm, h.hello, h.nonce[:], h.box), nil", "return h.s.code(labelCode, h.hello, h.nonce[:]), nil"),
                            ("invite/guest.go", "if !sameCode(code, g.s.code(labelConfirm, g.hello, g.nonce[:], g.box)) {", "if !sameCode(code, g.s.code(labelCode, g.hello, g.nonce[:])) {")],
    "inviteNoticeKeepsOpen": [("invite/host.go", "\tdefer h.Close()\n", "")],
    "inviteAnyLifetime": [("invite/host.go", " || expires.Sub(t) > Lifetime", "")],
    "inviteURLSlash": [("invite/ticket.go", " || strings.HasSuffix(s, \"/\")", "")],
    "inviteURLAnyByte": [("invite/ticket.go", "\t\tif s[i] <= ' ' || s[i] >= 0x7f {", "\t\tif false {")],
    "inviteConfirmShares": [("invite/guest.go", "x.Decode(slices.Clone(g.raw), &lim)", "x.Decode(g.raw, &lim)")],
    "chainURLForceQuery": [("bundle/bundle.go", " && !u.ForceQuery", "")],
    "draftAddUnverified": [("draft/draft.go", "\tif !pub.Verify(d.Message(), s) {\n\t\treturn ErrSignature\n\t}\n", "\t_ = pub\n")],
}
MUTANTS.update(INVITE_MUTANTS)
PACKAGES.update({name: "./invite/" for name in INVITE_MUTANTS})
PACKAGES["draftAddUnverified"] = "./draft/"
PACKAGES["chainURLForceQuery"] = "./invite/"

MAILBOX_MUTANTS = {
    "mailboxAnyRole": [("anchor/mailbox.go", "if k.Dead || k.Role != state.RoleSubject && k.Role != state.RoleRoot {", "if k.Dead {")],
    "mailboxDeadKey": [("anchor/mailbox.go", "if k.Dead || k.Role != state.RoleSubject && k.Role != state.RoleRoot {", "if k.Role != state.RoleSubject && k.Role != state.RoleRoot {")],
    "mailboxNoRecent": [("anchor/mailbox.go", "if !m.recent(o.Height, &o.HeaderHash) {", "if false {")],
    "mailboxNoSig": [("anchor/mailbox.go", "if !o.Verify(key, m.chainID) {", "if _ = key; false {")],
    "mailboxAnyExpiry": [("anchor/mailbox.go", " || exp.Sub(now) > invite.OpenSlack", "")],
    "mailboxTakeover": [("anchor/mailbox.go", "if b, ok := m.boxes[o.Mailbox]; ok && b.owner != id {", "if false {")],
    "mailboxManyPerOwner": [("anchor/mailbox.go", "\t\tif b.owner == id {\n\t\t\tm.dropLocked(bid, b)\n\t\t}\n", "\t\t_, _ = bid, b\n")],
    "mailboxNoLimit": [("anchor/mailbox.go", "if len(m.boxes) >= m.cfg.MaxBoxes {", "if false {")],
    "mailboxHostNoToken": [("anchor/mailbox.go", "if p.Side == invite.HostSide && !hostToken(b, &p.Slot) {", "if false {")],
    "mailboxGuestRewrite": [("anchor/mailbox.go", "\tcase *cur != nil && p.Side == invite.GuestSide:\n\t\tm.dropLocked(p.Mailbox, b)\n\t\treturn ErrNoBox\n", "")],
    "mailboxNoOrder": [("anchor/mailbox.go", "\tcase *cur != nil, p.Index > 0 && b.slots[p.Side][p.Index-1] == nil:", "\tcase *cur != nil:")],
    "mailboxReadNoToken": [("anchor/mailbox.go", "if s.Side == invite.GuestSide && !hostToken(b, &s) {", "if false {")],
    "mailboxNoWaitLimit": [("anchor/mailbox.go", "if old == nil && m.waits >= m.cfg.MaxWaits {", "if false {")],
    "mailboxNoKick": [("anchor/mailbox.go", "\t\t\t\tclose(old)\n\t\t\t} else {", "\t\t\t\t_ = old\n\t\t\t} else {")],
    "mailboxCloseNoToken": [("anchor/mailbox.go", "\tif !hostToken(b, &s) {\n\t\treturn ErrToken\n\t}\n\tm.dropLocked(s.Mailbox, b)", "\tm.dropLocked(s.Mailbox, b)")],
    "mailboxExpiredLive": [("anchor/mailbox.go", "\tif b.closed || !now.Before(b.expires) {\n\t\tm.dropLocked(id, b)\n\t\treturn nil, ErrNoBox", "\tif b.closed {\n\t\tm.dropLocked(id, b)\n\t\treturn nil, ErrNoBox")],
    "mailboxWaitFollowsTheID": [("anchor/mailbox.go", "\t\tif mine != nil && mine.closed {\n\t\t\tm.mu.Unlock()\n\t\t\treturn nil, ErrNoBox\n\t\t}\n", "")],
    "mailboxReplacementCapped": [("anchor/mailbox.go", "if old == nil && m.waits >= m.cfg.MaxWaits {", "if m.waits >= m.cfg.MaxWaits {")],
    "mailboxReplacedCountsTwice": [("anchor/mailbox.go", "\t\t\t\tmine.waiting[reader] = nil\n\t\t\t\tm.waits--\n\t\t\t}", "\t\t\t\tmine.waiting[reader] = nil\n\t\t\t}\n\t\t\tm.waits--")],
    "mailboxWaitsUseAll": [("anchor/mailbox.go", " || c.MaxWaits >= serviceConns", "")],
    "mailboxCloseWakesNoOne": [("anchor/mailbox.go", "\tb.closed = true\n\tclose(b.changed)\n\tb.changed = make(chan struct{})\n", "\tb.closed = true\n")],
}
MUTANTS.update(MAILBOX_MUTANTS)
PACKAGES.update({name: "anchor:TestMailbox.*" for name in MAILBOX_MUTANTS})
CLIENT_MUTANTS = {
    "clientTimeoutFatal": [("invite/mailbox/mailbox.go", "errors.As(err, &ne) && ne.Timeout():", "errors.As(err, &ne) && ne == nil:")],
    "clientBusyFatal": [("invite/mailbox/mailbox.go", " && code != http.StatusTooManyRequests", "")],
}
MUTANTS.update(CLIENT_MUTANTS)
PACKAGES.update({name: "./invite/mailbox/" for name in CLIENT_MUTANTS})

INVITE_CLI_MUTANTS = {
    "inviteNoFirstCheck": [("cli/invite.go", "\tif err := e.enrollCheck(l, d); err != nil {\n\t\treturn fmt.Errorf(", "\tif err := error(nil); err != nil {\n\t\treturn fmt.Errorf(")],
    "inviteNoSecondCheck": [("cli/invite.go", "if err := e.enrollCheck(l, d); err != nil {\n\t\tr.notice(", "if err := error(nil); err != nil {\n\t\tr.notice(")],
    "inviteKeepsTheBox": [("cli/invite.go", "func (r *inviter) close() {\n\tif !r.open {", "func (r *inviter) close() {\n\tif true {")],
    "inviteEmptyCodeTried": [("cli/invite.go", "if code == \"\" {", "if code == \"-\" {")],
    "inviteNoTrial": [("cli/invite.go", "if err := r.trial(last); err != nil {\n\t\t\tc.why = err", "if err := error(nil); last+1 == 0 || err != nil {\n\t\t\tc.why = err")],
    "inviteStaleTrust": [("cli/invite.go", "raw, _, err = e.buildBundle(l, head, cfg,", "raw, _, err = e.buildBundle(l, Head{Height: 1, Hash: head.Hash}, cfg,")],
    "homeNotLocked": [("cli/cli.go", "unlock, err := osfile.Lock(filepath.Join(e.Config.Home, \"lock\"))", "unlock, err := func() {}, error(nil)")],
    "inviteAnchorWordFirst": [("cli/invite.go", "\tcase applied:\n\t\treturn added\n\tcase syncErr != nil:\n\t\treturn unknown\n\tcase !anchorOK:\n\t\treturn refused\n", "\tcase !anchorOK:\n\t\treturn refused\n\tcase applied:\n\t\treturn added\n\tcase syncErr != nil:\n\t\treturn unknown\n")],
    "inviteUnverifiedAdded": [("cli/invite.go", "\t\treturn refused\n\t}\n\treturn unknown\n}", "\t\treturn refused\n\t}\n\treturn added\n}")],
    "inviteCodeNoDeadline": [("cli/invite.go", "\tcase <-ctx.Done():\n\t\tif prompt != \"\" {", "\tcase <-make(chan struct{}):\n\t\tif prompt != \"\" {")],
    "inviteAddedByCounter": [("cli/invite.go", "return in.Height, s.Key(s.Node(f).Key).ID == o.Body.Enroll.Node.ID()", "return in.Height, true")],
    "inviteIgnoresQueue": [("cli/invite.go", "if next != last+1 {", "if next < last {")],
}
MUTANTS.update(INVITE_CLI_MUTANTS)
CLI_ANCHORS_MUTANTS = {
    "cliPulseClimbsUnchecked": [("cli/pulse.go", "\t\tif !ok || t+fresh.DefaultLag < a.Clock {\n\t\t\tcontinue\n\t\t}\n\t\tif got = append", "\t\tif false && (!ok || t+fresh.DefaultLag < a.Clock) {\n\t\t\tcontinue\n\t\t}\n\t\tif got = append")],
    "cliPulseNoAskTimeout": [("cli/pulse.go", "actx, acancel := context.WithTimeout(ctx, timeout)", "actx, acancel := context.WithCancel(ctx)")],
    "cliPulseNoCoverage": [("cli/pulse.go", "func covered(n, set int) bool { return fresh.OverThird(uint64(n), uint64(set)) }", "func covered(n, set int) bool { return n > 0 }")],
    "cliPulseNoRecoverage": [("cli/pulse.go", "\tif !covered(n, len(keys)) || now == 0 {", "\tif now == 0 {")],
    "cliPulseNoDedupe": [("cli/pulse.go", "if !h.ok || slices.ContainsFunc(got, same(a)) || slices.ContainsFunc(ahead, same(a)) {", "if !h.ok || false && (slices.ContainsFunc(got, same(a)) || slices.ContainsFunc(ahead, same(a))) {")],
    "cliPulseLagLate": [("cli/pulse.go", "\t\tif !ok || t+fresh.DefaultLag < a.Clock {\n\t\t\tcontinue\n\t\t}\n\t\tif got = append", "\t\tif !ok || t+fresh.DefaultLag < 0 {\n\t\t\tcontinue\n\t\t}\n\t\tif got = append")],
    "cliPulseFewAddresses": [("cli/pulse.go", "\tif urls := rosterURLs(l.State(), c.RPC); !covered(len(urls), len(keys)) {", "\tif urls := rosterURLs(l.State(), c.RPC); false && !covered(len(urls), len(keys)) {")],
    "cliPulseSequential": [("cli/pulse.go", "\t\twg.Add(1)\n\t\tgo func() {", "\t\twg.Add(1)\n\t\tfunc() {")],
    "inviteNoFallbackAfterOpen": [("cli/invite.go", "\t\t\tb.err = err\n\t\t\tcontinue\n", "\t\t\tb.err = err\n\t\t\treturn nil, 0, noMailbox(boxes)\n")],
    "inviteOneMailbox": [("cli/invite.go", "reachable(l.State(), r.cfg.AnchorKeys, n.URLs(), tc,", "reachable(l.State(), r.cfg.AnchorKeys, n.URLs()[:1], tc,")],
}
MUTANTS.update(CLI_ANCHORS_MUTANTS)
GENESIS_TOOLS_MUTANTS = {
    "initAnyGenesis": [("anchor/init.go", "\tcase !s.Join && !member:", "\tcase false:")],
    "initPeersUnchecked": [("anchor/init.go", "\tcase !s.Join && !addressed && (len(s.Peers) != len(g.Anchors)-1 || len(s.PulsePeers) != len(g.Anchors)-1):", "\tcase false:"), ("anchor/init.go", "\tif err := s.peers(out.Node); err != nil {", "\tif err := error(nil); err != nil {")],
    "initOwnPeer": [("anchor/init.go", "ids := []string{strings.ToLower(string(own))}", "ids := []string{}")],
    "initPlainPulsePeer": [("anchor/init.go", "u.Scheme != \"https\" ||", "u.Scheme == \"\" ||")],
    "initOverwrites": [("anchor/init.go", "\t\tif _, err := os.Lstat(f); err == nil {\n\t\t\treturn out, ErrInitialized", "\t\tif _, err := os.Lstat(f); err == nil && false {\n\t\t\treturn out, ErrInitialized")],
    "initPulsePeersFromPeers": [("anchor/init.go", "nc.Peers, nc.PulsePeers = slices.Clone(s.Peers), slices.Clone(s.PulsePeers)", "nc.Peers, nc.PulsePeers = slices.Clone(s.Peers), slices.Clone(s.Peers)")],
    "initUsedHome": [("anchor/init.go", "\tif err := unused(home, cfg); err != nil {", "\tif err := error(nil); err != nil {")],
    "initRPCAnywhere": [("anchor/init.go", "\tif !loopback(nc.RPC) {", "\tif false {")],
    "initGenesisOverwrite": [("anchor/init.go", "[]string{filepath.Join(home, NodeFile), cfg.GenesisFile()}", "[]string{filepath.Join(home, NodeFile)}")],
    "initIDCase": [("anchor/init.go", "\t\tif string(a.ID) != id || slices.Contains(ids, id) {", "\t\tif slices.Contains(ids, string(a.ID)) {")],
    "initHashesInput": [("anchor/init.go", "\tout.Genesis = sha256.Sum256(b)\n", "\tout.Genesis = sha256.Sum256(append(b, 0))\n")],
    "pexOn": [("anchor/node.go", "\tcfg.P2P.PexReactor = false\n", "\tcfg.P2P.PexReactor = true\n")],
    "noUnconditionalPeers": [("anchor/node.go", "\tcfg.P2P.UnconditionalPeerIDs = joinPeers(peerIDs(c.Peers))\n", "")],
    "redialNotStarted": [("anchor/node.go", "\tgo n.rotate()\n\tgo n.redialing()\n", "\tgo n.rotate()\n")],
    "initPeerScheme": [("anchor/init.go", "\t\tif strings.Contains(p, \"://\") {", "\t\tif false {")],
    "initSingleOpen": [("anchor/init.go", "\tif !s.Join && !addressed && len(g.Anchors) == 1 && !loopback(nc.P2P) {", "\tif false {")],
    "redialConnected": [("anchor/node.go", "\t\tif d.IsDialingOrExistingAddress(addr) {\n\t\t\tcontinue", "\t\tif false {\n\t\t\tcontinue")],
}
MUTANTS.update(GENESIS_TOOLS_MUTANTS)
PACKAGES.update({name: "anchor:TestInit$" for name in ("initAnyGenesis", "initPeersUnchecked", "initOwnPeer", "initPlainPulsePeer", "initOverwrites", "pexOn", "initPulsePeersFromPeers", "initUsedHome", "initRPCAnywhere", "initGenesisOverwrite", "initIDCase", "initHashesInput", "noUnconditionalPeers")})
PACKAGES["redialConnected"] = "anchor:TestRedial$"
PACKAGES["redialNotStarted"] = "anchor:TestAnchorRedialsItsPeers$"
PACKAGES.update({name: "anchor:TestInit$" for name in ("initPeerScheme", "initSingleOpen")})
PACKAGES.update({name: "cli:TestPulseFromSeveralAnchors" for name in ("cliPulseClimbsUnchecked", "cliPulseNoAskTimeout", "cliPulseSequential", "cliPulseNoCoverage", "cliPulseNoRecoverage", "cliPulseNoDedupe", "cliPulseLagLate", "cliPulseFewAddresses")})
PACKAGES.update({name: "agent/clichain:TestInviteWithTheFirstAnchorDown" for name in ("inviteOneMailbox", "inviteNoFallbackAfterOpen")})
BAR_MUTANTS = {
    "secretAnyStdin": [("cmd/writ/secret_stdin.go", "\tif !term.IsTerminal(int(os.Stdin.Fd())) {\n\t\treturn ask(name, false, \"\")\n\t}", "\tif !term.IsTerminal(int(os.Stdin.Fd())) && false {\n\t\treturn ask(name, false, \"\")\n\t}")],
    "secretEchoOn": [("cmd/writ/secret_stdin.go", "\tt.Lflag &^= unix.ECHO\n", "")],
    "secretSpinsOnEOF": [("cmd/writ/secret_stdin.go", "\t\tif err == nil || err == unix.EIO {\n\t\t\terr = io.EOF\n\t\t}\n\t\tclear(line[:cap(line)])", "\t\tif err == nil {\n\t\t\tcontinue\n\t\t}\n\t\t_ = io.EOF\n\t\tclear(line[:cap(line)])")],
    "secretClosesStdin": [("cmd/writ/secret_stdin.go", "\tf := os.NewFile(uintptr(fd), \"stdin\")", "\tsyscall.Close(fd)\n\tf := os.Stdin")],
    "shownKeepsEscape": [("optext/optext.go", "if r == '\\n' || r == '\\t' || unicode.IsPrint(r) {", "if r == '\\n' || r == '\\t' || r == 0x1b || unicode.IsPrint(r) {")],
    "reachTxAnyChange": [("agent/reach/reach.go", "sent := st.Tx > b.tx", "sent := st.Tx != b.tx")],
    "reachNoSendGap": [("agent/reach/reach.go", " || now.Sub(b.sent) > 2*w.cfg.Switch", "")],
    "reachSentNotKept": [("agent/reach/reach.go", "tx: b.tx, sent: b.sent, ", "tx: b.tx, ")],
    "reachSentEveryTick": [("agent/reach/reach.go", "\t\tif sent {\n\t\t\tb.sent = now", "\t\tif true {\n\t\t\tb.sent = now")],
    "reachRouteBeforeSession": [("agent/reach/reach.go", "\t\tcase !b.seen.Before(b.set) && now.Sub(b.seen) < w.cfg.Session:\n\t\t\tb.trying, b.moves, b.parked = time.Time{}, 0, time.Time{}\n\t\tcase !w.routable(&b, b.cur):\n\t\t\tchanged = w.advance(&b, now) || changed\n", "\t\tcase !w.routable(&b, b.cur):\n\t\t\tchanged = w.advance(&b, now) || changed\n\t\tcase !b.seen.Before(b.set) && now.Sub(b.seen) < w.cfg.Session:\n\t\t\tb.trying, b.moves, b.parked = time.Time{}, 0, time.Time{}\n")],
    "routableUnbound": [("agent/run/run.go", "\t\td.Control = a.bound.b.Interfaces().Control\n", "")],
    "runUnroutableAnyErrno": [("agent/reach/route.go", "errors.Is(err, syscall.ENETUNREACH) || ", "err != nil || ")],
    "reachPrivateForPublic": [("agent/reach/reach.go", " || p.Public && ip.IsPrivate()", "")],
    "reachKnownNotFirst": [("agent/reach/reach.go", "\t\tif p.Known.IsValid() {\n\t\t\tadd(p.Known)\n\t\t}\n", "")],
    "reachKnownNotSeeded": [("agent/reach/reach.go", "\t\t\tif p.Known.IsValid() {\n\t\t\t\tb.addrs[0], b.n, b.set = p.Known, 1, time.Time{}\n\t\t\t}\n", "")],
    "phoneAgainWaits": [("agent/mobile/server.go", "\tif again {\n\t\tl.next, l.wait = time.Time{}, 0\n\t}\n", "")],
    "phoneIdleIsSilent": [("agent/mobile/server.go", "\treturn st.Tx > tx && (", "\treturn (")],
    "phoneFailedNotRetried": [("agent/mobile/server.go", " || again || l.failed) &&", " || again) &&")],
    "phoneSilenceNoBackoff": [("agent/mobile/server.go", "\tif ok && !silent {", "\tif ok {")],
    "reachCircleNeverParks": [("agent/reach/reach.go", "if b.moves++; w.cfg.Hold > 0 && b.moves >= t {", "if b.moves++; false {")],
    "reachParkedMoves": [("agent/reach/reach.go", "\tif !b.parked.IsZero() {\n\t\treturn false\n\t}\n", "")],
    "reachParkKeptOnNewList": [("agent/reach/reach.go", "kept := ok && slices.Equal(s.addrs[:s.n], b.addrs[:b.n])", "kept := ok && slices.Equal(s.addrs[:0], b.addrs[:0])")],
    "reachParkForever": [("agent/reach/reach.go", "\t\tif !b.parked.IsZero() && now.Sub(b.parked) >= w.cfg.Hold {\n\t\t\tb.moves, b.parked, b.trying = 0, time.Time{}, time.Time{}\n\t\t}\n", "")],
    "reachHandshakeKeepsPark": [("agent/reach/reach.go", "b.trying, b.moves, b.parked = time.Time{}, 0, time.Time{}", "b.trying = time.Time{}")],
    "reachUnparkNothing": [("agent/reach/reach.go", "\t\tb.moves, b.parked, b.trying = 0, time.Time{}, time.Time{}\n\t\tw.best[id] = b\n", "\t\t_, _ = id, b\n")],
    "reachUnparkKeepsTrying": [("agent/reach/reach.go", "\t\tb.moves, b.parked, b.trying = 0, time.Time{}, time.Time{}\n\t\tw.best[id] = b\n", "\t\tb.moves, b.parked = 0, time.Time{}\n\t\tw.best[id] = b\n")],
    "reachHoldKeepsTrying": [("agent/reach/reach.go", "\t\t\tb.moves, b.parked, b.trying = 0, time.Time{}, time.Time{}\n\t\t}\n\t\tswitch {", "\t\t\tb.moves, b.parked = 0, time.Time{}\n\t\t}\n\t\tswitch {")],
    "phonePathNoLookup": [("agent/mobile/mobile.go", "\t}\n\tc.HTTP.CloseIdleConnections()\n\tc.reround.Store(true)\n", "\t}\n\tc.HTTP.CloseIdleConnections()\n")],
    "phoneAgainIgnored": [("agent/mobile/server.go", "l.due(now, silent, again)", "l.due(now, silent, false)")],
    "reachNewListKeepsTrying": [("agent/reach/reach.go", "\t\t} else if ok && !b.parked.IsZero() {\n\t\t\ts.trying = time.Time{}\n", "")],
    "phoneWakeNoLookup": [("agent/mobile/mobile.go", "\tc.d.Lapse()\n\tc.HTTP.CloseIdleConnections()\n\tc.reround.Store(true)\n", "\tc.d.Lapse()\n\tc.HTTP.CloseIdleConnections()\n")],
    "phoneNoHold": [("agent/mobile/server.go", "Hold: time.Duration(s.ServerLookup),", "")],
    "phoneAgainKeepsWait": [("agent/mobile/server.go", "l.next, l.wait = time.Time{}, 0", "l.next = time.Time{}")],
    "phoneNoKnownAddress": [("agent/mobile/server.go", "WireGuard: *k, Known: c.net.Endpoint}", "WireGuard: *k}")],
    "phonePrivateServer": [("agent/mobile/server.go", "Loopback: s.EndpointLoopback, Public: true, ", "Loopback: s.EndpointLoopback, ")],
    "phoneServerNoLookup": [("agent/mobile/server.go", "\t\t\terr := w.Round(ctx, &snap, &reach.Local{})\n", "\t\t\tvar err error\n")],
    "phoneServerAnyKey": [("agent/mobile/server.go", "\tif k := c.ends.key.Load(); k != nil && *k == *wg {", "\tif k := c.ends.key.Load(); k != nil {")],
    "phoneServerNotShown": [("agent/mobile/server.go", "anchor: target != c.net.Endpoint.String()}", "anchor: false}")],
    "reachIgnoresUnroutable": [("agent/reach/reach.go", "\t\tcase !w.routable(&b, b.cur):", "\t\tcase false:")],
    "reachAdvanceAnyTarget": [("agent/reach/reach.go", "; w.routable(b, i) {", "; true {")],
    "reachRoutesKeptForever": [("agent/reach/reach.go", "\tclear(w.routes)\n", "")],
    "reachRoutesUncached": [("agent/reach/reach.go", "\tr, ok := w.routes[a]\n", "\tr, ok := false, false\n")],
    "poolHelloShare": [("agent/reflex/admit.go", "\t\tif !ad.hellos.any(ns, s) {", "\t\tif !ad.hellos.take(ns, s) {")],
    "inviteJSONNoCodeEvent": [("cli/invite.go", "\tr.say(inviteEvent{Event: \"code\"}, func() {})\n", "")],
    "inviteJSONNoSigned": [("cli/invite.go", "\tr.say(inviteEvent{Event: \"signed\"}, func() {})\n", "")],
    "phoneDNSLocalSlot": [("agent/mobile/resolve.go", "\tif dns.Local(r.zone, q) {\n\t\tr.local(q, client)\n\t\treturn true\n\t}\n", "")],
    "phoneDNSRepeats": [("agent/mobile/resolve.go", "\t_, dup := r.asking[key]\n", "\tdup := false\n")],
    "phoneDNSSilent": [("agent/mobile/resolve.go", "\tif fail := dns.ServFail(q, out[:]); fail != nil {", "\tif fail := dns.ServFail(q, out[:]); fail != nil && false {")],
}
MUTANTS.update(BAR_MUTANTS)
PACKAGES.update({n: "cmd/writ:TestPassphrase.*" for n in ("secretAnyStdin", "secretEchoOn", "secretSpinsOnEOF", "secretClosesStdin")})
PACKAGES.update({n: "agent/reach:TestRotate.*" for n in ("reachSentEveryTick", "reachRouteBeforeSession", "reachTxAnyChange", "reachNoSendGap", "reachSentNotKept", "reachIgnoresUnroutable", "reachAdvanceAnyTarget", "reachRoutesKeptForever", "reachRoutesUncached")})
PACKAGES.update({"runUnroutableAnyErrno": "agent/reach:TestNoRoute", "reachPrivateForPublic": "agent/reach:TestPublicPolicy",
                 "phoneServerNoLookup": "agent/mobile:TestPhoneFindsTheServer", "phoneServerNotShown": "agent/mobile:TestSetServer.*", "phoneServerAnyKey": "agent/mobile:TestSetServer.*",
                 "reachKnownNotFirst": "agent/reach:TestRotateKeepsTheKnownAddressFirst", "reachKnownNotSeeded": "agent/reach:TestRotateKeepsTheKnownAddressFirst"})
PACKAGES.update({n: "agent/mobile:TestLookups" for n in ("phoneAgainWaits", "phoneFailedNotRetried", "phoneSilenceNoBackoff")})
PACKAGES.update({n: "agent/reach:TestRotateStopsAfterAFullCircle" for n in ("reachCircleNeverParks", "reachParkedMoves", "reachParkKeptOnNewList", "reachParkForever", "reachHandshakeKeepsPark", "reachUnparkNothing", "reachUnparkKeepsTrying", "reachHoldKeepsTrying", "reachNewListKeepsTrying")})
PACKAGES.update({n: "agent/mobile:TestPhone$" for n in ("phonePathNoLookup", "phoneAgainIgnored", "phoneWakeNoLookup")})
PACKAGES.update({"phoneAgainKeepsWait": "agent/mobile:TestLookups", "phoneNoKnownAddress": "agent/mobile:TestServerPolicyAndKnownAddress", "phoneNoHold": "agent/mobile:TestServerPolicyAndKnownAddress", "phonePrivateServer": "agent/mobile:TestServerPolicyAndKnownAddress"})
PACKAGES.update({"phoneIdleIsSilent": "agent/mobile:TestServerSilent"})
PACKAGES.update({"routableUnbound": "agent/run:TestRoutable.*"})
PACKAGES.update({"shownKeepsEscape": "optext:TestShown", "poolHelloShare": "agent/reflex:TestOneSourceHelloBurst",
                 "inviteJSONNoCodeEvent": "agent/clichain:TestInviteOnChain", "inviteJSONNoSigned": "agent/clichain:TestInviteOnChain",
                 "phoneDNSLocalSlot": "agent/mobile:TestResolverStates", "phoneDNSRepeats": "agent/mobile:TestResolverStates",
                 "phoneDNSSilent": "agent/mobile:TestResolverStates"})
MUTANTS.update({
    "phoneDNSLateNotCounted": [("agent/mobile/resolve.go", "\tcase <-t.C:\n\t\tr.stats.lateAt.Store(time.Now().Unix())\n\t\tr.stats.late.Add(1)\n", "\tcase <-t.C:\n\t\tr.stats.lateAt.Store(time.Now().Unix())\n")],
    "phoneDNSLateAtNotKept": [("agent/mobile/resolve.go", "\tcase <-t.C:\n\t\tr.stats.lateAt.Store(time.Now().Unix())\n", "\tcase <-t.C:\n")],
    "phoneWakeKeepsIdleConns": [("agent/mobile/mobile.go", "\tc.d.Lapse()\n\tc.HTTP.CloseIdleConnections()\n", "\tc.d.Lapse()\n")],
    "inviteSkippedSilent": [("cli/invite.go", "\t\tfmt.Fprintf(r.e.Out, \"no mailbox at %s: %s\\n\", printable(b.url), printable(b.err.Error()))\n", "")],
    "inviteSkippedRaw": [("cli/invite.go", "printable(b.err.Error()))\n", "b.err.Error())\n")],
    "inviteSkippedRawURL": [("cli/invite.go", "printable(b.url), printable(b.err.Error()))\n", "b.url, printable(b.err.Error()))\n")],
    "inviteSkippedNewline": [("cli/invite.go", "printable(b.url), printable(b.err.Error()))\n", "printable(b.url), optext.Shown(b.err.Error()))\n")],
    "inviteBoxLastFirst": [("cli/invite.go", "\tfor i := range boxes {\n\t\tb := &boxes[i]\n", "\tfor j := range boxes {\n\t\ti := len(boxes) - 1 - j\n\t\tb := &boxes[i]\n")],
})
PACKAGES.update({name: "agent/clichain:TestInviteWithTheFirstAnchorDown" for name in ("inviteSkippedSilent", "inviteBoxLastFirst")})
PACKAGES["inviteSkippedRaw"] = "cli:TestInviteNamesSkippedAnchors"
PACKAGES.update({n: "cli:TestInviteNamesSkippedAnchors$" for n in ("inviteSkippedRawURL", "inviteSkippedNewline")})
PACKAGES.update({"phoneDNSLateNotCounted": "agent/mobile:TestResolverStates", "phoneDNSLateAtNotKept": "agent/mobile:TestResolverStates",
                 "phoneWakeKeepsIdleConns": "agent/mobile:TestWakeDropsIdleAnchorConnections"})
PACKAGES.update({name: "agent/clichain:TestInviteOnChain" for name in INVITE_CLI_MUTANTS})
PACKAGES.update({name: "./cli/" for name in ("inviteAnchorWordFirst", "inviteUnverifiedAdded", "inviteCodeNoDeadline", "inviteAddedByCounter")})
QR_MUTANTS = {
    "qrFormatOtherMask": [("cli/qr/qr.go", "\t\tc.format(mask)\n", "\t\tc.format((mask + 1) % 8)\n")],
    "wipeKeepsSeed": [("sig/sign.go", "\tclear(k.ed)\n\tif k.p256", "\tif k.p256")],
}
MUTANTS.update(QR_MUTANTS)
PACKAGES.update({"qrFormatOtherMask": "./cli/qr/", "wipeKeepsSeed": "./sig/"})


RETAIN_MUTANTS = {
    "loadedHeadTimeZero": [("anchor/store.go", "\t\t\ts.good = append(s.good, held{h, m.Time, s.fileSize(h), -1})", "\t\t\ts.good = append(s.good, held{h, 0, s.fileSize(h), -1})")],
    "loadedOwnTimeZero": [("anchor/snap.go", "a.store.Loaded(h, a.time, heights[:i])", "a.store.Loaded(h, 0, heights[:i])")],
    "rebuildAnchorsAfter": [("anchor/retain.go", "\t\tbefore = slices.Clone(s.Control().Anchors)\n\t\tif _, err := chain.Finalize(txs, t, errs); err != nil {\n\t\t\treturn err\n\t\t}\n", "\t\tif _, err := chain.Finalize(txs, t, errs); err != nil {\n\t\t\treturn err\n\t\t}\n\t\tbefore = slices.Clone(s.Control().Anchors)\n")],
    "retainCheckedOnFailure": [("anchor/retain.go", "\t\tcase err == nil:\n\t\t\ta.checked.Store(old)", "\t\tcase true:\n\t\t\ta.checked.Store(old)")],
    "retainMismatchNotLatched": [("anchor/retain.go", "\t\tcase errors.Is(err, ErrRetainMismatch):\n\t\t\ta.mismatched.Store(true)\n", "")],
    "retainNoCheck": [("anchor/retain.go", "\t\terr := rebuild(ob, nb, newest, blocks, &p)\n", "\t\tvar err error\n\t\t_, _, _, _ = ob, nb, blocks, p\n")],
    "retainCompareAlwaysTrue": [("anchor/retain.go", "\tif !bytes.Equal(g.Append(nil), newest) {", "\tif false && !bytes.Equal(g.Append(nil), newest) {")],
    "retainAboveOldest": [("anchor/retain.go", "\treturn min(c, a.store.Oldest())", "\treturn c")],
    "retainWindowWhenOff": [("anchor/retain.go", "\tif !a.cfg.Retain {\n\t\treturn 0\n\t}\n\treturn a.cfg.RetainSeconds", "\treturn a.cfg.RetainSeconds")],
    "retentionNoRung": [("anchor/store.go", "\t\tif i >= fresh || i == old || i == old+1 {\n\t\t\tkept = append(kept, f)", "\t\tif i >= fresh || i == old {\n\t\t\tkept = append(kept, f)")],
    "retentionNoOld": [("anchor/store.go", "\t\tif i >= fresh || i == old || i == old+1 {\n\t\t\tkept = append(kept, f)", "\t\tif i >= fresh || i == old+1 {\n\t\t\tkept = append(kept, f)")],
    "retentionOldestOld": [("anchor/store.go", "\t\tif newest >= window && f.time <= newest-window {\n\t\t\told = i", "\t\tif newest >= window && f.time <= newest-window {\n\t\t\told, _ = max(old, 0), i")],
    "retainNoStartCheck": [("anchor/retain.go", "\t_, old, _ := retention(a.store.good, a.store.keep, a.window(), a.budget(), a.store.cum)\n\treturn a.retainFrom(old)", "\treturn nil")],
    "retainFloorAny": [("anchor/config.go", "c.Retain && (c.RetainSeconds < retainFloor || ", "c.Retain && (")],
    "retainBoundsWhenOff": [("anchor/config.go", "c.Retain && (c.RetainSeconds < retainFloor", "(c.RetainSeconds < retainFloor")],
    "retainDropsBase": [("anchor/store.go", "\tif base > 0 && !slices.ContainsFunc(kept, func(h held) bool { return h.height == base }) {", "\tif false && base > 0 && !slices.ContainsFunc(kept, func(h held) bool { return h.height == base }) {")],
}
MUTANTS.update(RETAIN_MUTANTS)
PACKAGES.update({name: "anchor:Test(Retain.*|Retention.*|ConfigValidate.*)" for name in RETAIN_MUTANTS})

RETAIN_BYTES_MUTANTS = {
    "bytesIgnoreFloor": [("anchor/store.go", "\t\tpick := last\n", "\t\tpick := n - 1\n")],
    "bytesPicksNewest": [("anchor/store.go", "\t\t\t\tpick = i\n\t\t\t\tbreak\n", "\t\t\t\tpick = i\n")],
    "heldExcludesSnapshots": [("anchor/store.go", "\t\t\tblocks += f.size\n", "\t\t\tblocks += f.size * 0\n")],
    "bytesWhenRetainOff": [("anchor/config.go", " || c.RetainBytes > 0 && !c.Retain {", " {")],
    "countSkipsHeld": [("anchor/store.go", "\t\t\t\ts.good[i].cum = s.cum\n", "")],
    "cumAtAnyHeight": [("anchor/store.go", "\tif s.counted == height && height > 0 {", "\tif s.counted >= height && height > 0 {")],
    "retainAtStartNoCount": [("anchor/retain.go", "\ta.count()\n\t_, old, _ := retention(", "\t_, old, _ := retention(")],
    "countFromZeroBase": [("anchor/store.go", "\t\tif base == 0 {\n\t\t\treturn\n\t\t}\n", "")],
    "bytesNeverCounted": [("anchor/retain.go", "\tif a.budget() > 0 && a.height > 0 {", "\tif false && a.budget() > 0 && a.height > 0 {")],
}
MUTANTS.update(RETAIN_BYTES_MUTANTS)
PACKAGES.update({name: "anchor:Test(RetentionBytes|StoreCountsBlockBytes|ConfigValidate|RetentionTimeline)$" for name in RETAIN_BYTES_MUTANTS})
PACKAGES["bytesNeverCounted"] = "anchor:TestRetainCountsBlocksAtCommit$"
PACKAGES["retainAtStartNoCount"] = "anchor:TestRetainCountsBlocksAtCommit$"
PACKAGES["countFromZeroBase"] = "anchor:TestStoreCountsNothingWithoutBlocks$"

BELOW_BASE_MUTANTS = {
    "blocksGoneUntyped": [("snapstart/blocks.go", "\tif res.StatusCode == http.StatusGone {\n\t\treturn Page{}, ErrBelowBase\n\t}\n", "")],
    "belowBaseSticky": [("follow/pinned.go", "\t\tif Fatal(err) {\n\t\t\treturn nil, err\n\t\t}\n\t\tif err == nil {\n\t\t\ttries, withheld, below = 0, 0, 0", "\t\tif Fatal(err) || errors.Is(err, ErrBelowBase) {\n\t\t\treturn nil, p.refuse(err)\n\t\t}\n\t\tif err == nil {\n\t\t\ttries, withheld, below = 0, 0, 0")],
    "belowBaseOneSource": [("follow/pinned.go", "\t\tif errors.Is(err, ErrBelowBase) {\n\t\t\tbelow++\n\t\t}", "\t\tif errors.Is(err, ErrBelowBase) {\n\t\t\tbelow = len(p.sources)\n\t\t}")],
    "cliBelowBaseNoHint": [("agent/clichain/clichain.go", "\tcase errors.Is(err, follow.ErrBelowBase):\n", "\tcase false && errors.Is(err, follow.ErrBelowBase):\n")],
}
MUTANTS.update(BELOW_BASE_MUTANTS)
PACKAGES.update({name: "follow:Test(BelowBase|BelowBaseIsNotSticky|HTTPBlocksStatus)$" for name in BELOW_BASE_MUTANTS})
PACKAGES["cliBelowBaseNoHint"] = "agent/clichain:TestClassify$"
ROOT_BELOW_BASE_MUTANTS = {
    "rootBelowBaseNever": [("agent/clichain/clichain.go", "\tif below > 0 && below == len(errs) {\n", "\tif false && below > 0 && below == len(errs) {\n")],
    "rootBelowBaseAnySource": [("agent/clichain/clichain.go", "\tif below > 0 && below == len(errs) {\n", "\tif below > 0 && len(errs) > 0 {\n")],
    "rootBelowBaseLastSource": [("agent/clichain/clichain.go", "\tif below > 0 && below == len(errs) {\n", "\tif len(errs) > 0 && below >= 0 && errors.Is(errs[len(errs)-1], follow.ErrBelowBase) {\n")],
}
MUTANTS.update(ROOT_BELOW_BASE_MUTANTS)
MUTANTS["aheadBeforeBase"] = [("anchor/blocks.go", "\tif from+1 < x.store.Base() {\n\t\treturn nil, 0, ErrBelowBase\n\t}\n\ttop := x.store.Height()\n\tif to > top {\n\t\treturn nil, 0, ErrAhead\n\t}\n", "\ttop := x.store.Height()\n\tif to > top {\n\t\treturn nil, 0, ErrAhead\n\t}\n\tif from+1 < x.store.Base() {\n\t\treturn nil, 0, ErrBelowBase\n\t}\n")]
PACKAGES["aheadBeforeBase"] = "anchor:TestBlocksAnswer$"
PACKAGES.update({n: "agent/clichain:TestRootBelowTheBaseOnlyWhenEveryAnchorSaysSo$" for n in ROOT_BELOW_BASE_MUTANTS})
PACKAGES["belowBaseOneSource"] = "follow:TestBelowBaseOnlyWhenEveryAnchorSaysSo$"

COMET_PARAMS_MUTANTS = {
    "evidenceDefaultParams": [("anchor/comet_params.go", "Evidence:  types.EvidenceParams{MaxAgeNumBlocks: evidenceMaxAgeBlocks, MaxAgeDuration: evidenceMaxAge, MaxBytes: 0},", "Evidence:  types.DefaultEvidenceParams(),")],
    "evidenceMaxBytesDefault": [("anchor/comet_params.go", "MaxAgeDuration: evidenceMaxAge, MaxBytes: 0}", "MaxAgeDuration: evidenceMaxAge, MaxBytes: 1 << 20}")],
    "paramsGuardAny": [("anchor/comet_params.go", "\tif p == nil || !reflect.DeepEqual(*p, *cometParams(p.Version.App)) {", "\tif p == nil || false && !reflect.DeepEqual(*p, *cometParams(p.Version.App)) {")],
    "startNoParamsGuard": [("anchor/node.go", "\tif err := ownCometParams(doc.ConsensusParams); err != nil {\n\t\treturn nil, err\n\t}\n", "")],
    "joinNoParamsGuard": [("anchor/joinsnap.go", "\tif err := ownCometParams(doc.ConsensusParams); err != nil {\n\t\treturn Joined{}, err\n\t}\n", "")],
    "cometGenesisDefaultParams": [("anchor/testnet.go", "ConsensusParams: cometParams(g.AppVersion),", "ConsensusParams: types.DefaultConsensusParams(),")],
    "regenesisDefaultParams": [("anchor/regenesis.go", "ConsensusParams: cometParams(r.AppVersion), AppState: state}", "ConsensusParams: func() *types.ConsensusParams { p := types.DefaultConsensusParams(); p.Version.App = r.AppVersion; return p }(), AppState: state}")],
    "stateNoParamsGuard": [("anchor/node.go", "if st := n.EvidencePool().State(); ownCometParams(&st.ConsensusParams) != nil {", "if st := n.EvidencePool().State(); false && ownCometParams(&st.ConsensusParams) != nil {")],
    "cometParamsBlockSize": [("anchor/comet_params.go", "types.BlockParams{MaxBytes: 22020096, MaxGas: -1}", "types.BlockParams{MaxBytes: 4 << 20, MaxGas: -1}")],
    "retainKeepsHeaders": [("anchor/comet_params.go", "evidenceMaxAgeBlocks = 1\n", "evidenceMaxAgeBlocks = 100000\n"), ("anchor/comet_params.go", "evidenceMaxAge       = time.Second\n", "evidenceMaxAge       = 48 * time.Hour\n")],
}
MUTANTS.update(COMET_PARAMS_MUTANTS)
PACKAGES.update({name: "anchor:Test(CometParams|GenesisDocsCarryTheParams|JoinRefusesOtherCometParams|OpenNodeRefusesOtherCometParams|CometParamsArePinned)" for name in COMET_PARAMS_MUTANTS})
PACKAGES["regenesisDefaultParams"] = "anchor:Test(RegenesisHomes|InitChainFromRegenesisKeepsTheRulesVersion)"
PACKAGES["retainKeepsHeaders"] = "anchor:TestRetainOnANetwork$"
PACKAGES["startNoParamsGuard"] = "anchor:TestOpenNodeRefusesOtherCometParams$"

CLI_BOOT_MUTANTS = {
    "carriedKnown": [("ledger/orphans.go", "\t\to.Known = o.Known && !o.Introduced.Carried\n\t\tout = append(out, o)\n\t}\n\tfor f", "\t\tout = append(out, o)\n\t}\n\tfor f"), ("ledger/orphans.go", "\t\to.Known = o.Known && !o.Introduced.Carried\n\t\tout = append(out, o)\n\t}\n\treturn out", "\t\tout = append(out, o)\n\t}\n\treturn out")],
    "carriedWithTime": [("ledger/ledger.go", "Included{ID: id, Carried: true}", "Included{Height: c.Height, Time: c.Time, ID: id, Carried: true}")],
    "adoptUnknownSilent": [("cli/ops.go", "\tcase !o.Known && o.RevokedAt != 0:", "\tcase false:")],
    "cliBootRefusalFallsBack": [("cli/chain.go", "\tcase errors.Is(err, ErrBootRefused):\n\t\treturn 0, err\n", "\tcase errors.Is(err, ErrBootRefused):\n\t\treturn 0, nil\n")],
    "cliBootNoSettle": [("cli/chain.go", "\t\t\tif err = late.Settle(keys); err != nil {", "\t\t\tif err = late.Settle(keys); false && err != nil {")],
    "cliBootKeepsRefusedHome": [("cli/chain.go", "\t\treturn 0, errors.Join(err, os.RemoveAll(e.Config.Chain()))", "\t\treturn 0, err")],
    "clichainFatalAsFailed": [("agent/clichain/clichain.go", "\tif err != nil && follow.Fatal(err) {", "\tif false && err != nil {")],
    "cliBootGenesisKeys": [("cli/chain.go", "\t\tat := l.State()\n", "\t\t_ = l\n\t\tat, _ := g.State()\n")],
    "cliBootIgnoresTrust": [("cli/chain.go", "\tif e.Chain == nil || c.TrustHeight < 2 {", "\tif true {")],
    "cliBootAtFirstBlock": [("cli/chain.go", "\tif e.Chain == nil || c.TrustHeight < 2 {", "\tif e.Chain == nil {")],
    "cliBootFailureFatal": [("cli/chain.go", "\tcase errors.Is(err, ErrBootNoSnapshot):\n\t\tfmt.Fprintf(e.Out, \"%s: %v; replaying from the genesis\\n\", e.Paint.Paint(tint.Warn, \"no snapshot taken\"), err)\n\t\treturn 0, nil", "\tcase errors.Is(err, ErrBootNoSnapshot):\n\t\treturn 0, err")],
    "includedNotFromBase": [("ledger/ledger.go", "\t\tif st.file != nil {", "\t\tif false && st.file != nil {")],
    "includedSkipsPages": [("ledger/ledger.go", "\tfor _, page := range f.Pages() {", "\tfor _, page := range f.Pages()[:0] {")],
    "includedKeepsRevokes": [("ledger/ledger.go", "\t\tif e.Decode(c.Tx, &l.lim) != nil || e.Op.Kind.IsRevoke() {", "\t\tif e.Decode(c.Tx, &l.lim) != nil {")],
}
MUTANTS.update(CLI_BOOT_MUTANTS)
PACKAGES.update({"cliBootIgnoresTrust": "./cli/", "cliBootAtFirstBlock": "./cli/", "cliBootFailureFatal": "./cli/", "includedNotFromBase": "./ledger/", "includedSkipsPages": "./ledger/", "includedKeepsRevokes": "./ledger/", "carriedKnown": "./ledger/", "carriedWithTime": "./ledger/", "adoptUnknownSilent": "./cli/", "cliBootRefusalFallsBack": "./cli/", "cliBootNoSettle": "./cli/", "cliBootKeepsRefusedHome": "./cli/", "cliBootGenesisKeys": "./cli/", "clichainFatalAsFailed": "agent/clichain:TestChainInitFromASnapshotOfTheAnchors"})

JOIN_MUTANTS = {
    "joinNoSave": [("agent/join/join.go", "\tif err := j.Save(&o); err != nil {", "\tif err := error(nil); err != nil {")],
    "joinSavesAfterSending": [("agent/join/join.go", "\tif err := j.Save(&o); err != nil {\n\t\treturn 0, errors.Join(ErrStopped, err)\n\t}\n\tif err := ctx.Err(); err != nil {\n\t\treturn 0, stopped(err)\n\t}\n\ts, err := g.Sign(j.Key, j.Rand)\n\tif err != nil {\n\t\treturn 0, errors.Join(ErrStopped, err)\n\t}\n\tif err := j.Box.Put(ctx, &invite.Put{Slot: *j.at(invite.GuestSide, 1), Payload: s}); err != nil {\n\t\treturn 0, errors.Join(ErrUnknown, err)\n\t}\n", "\tif err := ctx.Err(); err != nil {\n\t\treturn 0, stopped(err)\n\t}\n\ts, err := g.Sign(j.Key, j.Rand)\n\tif err != nil {\n\t\treturn 0, errors.Join(ErrStopped, err)\n\t}\n\tif err := j.Box.Put(ctx, &invite.Put{Slot: *j.at(invite.GuestSide, 1), Payload: s}); err != nil {\n\t\treturn 0, errors.Join(ErrUnknown, err)\n\t}\n\tif err := j.Save(&o); err != nil {\n\t\treturn 0, errors.Join(ErrStopped, err)\n\t}\n")],
    "joinStopsOnEmptyLine": [("agent/join/join.go", "if line = strings.TrimSpace(line); line != \"\" || err != nil {", "if line = strings.TrimSpace(line); true {")],
    "joinCodeNoDeadline": [("agent/join/join.go", "\t\tcase <-ctx.Done():\n\t\t\tfmt.Fprintln(out)", "\t\tcase <-make(chan struct{}):\n\t\t\tfmt.Fprintln(out)")],
    "joinSilenceIsStopped": [("agent/join/join.go", "\tmsg, err := j.Box.Get(wait, j.at(invite.HostSide, 1))\n\tif err != nil {\n\t\treturn 0, errors.Join(ErrUnknown, err)", "\tmsg, err := j.Box.Get(wait, j.at(invite.HostSide, 1))\n\tif err != nil {\n\t\treturn 0, errors.Join(ErrStopped, err)")],
    "joinRefusedIsAdded": [("agent/join/join.go", "\tcase invite.Refused:\n\t\treturn 0, ErrRefused", "\tcase invite.Refused:\n\t\treturn 1, nil")],
    "joinUsedTwice": [("agent/join/files.go", "\t\tif m == mark {", "\t\tif m == mark && false {")],
    "joinOverwrites": [("agent/join/place_other.go", "func placeNew(tmp, path string) error { return os.Link(tmp, path) }", "func placeNew(tmp, path string) error { return os.Rename(tmp, path) }")],
    "joinUndoesUnknown": [("cmd/writ-agent/join.go", "return err == nil || errors.Is(err, join.ErrUnknown)", "return err == nil")],
    "joinOpenConfigDir": [("cmd/writ-agent/join.go", "\t\tif err := owned(d, s.root); err != nil {", "\t\tif err := owned(d, s.root); err != nil && false {")],
    "joinNoExpiryBound": [("agent/join/files.go", "!exp.After(now) || exp.After(now.Add(invite.OpenSlack))", "!exp.After(now)")],
    "joinNoAddressCheck": [("cmd/writ-agent/join.go", "if _, err := s.agentConfig([]bundle.Entry{{URL: s.t.URL}}, 0, 1, [32]byte{}); err != nil {", "if _, err := s.agentConfig([]bundle.Entry{{URL: s.t.URL}}, 0, 1, [32]byte{}); err != nil && false {")],
    "joinNoValidate": [("cmd/writ-agent/join.go", "\tif err := check.Validate(); err != nil {", "\tif err := error(nil); err != nil {")],
    "joinNotMarked": [("cmd/writ-agent/join.go", "\tif err := join.MarkUsed(s.used, s.t, now); err != nil {", "\tif err := error(nil); err != nil {")],
    "joinNoLock": [("cmd/writ-agent/join.go", "\tif !ok {\n\t\treturn errors.New(\"another join is running\")", "\tif !ok && false {\n\t\treturn errors.New(\"another join is running\")")],
    "joinUndoesRefused": [("cmd/writ-agent/join.go", " || errors.Is(err, join.ErrRefused)\n}", "\n}")],
    "joinRunSavesNothing": [("cmd/writ-agent/join.go", "\t\treturn s.save(o)", "\t\treturn nil")],
    "joinRunKeepsNothing": [("cmd/writ-agent/join.go", "\tcase keepFiles(err):", "\tcase false:")],
    "joinRunNoUndo": [("cmd/writ-agent/join.go", "\tdefault:\n\t\ts.undo()", "\tdefault:")],
    "joinLostSIsStopped": [("agent/join/join.go", "Payload: s}); err != nil {\n\t\treturn 0, errors.Join(ErrUnknown, err)", "Payload: s}); err != nil {\n\t\treturn 0, errors.Join(ErrStopped, err)")],
    "joinGarbledIsStopped": [("agent/join/join.go", "\tn, err := g.Notice(msg)\n\tif err != nil {\n\t\treturn 0, errors.Join(ErrUnknown, err)", "\tn, err := g.Notice(msg)\n\tif err != nil {\n\t\treturn 0, errors.Join(ErrStopped, err)")],
    "phoneNotPersonal": [("agent/mobile/join.go", "\tif !o.Op.Body.Enroll.Owner.Personal {", "\tif false {")],
    "phoneKeepsCancelled": [("agent/mobile/join.go", "return errors.Is(err, join.ErrCancelled) || errors.Is(err, join.ErrStopped) && wrote", "return errors.Is(err, join.ErrStopped) && wrote")],
    "phoneNoPackage": [("agent/mobile/join.go", "\tif err := join.WriteNew(filepath.Join(j.dir, PackageFile), o.Bundle, 0o600); err != nil {\n\t\treturn err\n\t}\n", "")],
    "phoneNotMarked": [("agent/mobile/join.go", "\tif err := join.MarkUsed(filepath.Join(dir, invitationsFile), t, now); err != nil {", "\tif err := error(nil); err != nil {")],
    "phoneOverSetUp": [("agent/mobile/join.go", "\tif _, err := os.Lstat(filepath.Join(dir, PackageFile)); !errors.Is(err, os.ErrNotExist) {", "\tif _, err := os.Lstat(filepath.Join(dir, PackageFile)); false && err != nil {")],
    "phoneNoBound": [("agent/mobile/join.go", "\tif err := join.Fresh(t, now); err != nil {", "\tif err := join.Fresh(t, now); false && err != nil {")],
    "phoneConfirmTwice": [("agent/mobile/join.go", "\tif !sent {\n\t\treturn JoinResult{}, ErrJoinState", "\tif !sent && false {\n\t\treturn JoinResult{}, ErrJoinState")],
    "bridgeJoinStaysBusy": [("agent/mobile/bridge/bridge.go", "\t\tif joining == st {\n\t\t\tjoining = nil\n\t\t}\n\t\tcancel()", "\t\tcancel()")],
    "bridgeConfirmTwice": [("agent/mobile/bridge/bridge.go", "if st == nil || st.j == nil || st.confirming {", "if st == nil || st.j == nil {")],
    "bridgeTwoAtOnce": [("agent/mobile/bridge/bridge.go", "\tif joining != nil {\n\t\tjoinMu.Unlock()\n\t\treturn nil, errJoining", "\tif false {\n\t\tjoinMu.Unlock()\n\t\treturn nil, errJoining")],
    "phoneRemovesOthersPackage": [("agent/mobile/join.go", "errors.Is(err, join.ErrStopped) && wrote\n}", "errors.Is(err, join.ErrStopped)\n}")],
    "joinSignsAfterCancel": [("agent/join/join.go", "\tif err := ctx.Err(); err != nil {\n\t\treturn 0, stopped(err)\n\t}\n\ts, err := g.Sign", "\ts, err := g.Sign")],
    "phoneKeepsUnsigned": [("agent/mobile/join.go", "errors.Is(err, join.ErrCancelled) || errors.Is(err, join.ErrStopped) && wrote", "errors.Is(err, join.ErrCancelled)")],
    "phoneNameAfterMark": [("agent/mobile/join.go", "\tif !codec.ValidLabel([]byte(name)) {", "\tif !codec.ValidLabel([]byte(name)) && false {")],
    "joinExistingDir": [("cmd/writ-agent/join.go", "\tfor _, p := range []string{s.config, s.genesis, s.dir} {", "\tfor _, p := range []string{s.config, s.genesis} {")],
}
MUTANTS.update(JOIN_MUTANTS)
PACKAGES.update({name: "agent/join:Test.*" for name, e in JOIN_MUTANTS.items() if e[0][0].startswith("agent/join/")})
PACKAGES.update({name: "cmd/writ-agent:TestJoin.*" for name, e in JOIN_MUTANTS.items() if e[0][0].startswith("cmd/writ-agent/")})
PACKAGES.update({name: "agent/mobile:TestJoin.*" for name, e in JOIN_MUTANTS.items() if e[0][0].startswith("agent/mobile/")})
PACKAGES.update({name: "agent/mobile/bridge:TestBridge(Join|Confirm).*" for name, e in JOIN_MUTANTS.items() if e[0][0].startswith("agent/mobile/bridge/")})
PACKAGES.update({name: "cmd/writ-agent:TestJoin.*" for name, e in JOIN_MUTANTS.items() if e[0][0] == "agent/join/files.go"})


RIGHTS_MUTANTS = {
    'snapNoCreateOp': [('snapshot/rights.go', '\tif create == NoOp {\n\t\treturn eraErr(e, NoOp, ErrRecordOps)\n\t}', '\tif create == NoOp {\n\t\treturn nil\n\t}'), ('snapshot/rights.go', '\tif create == NoOp {\n\t\treturn factErr(f, NoOp, ErrRecordOps)\n\t}', '\tif create == NoOp {\n\t\treturn nil\n\t}')],
    'snapNoCreateMatch': [('snapshot/rights.go', '\tcase !bytes.Equal(r.st.EraCaps(e), g.Caps.Bytes()),\n\t\tera.NodeLimit != g.NodeLimit, era.DeviceLimit != g.DeviceLimit, era.FactLimit != g.FactLimit,\n', '\tcase false,\n')],
    'snapNoCreateSubject': [('snapshot/rights.go', '\t\tif state.KID(ev.Aux) != era.Subject {', '\t\tif false {')],
    'snapNoExtendOp': [('snapshot/rights.go', '\t\tera.Term != term,\n', '\t\tterm == 0 && false,\n')],
    'snapNoAdoptOp': [('snapshot/rights.go', '\t\tera.Issuer != issuer, era.Author != author:', '\t\tterm == 0 && issuer == state.NoEra && author == state.NoKey:')],
    'snapNoCreateRights': [('snapshot/rights.go', '\tif err := r.eraAuth(e, create, g); err != nil {\n\t\treturn eraErr(e, create, err)\n\t}', ''), ('snapshot/rights.go', '\tif err := r.factAuth(f, create, o); err != nil {\n\t\treturn factErr(f, create, err)\n\t}', '')],
    'snapNoAdoptRights': [('snapshot/rights.go', '\t\t\tif err := r.eraAuth(e, ev.Op, nil); err != nil {', '\t\t\tif err := r.eraAuth(e, ev.Op, nil); false && err != nil {'), ('snapshot/rights.go', '\t\t\tif err := r.adoptFact(f, ev.Op); err != nil {', '\t\t\tif err := r.adoptFact(f, ev.Op); false && err != nil {')],
    'snapForeignEra': [('snapshot/rights.go', '\treturn c.Era != state.NoEra && r.st.Era(c.Era).Subject == c.Subject && r.aliveAt(c.Era, c.Time, p)', '\treturn c.Era != state.NoEra && r.aliveAt(c.Era, c.Time, p)')],
    'snapDeadAtOp': [('snapshot/rights.go', '\treturn ok && tau < term && tau < r.closedAt(e)', '\treturn ok && tau < term')],
    'snapTermNow': [('snapshot/rights.go', '\tterm, ok := r.ix.TermAt(e, p)\n\treturn ok', '\tterm, ok := r.st.Era(e).Term, true\n\treturn ok')],
    'snapNoChain': [('snapshot/rights.go', '\treturn r.ownAt(e, tau, p) && r.ownAt(issuer, tau, p)', '\treturn r.ownAt(e, tau, p) && issuer >= 0')],
    'snapSelfAuthority': [('snapshot/rights.go', '\tif a.Self(era.Subject) || tau >= r.revokedAt(era.Subject) || !r.authorEra(c, p) {', '\tif tau >= r.revokedAt(era.Subject) || !r.authorEra(c, p) {')],
    'snapRevokedSubjectEra': [('snapshot/rights.go', '\tif a.Self(era.Subject) || tau >= r.revokedAt(era.Subject) || !r.authorEra(c, p) {', '\tif a.Self(era.Subject) || !r.authorEra(c, p) {')],
    'snapNoCaps': [('snapshot/rights.go', '\t\tif g != nil && !r.rules.Issue(a, mine, g) || g == nil && !r.rules.AdoptEra(a, mine, era) {', '\t\tif false {')],
    'snapIssuerNow': [('snapshot/rights.go', '\t\tmine.Issuer, _, _ = r.ix.IssuerAt(c.Era, p)\n', '')],
    'snapAdoptNotOrphan': [('snapshot/rights.go', '\tif d > tau || tau >= addSat(d, r.window) {', '\tif tau >= addSat(d, r.window) {')],
    'snapAdoptOwnDead': [('snapshot/rights.go', '\tif !r.ownAt(e, tau, p) {\n\t\treturn ErrOrphan\n\t}', '')],
    'snapAdoptNoWindow': [('snapshot/rights.go', '\tif d > tau || tau >= addSat(d, r.window) {', '\tif d > tau {')],
    'snapProofNoTerm': [('snapshot/rights.go', '\td, _ := r.ix.TermAt(e, p)\n\tfor _, ev := range r.ix.EraEvents(e) {', '\td := uint64(never)\n\tfor _, ev := range r.ix.EraEvents(e) {')],
    'snapProofNoSubjectRevoke': [('snapshot/rights.go', '\ts, _ := r.ix.GrantSubject(e, p)\n\tfor _, ev := range r.ix.SubjectEvents(s) {', '\ts, _ := r.ix.GrantSubject(e, p)\n\tfor _, ev := range r.ix.SubjectEvents(s)[:0] {')],
    'snapChainPrevOnly': [('snapshot/rights.go', '\treturn min(r.proofDeath(prev, p), r.proofDeath(issuer, p))', '\treturn min(r.proofDeath(prev, p), uint64(issuer)|never)')],
    'snapNoExtendRight': [('snapshot/rights.go', '\tif !authz.Extend(r.actor(c), issuer) || !r.authorEra(c, ev.Op) ||', '\tif issuer == state.NoEra && false || !r.authorEra(c, ev.Op) ||')],
    'snapExtendDeadEra': [('snapshot/rights.go', '\t\t!authz.ExtendTerm(r.aliveAt(e, c.Time, ev.Op), term, ev.Value) {', '\t\t!authz.ExtendTerm(true, term, ev.Value) {')],
    'snapExtendNoLonger': [('snapshot/rights.go', '\t\t!authz.ExtendTerm(r.aliveAt(e, c.Time, ev.Op), term, ev.Value) {', '\t\t!authz.ExtendTerm(r.aliveAt(e, c.Time, ev.Op), term*0, ev.Value) {')],
    'snapExtendNoAuthorEra': [('snapshot/rights.go', '\tif !authz.Extend(r.actor(c), issuer) || !r.authorEra(c, ev.Op) ||', '\tif !authz.Extend(r.actor(c), issuer) ||')],
    'snapNoBasisOp': [('snapshot/rights.go', '\tif fact.Basis != basis || fact.Author != author || fact.RefIndex >= c.N {', '\t_, _ = basis, author\n\tif fact.RefIndex >= c.N {')],
    'snapNoNodeMatch': [('snapshot/rights.go', '\t\treturn r.nodeMatch(f, b)', '\t\treturn nil')],
    'snapNoTagMatch': [('snapshot/rights.go', '\treturn ok && want.Equal(r.st.FactAsOp(f).Tag)', '\treturn ok && want.Equal(want)')],
    'snapNoPoolMatch': [('snapshot/rights.go', '\t\tif fact.Kind != state.FactPool || p.Key != r.keyOf(b.Key) || !st.PoolArea(f).Equal(b.Owner) || p.MemberLimit != b.MemberLimit {', '\t\tif fact.Kind != state.FactPool || p.Key != r.keyOf(b.Key) {')],
    'snapNoAssertMatch': [('snapshot/rights.go', '\t\tif !bytes.Equal(r.buf, r.buf2) {', '\t\tif len(r.buf) == 0 {')],
    'snapFactNoAuthorEra': [('snapshot/rights.go', '\tif c.Flags&FlagRoot != 0 || !r.authorEra(c, p) {\n\t\treturn ErrOpRight\n\t}\n\ta := r.actor(c)', '\tif c.Flags&FlagRoot != 0 {\n\t\treturn ErrOpRight\n\t}\n\ta := r.actor(c)')],
    'snapNoArea': [('snapshot/rights.go', '\t\t} else if !r.rules.EnrollArea(a, b.Owner.Area, b.Tags) {', '\t\t} else if false {')],
    'snapPersonalAny': [('snapshot/rights.go', '\t\t\tif !r.rules.EnrollOwn(a, st.Node(state.FID(c.First)).Subject, b.Tags) {', '\t\t\tif false {')],
    'snapNoNetworkIPv4': [('snapshot/rights.go', '\t\tif b.HasIPv4 && !authz.NetworkIPv4(b.IPv4) {', '\t\tif false {')],
    'snapNoPoolRight': [('snapshot/rights.go', '\t\tif !r.rules.Pool(a, &o.Body.Pool) {', '\t\tif false {')],
    'snapNoFactRight': [('snapshot/rights.go', '\t\tif r.rules.FactRight(a, b, node) != authz.OK {', '\t\tif false {')],
    'snapAssertGoneNode': [('snapshot/rights.go', '\t\t\tif gone := st.Fact(node).GoneAt; gone != 0 && gone <= tau {', '\t\t\tif gone := st.Fact(node).GoneAt; false && gone <= tau {')],
    'snapNoReservedRoute': [('snapshot/rights.go', 'if b.Kind == op.FactRoute && (authz.ReservedRoute(b.Prefixes, st.Params().NetworkPrefix) || ', 'if b.Kind == op.FactRoute && (false || ')],
    'snapAdoptFactNoRight': [('snapshot/rights.go', '\tif r.rules.AdoptFact(r.actor(c), f) != authz.OK {', '\tif false {')],
    'snapNoRevokeRight': [('snapshot/rights.go', '\tif !authz.RevokeEra(a, era) || a.Era != state.NoEra && !r.authorEra(c, p) || a.Root && a.Era != state.NoEra {', '\tif a.Era != state.NoEra && !r.authorEra(c, p) || a.Root && a.Era != state.NoEra {')],
    'snapRevokeIssuerNow': [('snapshot/rights.go', '\tera.Issuer, _, _ = r.ix.IssuerAt(e, p)\n\tera.Subject, _ = r.ix.GrantSubject(e, p)', '\tera.Subject, _ = r.ix.GrantSubject(e, p)')],
    'snapRevokeSubjectNow': [('snapshot/rights.go', '\tera.Subject, _ = r.ix.GrantSubject(e, p)\n', '')],
    'snapRevokeNoAuthorEra': [('snapshot/rights.go', ' || a.Era != state.NoEra && !r.authorEra(c, p) || a.Root', ' || a.Root')],
    'snapRevokeNotBinding': [('snapshot/rights.go', '\tif r.closedAt(e) > c.Time {\n\t\treturn eraErr(e, p, ErrBinding)\n\t}\n\treturn nil', '\treturn nil')],
    'snapNoSubjRevokeRight': [('snapshot/rights.go', '\tif !authz.RevokeSubject(r.actor(c), s) {', '\tif false {')],
    'snapSubjRevokeAnyEra': [('snapshot/rights.go', '\tif !authz.RevokeSubject(r.actor(c), s) {', '\tif a := r.actor(c); !authz.RevokeSubject(authz.Actor{Root: a.Root, Author: a.Author, Subject: a.Subject, Era: state.NoEra}, s) {')],
    'snapSubjNotBinding': [('snapshot/rights.go', '\tif r.revokedAt(s) > c.Time {', '\tif false {')],
    'snapSubjNotBindingEras': [('snapshot/rights.go', '\t\tif term, _ := r.ix.TermAt(e, p); term > c.Time && r.closedAt(e) > c.Time {', '\t\tif false {')],
    'snapNoNarrowBound': [('snapshot/rights.go', '\t\tif closed > r.t || ok && closed < r.ix.Op(g).Time {', '\t\tif false && ok {')],
    'snapNoGoneBound': [('snapshot/rights.go', '\t\tif gone > r.t || ok && gone < r.ix.Op(cr).Time {', '\t\tif false && ok {')],
    'snapNoRevokedBound': [('snapshot/rights.go', '\t\tif key.RevokedAt > r.t || key.Counter < r.ix.LastCounter(k) {', '\t\tif key.Counter < r.ix.LastCounter(k) {')],
    'snapNoCounterBound': [('snapshot/rights.go', '\t\tif key.RevokedAt > r.t || key.Counter < r.ix.LastCounter(k) {', '\t\tif key.RevokedAt > r.t {')],
    'snapNoLimitNow': [('snapshot/rights.go', '\t\tif st.Alive(e, r.t) && !r.rules.Fits(e, r.t, authz.Need{}) {', '\t\tif false {')],
    'snapNoUniqueNames': [('snapshot/rights.go', '\tif err := st.CheckUnique(r.t); err != nil {', '\tif err := st.CheckUnique(r.t); false && err != nil {')],
    'snapNoClosure': [('snapshot/rights.go', '\tr.cl.run()\n', '')],
}
MUTANTS.update(RIGHTS_MUTANTS)
PACKAGES.update({name: "./snapshot/" for name in RIGHTS_MUTANTS})

def defined_twice():
    import ast
    tree = ast.parse(open(os.path.abspath(__file__)).read())
    seen = {}

    def edits(v):
        if isinstance(v, ast.Name):
            return isinstance(globals().get(v.id), list)
        return isinstance(v, (ast.List, ast.ListComp, ast.BinOp))

    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if isinstance(k, ast.Constant) and isinstance(k.value, str) and edits(v):
                    seen.setdefault(k.value, []).append(k.lineno)
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Subscript):
            t = node.targets[0]
            if isinstance(t.value, ast.Name) and t.value.id.endswith("MUTANTS") and isinstance(t.slice, ast.Constant) and edits(node.value):
                seen.setdefault(t.slice.value, []).append(node.lineno)
    return {name: lines for name, lines in seen.items() if len(lines) > 1}


def stale():
    out = []
    for name, edits in MUTANTS.items():
        for f, old, _ in edits:
            try:
                n = open(os.path.join(ROOT, f)).read().count(old)
            except FileNotFoundError:
                n = -1
            if n != 1:
                out.append((name, f, n))
    return out


PULSESETS_MUTANTS = {
    "keysAtAnyHeight": [("anchor/app.go", "\tcase h == s.height+1:\n\t\treturn s.cur, true\n\t}\n\treturn nil, false", "\tcase h == s.height+1:\n\t\treturn s.cur, true\n\t}\n\treturn s.cur, true")],
    "keysAtCurForLast": [("anchor/app.go", "\tcase h == s.height:\n\t\treturn s.prev, true", "\tcase h == s.height:\n\t\treturn s.cur, true")],
    "prevSetNotKept": [("anchor/app.go", "\ta.prevSet = freshOf(a.s, before)\n", "")],
    "prevSetNotRestored": [("anchor/snap.go", "m.Time, m.AppHash, prev, prevVals", "m.Time, m.AppHash, nil, prevVals")],
    "pulseSignsUnknownSet": [("anchor/pulse.go", "\t\tif _, ok := p.keys(uint64(h)); !ok {\n\t\t\treturn nil\n\t\t}\n", "")],
    "gatherKeysNext": [("anchor/pulse.go", "\tkeys, ok := p.keys(uint64(h))\n\tif !ok {\n\t\treturn\n\t}\n\tvar wg", "\tkeys, ok := p.keys(uint64(h) + 1)\n\tif !ok {\n\t\treturn\n\t}\n\tvar wg")],
    "gatherKeysPrev": [("anchor/pulse.go", "\tkeys, ok := p.keys(uint64(h))\n\tif !ok {\n\t\treturn\n\t}\n\tvar wg", "\tkeys, ok := p.keys(uint64(h) - 1)\n\tif !ok {\n\t\treturn\n\t}\n\tvar wg")],
    "gatherUnknownProceeds": [("anchor/pulse.go", "\tkeys, ok := p.keys(uint64(h))\n\tif !ok {\n\t\treturn\n\t}\n\tvar wg", "\tkeys, _ := p.keys(uint64(h))\n\tvar wg")],
    "pulseTimePrevHeight": [("anchor/pulse.go", "\t\tif keys, ok = p.keys(pulse.Height); !ok {", "\t\tif keys, ok = p.keys(pulse.Height - 1); !ok {")],
    "pulseTimeNextHeight": [("anchor/pulse.go", "\t\tif keys, ok = p.keys(pulse.Height); !ok {", "\t\tif keys, ok = p.keys(pulse.Height + 1); !ok {")],
    "peerKeysCurOnly": [("anchor/app.go", "\tfor _, k := range s.prev {", "\tfor _, k := range s.prev[:0] {")],
    "peerKeysPrevOnly": [("anchor/app.go", "\tout := slices.Clone(s.cur)\n", "\tout := slices.Clone(s.cur[:0])\n")],
    "completeUnknownTrue": [("anchor/pulse.go", "\tkeys, ok := p.keys(pulse.Height)\n\tif !ok {\n\t\treturn false\n\t}", "\tkeys, ok := p.keys(pulse.Height)\n\tif !ok {\n\t\treturn true\n\t}")],
    "prevSetAfterBlock": [("anchor/app.go", "\ta.prevSet = freshOf(a.s, before)\n", "\ta.prevSet = freshOf(a.s, a.s.Control().Anchors)\n")],
    "stepChecksNextHeight": [("anchor/pulse.go", "\t\tif _, ok := p.keys(uint64(h)); !ok {", "\t\tif _, ok := p.keys(uint64(h) + 1); !ok {")],
    "servingIgnoresComplete": [("anchor/pulse.go", "\tif sp := p.cur.Load(); sp != nil && sp.complete {", "\tif sp := p.cur.Load(); sp != nil {")],
    "keysAtPrevForNext": [("anchor/app.go", "\tcase h == s.height+1:\n\t\treturn s.cur, true", "\tcase h == s.height+1:\n\t\treturn s.prev, true")],
}
MUTANTS.update(PULSESETS_MUTANTS)
PACKAGES.update({name: "anchor:TestPulse.*|TestAnchorKeysA.*" for name in PULSESETS_MUTANTS})

ANCHORSET1_MUTANTS = {
    "anchorAddrUnderRules0": [("fold/control.go", "\t\tif a.HasEndpoint != v1 {", "\t\tif !a.HasEndpoint && v1 {")],
    "anchorNoAddrUnderRules1": [("fold/control.go", "\t\tif a.HasEndpoint != v1 {", "\t\tif a.HasEndpoint && !v1 {")],
    "anchorTwoPerBlock": [("fold/control.go", "\tcase v1 && !slices.Equal(f.anchors, cur):", "\tcase v1 && !slices.Equal(f.anchors, cur) && false:")],
    "anchorRule1Unchecked": [("fold/control.go", "\tcase v1 && !authz.AnchorChange1(cur, &b.Remove, b.Add.Len(), x.t):\n\t\treturn ErrState\n", "")],
    "anchorReservedEndpoint": [("fold/control.go", "\t\tif v1 && !params.PublicAddress(&a.Endpoint.Addr, network) {", "\t\tif v1 && !params.PublicAddress(&a.Endpoint.Addr, network) && false {")],
    "anchorEndpointTaken": [("fold/control.go", "\tif v1 && !authz.EndpointsDistinct(cur, b) {", "\tif v1 && !authz.EndpointsDistinct(cur, b) && false {")],
    "anchorEndpointRemovedStillTaken": [("authz/bounds.go", "\t\tif e.Port == 0 || removed(&b.Remove, cur[i].Validator) {", "\t\tif e.Port == 0 {")],
    "timelineAddrUnderRules0": [("snapshot/timeline.go", "\t\tif a.HasEndpoint != v1 || anchorPresent(tl.cur, v) {", "\t\tif !a.HasEndpoint && v1 || anchorPresent(tl.cur, v) {")],
    "timelineTwoPerBlock": [("snapshot/timeline.go", "\tif tl.startAt == h && v1 {", "\tif tl.startAt == h && v1 && false {")],
    "timelineRule1Unchecked": [("snapshot/timeline.go", "\tcase v1 && !authz.AnchorChange1(tl.cur, &b.Remove, b.Add.Len(), t):", "\tcase v1 && !authz.AnchorChange1(tl.cur, &b.Remove, b.Add.Len(), t) && false:")],
    "timelineReservedEndpoint": [("snapshot/timeline.go", "\t\tif v1 && !params.PublicAddress(&a.Endpoint.Addr, ix.st.Params().NetworkPrefix) {", "\t\tif v1 && !params.PublicAddress(&a.Endpoint.Addr, ix.st.Params().NetworkPrefix) && false {")],
    "timelineEndpointTaken": [("snapshot/timeline.go", "\tif v1 && !authz.EndpointsDistinct(tl.cur, b) {", "\tif v1 && !authz.EndpointsDistinct(tl.cur, b) && false {")],
    "timelineSinceNotSet": [("snapshot/timeline.go", "\t\t\tnext.Endpoint, next.Since = a.Endpoint, t", "\t\t\tnext.Endpoint = a.Endpoint")],
    "regenAddrUnderRules0": [("regen/regen.go", "(r.AppVersion == 0 || !params.PublicAddress", "(!params.PublicAddress")],
    "regenAddrReserved": [("regen/regen.go", "|| !params.PublicAddress(&a.Endpoint.Addr, network)) {", "|| !params.PublicAddress(&a.Endpoint.Addr, network) && false) {")],
    "regenAddrDuplicate": [("regen/regen.go", "\tif !authz.EndpointsDistinct(nil, &op.AnchorSet{Add: r.Anchors}) {", "\tif false && !authz.EndpointsDistinct(nil, &op.AnchorSet{Add: r.Anchors}) {")],
    "regenAddrChangeKept": [("regen/regen.go", " && o.Endpoint == a.Endpoint)", ")")],
    "timelineRegenDropsAddress": [("snapshot/timeline.go", "\t\t\tix.introAt[k] = pos\n\t\t}\n\t\ttl.cur = append(tl.cur, state.Anchor{Validator: a.Validator, Freshness: k, Endpoint: a.Endpoint})", "\t\t\tix.introAt[k] = pos\n\t\t}\n\t\ttl.cur = append(tl.cur, state.Anchor{Validator: a.Validator, Freshness: k})")],
    "anchorRecordDropsAddress": [("state/hash.go", "\t\tif a.Endpoint.Port != 0 {\n\t\t\tdst = a.Endpoint.Append(dst)", "\t\tif false {\n\t\t\tdst = a.Endpoint.Append(dst)")],
    "restoreAnchorAnyLength": [("state/restore.go", "\t\tif m != 2 && m != 4 {", "\t\tif m < 2 {")],
    "anchorSinceNotSet": [("state/ops.go", "\t\t\ta.Endpoint, a.Since = anchor.Endpoint, since", "\t\t\ta.Endpoint = anchor.Endpoint")],
    "anchorThirdAtFour": [("authz/bounds.go", "\tif n >= 4 && 3*(remove.Len()+added) >= n {", "\tif n >= 4 && 3*(remove.Len()+added) > n {")],
    "anchorAnyChangeAtFour": [("authz/bounds.go", "\tif n >= 4 && 3*(remove.Len()+added) >= n {", "\tif n > 4 && 3*(remove.Len()+added) >= n {")],
    "anchorNoSurvivor": [("authz/bounds.go", "\t\tif a.Since == 0 || a.Since <= t && t-a.Since >= AnchorTenure {\n\t\t\treturn true\n\t\t}\n\t}\n\treturn false", "\t\tif a.Since == 0 || a.Since <= t && t-a.Since >= AnchorTenure {\n\t\t\treturn true\n\t\t}\n\t}\n\treturn true")],
    "anchorSurvivorImmature": [("authz/bounds.go", "a.Since <= t && t-a.Since >= AnchorTenure", "a.Since <= t")],
    "anchorSurvivorRemoved": [("authz/bounds.go", "\t\tif removed(remove, a.Validator) {\n\t\t\tcontinue\n\t\t}\n", "")],
    "endpointPortZero": [("op/bodies.go", "\tif p == 0 || p > 65535 {", "\tif p > 65535 {")],
}
MUTANTS.update(ANCHORSET1_MUTANTS)
PACKAGES.update({name: "./state/" for name in ("anchorRecordDropsAddress", "restoreAnchorAnyLength", "anchorSinceNotSet")})
PACKAGES.update({name: "./authz/" for name in ("anchorThirdAtFour", "anchorAnyChangeAtFour", "anchorNoSurvivor", "anchorSurvivorImmature", "anchorSurvivorRemoved")})
PACKAGES.update({name: "./snapshot/" for name in ("timelineTwoPerBlock", "timelineRule1Unchecked", "timelineReservedEndpoint", "timelineEndpointTaken", "timelineSinceNotSet")})
PACKAGES.update({name: "./regen/" for name in ("regenAddrReserved", "regenAddrDuplicate", "regenAddrChangeKept")})
PACKAGES["timelineRegenDropsAddress"] = "./snapshot/"
PACKAGES.update({"timelineAddrUnderRules0": "./snapshot/", "regenAddrUnderRules0": "./regen/", "endpointPortZero": "./op/"})

ANCHORSET1_MORE_MUTANTS = {
    "anchorSet1TwoPerBlockLenOnly": [("fold/control.go", "\tcase v1 && !slices.Equal(f.anchors, cur):", "\tcase v1 && len(f.anchors) != len(cur) && !slices.Equal(f.anchors, cur):")],
    "anchorSet1FoldAddsSameEndpoint": [("authz/bounds.go", "\t\tfor o := c; o.Next(); {", "\t\tfor o := c; false && o.Next(); {")],
    "anchorSet1FoldNoNetwork": [("fold/control.go", "\tnetwork := f.s.Params().NetworkPrefix\n", "\tvar network [6]byte\n")],
    "anchorSet1TimelineEndpointRemovedStillTaken": [("authz/bounds.go", "\t\tif e.Port == 0 || removed(&b.Remove, cur[i].Validator) {", "\t\tif e.Port == 0 {")],
    "anchorSet1TimelineAddsSameEndpoint": [("authz/bounds.go", "\t\tfor o := c; o.Next(); {", "\t\tfor o := c; false && o.Next(); {")],
    "anchorSet1TimelineNoNetwork": [("snapshot/timeline.go", "params.PublicAddress(&a.Endpoint.Addr, ix.st.Params().NetworkPrefix)", "params.PublicAddress(&a.Endpoint.Addr, params.ULA{})")],
    "anchorSet1RegenNoNetwork": [("regen/regen.go", "!params.PublicAddress(&a.Endpoint.Addr, network)", "!params.PublicAddress(&a.Endpoint.Addr, params.ULA{})")],
    "anchorSet1TenureOneSecondAuthz": [("authz/bounds.go", "const AnchorTenure = 30 * params.Day", "const AnchorTenure = 1")],
    "anchorSet1ThirdOfSetAfter": [("authz/bounds.go", "\tn := len(cur)\n", "\tn := len(cur) - remove.Len() + added\n")],
    "anchorSet1ThirdIgnoresPureGrowth": [("authz/bounds.go", "\tif n >= 4 && 3*(remove.Len()+added) >= n {", "\tif n >= 4 && remove.Len() > 0 && 3*(remove.Len()+added) >= n {")],
    "anchorSet1HashLongBySinceState": [("state/hash.go", "\t\tif a.Endpoint.Port == 0 {\n\t\t\tdst = codec.AppendArray(dst, 2)", "\t\tif a.Since == 0 {\n\t\t\tdst = codec.AppendArray(dst, 2)"), ("state/hash.go", "\t\tif a.Endpoint.Port != 0 {\n\t\t\tdst = a.Endpoint.Append(dst)", "\t\tif a.Since != 0 {\n\t\t\tdst = a.Endpoint.Append(dst)")],
    "anchorSet1HashLongBySinceSnap": [("state/hash.go", "\t\tif a.Endpoint.Port == 0 {\n\t\t\tdst = codec.AppendArray(dst, 2)", "\t\tif a.Since == 0 {\n\t\t\tdst = codec.AppendArray(dst, 2)"), ("state/hash.go", "\t\tif a.Endpoint.Port != 0 {\n\t\t\tdst = a.Endpoint.Append(dst)", "\t\tif a.Since != 0 {\n\t\t\tdst = a.Endpoint.Append(dst)")],
    "anchorSet1StateRegenDropsAddress": [("state/ops.go", "\t\tif a.HasEndpoint {\n\t\t\tanchor.Endpoint = a.Endpoint\n\t\t}\n", "")],
    "anchorSet1RegenKeptDropsAddress": [("regen/regen.go", " && o.Endpoint == a.Endpoint)", " && (o.Endpoint == a.Endpoint || !a.HasEndpoint))")],
    "anchorSet1RegenIdsNoEndpoint": [("regen/regen.go", "Freshness: s.Key(a.Freshness).ID, Endpoint: a.Endpoint}", "Freshness: s.Key(a.Freshness).ID}")],
    "anchorSet1TimelineRegenIdsNoEndpoint": [("snapshot/timeline.go", "Freshness: ix.st.Key(a.Freshness).ID, Endpoint: a.Endpoint})", "Freshness: ix.st.Key(a.Freshness).ID})")],
}

ANCHORSET1_SINCE_MUTANTS = {
    "anchorSet1SurvivorSinceResetState": [("state/ops.go", "\t\tif !gone {\n\t\t\tnext = append(next, a)\n\t\t}", "\t\tif !gone {\n\t\t\tif a.Endpoint.Port != 0 {\n\t\t\t\ta.Since = since\n\t\t\t}\n\t\t\tnext = append(next, a)\n\t\t}")],
    "anchorSet1SurvivorSinceResetStateSnap": [("state/ops.go", "\t\tif !gone {\n\t\t\tnext = append(next, a)\n\t\t}", "\t\tif !gone {\n\t\t\tif a.Endpoint.Port != 0 {\n\t\t\t\ta.Since = since\n\t\t\t}\n\t\t\tnext = append(next, a)\n\t\t}")],
    "anchorSet1SurvivorSinceResetTimeline": [("snapshot/timeline.go", "\t\tif !gone {\n\t\t\ttl.cur[n] = a\n", "\t\tif !gone {\n\t\t\tif v1 && a.Endpoint.Port != 0 {\n\t\t\t\ta.Since = t\n\t\t\t}\n\t\t\ttl.cur[n] = a\n")],
}

ANCHORSET1_BLOCK_MUTANTS = {
    "anchorSet1FlagNotCompare": [
        ("fold/fold.go", "\tanchors []state.Anchor\n", "\tanchors []state.Anchor\n\tseen    bool\n"),
        ("fold/fold.go", "func (f *Fold) startBlock() {\n\tf.anchors = f.s.Control().Anchors\n", "func (f *Fold) startBlock() {\n\tf.anchors = f.s.Control().Anchors\n\tf.seen = false\n"),
        ("fold/control.go", "\tcase v1 && !slices.Equal(f.anchors, cur):\n", "\tcase v1 && (f.seen || len(cur) < 0 && !slices.Equal(f.anchors, cur)):\n"),
        ("fold/control.go", "\tf.s.SetAnchors(&b.Remove, &b.Add, x.t)\n", "\tf.s.SetAnchors(&b.Remove, &b.Add, x.t)\n\tf.seen = f.seen || v1\n"),
    ],
}

PACKAGES.update({"anchorSet1TimelineEndpointRemovedStillTaken": "./snapshot/", "anchorSet1TimelineAddsSameEndpoint": "./snapshot/", "anchorSet1TimelineNoNetwork": "./snapshot/",
    "anchorSet1RegenNoNetwork": "./regen/", "anchorSet1TenureOneSecondAuthz": "./authz/", "anchorSet1ThirdOfSetAfter": "./authz/",
    "anchorSet1ThirdIgnoresPureGrowth": "./authz/", "anchorSet1HashLongBySinceState": "./state/", "anchorSet1HashLongBySinceSnap": "./snapshot/", "anchorSet1StateRegenDropsAddress": "./regen/",
    "anchorSet1RegenKeptDropsAddress": "./regen/", "anchorSet1RegenIdsNoEndpoint": "./regen/", "anchorSet1TimelineRegenIdsNoEndpoint": "./snapshot/",
    "anchorSet1SurvivorSinceResetStateSnap": "./snapshot/", "anchorSet1SurvivorSinceResetTimeline": "./snapshot/"})
ANCHORSET1_MORE_MUTANTS["timelineDupValidatorOnlyRules1"] = [("snapshot/timeline.go", "\t\tif same > 1 {\n\t\t\treturn ErrTimeline", "\t\tif same > 1 && v1 {\n\t\t\treturn ErrTimeline")]
PACKAGES["timelineDupValidatorOnlyRules1"] = "./snapshot/"
ANCHORSET1_MORE_MUTANTS["timelineDupValidator"] = [("snapshot/timeline.go", "\t\tif same > 1 {\n\t\t\treturn ErrTimeline", "\t\tif same > 2 {\n\t\t\treturn ErrTimeline")]
PACKAGES["timelineDupValidator"] = "./snapshot/"
for _m in (ANCHORSET1_MORE_MUTANTS, ANCHORSET1_SINCE_MUTANTS, ANCHORSET1_BLOCK_MUTANTS):
    MUTANTS.update(_m)

BEFORE_RULES1_MUTANTS = {
    "anchorSpecPortZero": [("op/endpoint.go", "\t\te.Port != 0 && e.P2PPort != 0 &&", "\t\te.P2PPort != 0 &&")],
    "anchorSpecMapped": [("op/endpoint.go", " || ap.Addr().Is4In6() {", " {"), ("op/endpoint.go", "e.Addr.Size == 16 && [12]byte(e.Addr.Addr[:12]) != v4InV6", "e.Addr.Size == 16")],
    "opTextHidesAddress": [("optext/optext.go", "name(a.Freshness.ID()), Endpoint(a))", "name(a.Freshness.ID()), \"\")")],
    "regenShowHidesAddress": [("cli/regen.go", "a.Freshness.Bytes, endpointSpecOf(&a.Endpoint))", "a.Freshness.Bytes, \"\")")],
    "chainShowHidesAddress": [("cli/dev.go", "specLine(s, &a), e.nameOf", "specLine(s, &state.Anchor{Validator: a.Validator, Freshness: a.Freshness}), e.nameOf")],
    "endpointSpecShortNodeID": [("op/endpoint.go", "hex.EncodeToString(e.NodeID[:])\n", "hex.EncodeToString(e.NodeID[:4])\n")],
    "anchorSpecZone": [("op/endpoint.go", " || ap.Addr().Zone() != \"\"", "")],
    "genesisTakesAddress": [("cli/chain.go", "\t\t\tif a.HasEndpoint != (*rules >= 1) {", "\t\t\tif !a.HasEndpoint && *rules >= 1 {")],
    "endpointNotShown": [("optext/optext.go", "\treturn \" at \" + netip.AddrPortFrom(e.Addr.Netip(), e.Port).String() + \" p2p \" + strconv.Itoa(int(e.P2PPort)) + \" node \" + hex.EncodeToString(e.NodeID[:])", "\t_ = e\n\treturn \"\"")],
}
MUTANTS.update(BEFORE_RULES1_MUTANTS)
PACKAGES.update({"anchorSpecPortZero": "./cli/", "anchorSpecMapped": "./cli/", "endpointNotShown": "./optext/", "opTextHidesAddress": "./optext/", "regenShowHidesAddress": "./cli/", "chainShowHidesAddress": "./cli/", "endpointSpecShortNodeID": "./cli/", "anchorSpecZone": "./cli/", "genesisTakesAddress": "./cli/"})

REMOVAL_MUTANTS = {
    "removalWithoutSigning": [("anchor/node.go", "last == 0 || last >= n.App.height || n.App.validatorIn(v)", "last >= n.App.height || n.App.validatorIn(v)")],
    "removalBeforeItsVoteGoesOut": [("anchor/node.go", "last == 0 || last >= n.App.height || n.App.validatorIn(v)", "last == 0 || last > n.App.height || n.App.validatorIn(v)")],
    "removalWhileValidator": [("anchor/node.go", "last == 0 || last >= n.App.height || n.App.validatorIn(v)", "last == 0 || last >= n.App.height || n.App.validatorIn(v) && false")],
    "removalAtTheChange": [("anchor/app.go", "\treturn slices.Contains(s.prevVals, v) || slices.Contains(s.curVals, v)", "\treturn slices.Contains(s.curVals, v)")],
    "removalByLaterSetOnly": [("anchor/app.go", "\treturn slices.Contains(s.prevVals, v) || slices.Contains(s.curVals, v)", "\treturn slices.Contains(s.prevVals, v)")],
    "eraseNoMarker": [("anchor/node.go", "osfile.WriteAtomic(filepath.Join(n.home, RemovedFile),", "osfile.WriteAtomic(filepath.Join(n.home, \"elsewhere\"),")],
    "startIgnoresMarker": [("anchor/node.go", "\tif _, err := os.Lstat(filepath.Join(home, RemovedFile)); !errors.Is(err, fs.ErrNotExist) {", "\tif _, err := os.Lstat(filepath.Join(home, RemovedFile)); false && !errors.Is(err, fs.ErrNotExist) {")],
    "startMarkerKeepsKeys": [("anchor/node.go", "\t\tif err := eraseKeys(homeKeys(home)); err != nil {\n\t\t\treturn nil, err\n\t\t}\n", "")],
    "startMarkerAnyEntry": [("anchor/node.go", "\t\tif !ownMarker(filepath.Join(home, RemovedFile)) {\n\t\t\treturn nil, ErrMarker\n\t\t}\n", "")],
    "markerAnyContent": [("anchor/node.go", "\tif !ok || !strings.HasSuffix(rest, \"\\n\") {", "\tif false && !ok || !strings.HasSuffix(rest, \"\\n\") {")],
    "startCheckGone": [("anchor/node.go", "\tnd.checkRemoved(gate)\n\treturn nd, nil", "\treturn nd, nil")],
    "commitHookGone": [("anchor/node.go", "\t\tif committed != nil {\n\t\t\tcommitted()\n\t\t}\n\t\tnd.checkRemoved(gate)\n", "\t\tif committed != nil {\n\t\t\tcommitted()\n\t\t}\n")],
    "prevValsNotRestored": [("anchor/snap.go", "m.AppHash, prev, prevVals", "m.AppHash, prev, nil")],
    "homeKeysNoValidatorKey": [("anchor/node.go", "\treturn []string{cfg.PrivValidatorKeyFile(), cfg.NodeKeyFile(), filepath.Join(home, FreshnessFile),", "\treturn []string{cfg.NodeKeyFile(), filepath.Join(home, FreshnessFile),")],
    "homeKeysNoFreshness": [("anchor/node.go", "\treturn []string{cfg.PrivValidatorKeyFile(), cfg.NodeKeyFile(), filepath.Join(home, FreshnessFile),", "\treturn []string{cfg.PrivValidatorKeyFile(), cfg.NodeKeyFile(),")],
    "nodeKeysNoValidatorKey": [("anchor/node.go", "\t\tkeys: []string{cfg.PrivValidatorKeyFile(), cfg.NodeKeyFile(),", "\t\tkeys: []string{cfg.NodeKeyFile(),")],
}
MUTANTS.update(REMOVAL_MUTANTS)
PACKAGES.update({name: "anchor:TestRemovedAnchor(StopsAfter|Rule|MarkerAndErase).*" for name in REMOVAL_MUTANTS})
PACKAGES.update({name: "anchor:TestRemovedAnchor(ErasesItsKeysAndExits|StopsAtStartWithoutNewBlocks)" for name in ("startCheckGone", "commitHookGone", "nodeKeysNoValidatorKey")})

NODEID_LAX = ("op/bodies.go", "\tif err := d.FixedBytes(e.NodeID[:]); err != nil {\n\t\treturn err\n\t}\n", "\tb, err := d.Bytes()\n\tif err != nil {\n\t\treturn err\n\t}\n\tcopy(e.NodeID[:], b)\n")
NODEID_ZERO = ("op/bodies.go", "\tif e.NodeID == [20]byte{} {\n\t\treturn ErrValue\n\t}\n", "")
ENDPOINT_NODEID_MUTANTS = {
    "endpointIPTaken": [("op/endpoint.go", "\treturn e.NodeID == o.NodeID || e.Addr == o.Addr\n", "\treturn e.NodeID == o.NodeID\n")],
    "endpointNodeIDTaken": [("op/endpoint.go", "\treturn e.NodeID == o.NodeID || e.Addr == o.Addr\n", "\treturn e.Addr == o.Addr\n")],
    "endpointIPTakenOnlyAtAPort": [("op/endpoint.go", "\treturn e.NodeID == o.NodeID || e.Addr == o.Addr\n", "\treturn e.NodeID == o.NodeID || e.Addr == o.Addr && (e.Port == o.Port || e.Port == o.P2PPort || e.P2PPort == o.Port || e.P2PPort == o.P2PPort)\n")],
    "endpointKeptPairRemoved": [("authz/bounds.go", "o.Port != 0 && !removed(&b.Remove, cur[j].Validator) && e.Clashes(o)", "o.Port != 0 && e.Clashes(o)")],
    "endpointKeptPairsUnchecked": [("authz/bounds.go", "\t\tfor j := i + 1; j < len(cur); j++ {", "\t\tfor j := len(cur); j < len(cur); j++ {")],
    "endpointNodeIDLenAny": [NODEID_LAX],
    "endpointNodeIDZero": [NODEID_ZERO],
    "restoreNodeIDZero": [NODEID_ZERO],
    "regenNodeIDZero": [NODEID_ZERO],
    "manifestNodeIDZero": [NODEID_ZERO],
    "addressDecodeKeepsBytes": [("op/values.go", "\ta.Size, a.Addr = uint8(len(b)), [16]byte{}\n", "\ta.Size = uint8(len(b))\n")],
    "endpointP2PPortZero": [("op/bodies.go", "\tif q == 0 || q > 65535 || q == p {", "\tif q > 65535 || q == p {")],
    "endpointP2PEqualsService": [("op/bodies.go", "\tif q == 0 || q > 65535 || q == p {", "\tif q == 0 || q > 65535 {")],
    "endpointNoP2PPort": [("op/bodies.go", "\te.Port, e.P2PPort = uint16(p), uint16(q)", "\te.Port, e.P2PPort = uint16(p), uint16(p)")],
    "timelineEndpointRuleDiverges": [("snapshot/timeline.go", "\tif v1 && !authz.EndpointsDistinct(tl.cur, b) {", "\tif v1 && !authz.EndpointsDistinct(nil, b) {")],
    "anchorsPrevEndpointUnchecked": [("snapshot/verify.go", "\t\t\treturn set[i].Endpoint == a.Endpoint && st.Key(set[i].Freshness).ID == a.Freshness.ID()", "\t\t\treturn st.Key(set[i].Freshness).ID == a.Freshness.ID()")],
    "anchorsOfDropsEndpoint": [("snapshot/filev2.go", "\t\t\tHasEndpoint: a.Endpoint.Port != 0, Endpoint: a.Endpoint})", "\t\t\tHasEndpoint: false})")],
    "regenEndpointPartial": [("regen/regen.go", " && o.Endpoint == a.Endpoint)", " && o.Endpoint.Addr == a.Endpoint.Addr && o.Endpoint.Port == a.Endpoint.Port)")],
    "restoreNodeIDNonCanonical": [NODEID_LAX],
    "endpointShowsNoP2P": [("optext/optext.go", " + \" p2p \" + strconv.Itoa(int(e.P2PPort))", "")],
    "endpointShowsNoNodeID": [("optext/optext.go", " + \" node \" + hex.EncodeToString(e.NodeID[:])", " + \" node \" + hex.EncodeToString(e.NodeID[:4])")],
    "anchorSpecP2PEqualsPort": [("op/endpoint.go", " && e.Port != e.P2PPort &&", " &&")],
    "anchorSpecNodeIDShort": [("op/endpoint.go", "\tif len(node) != 2*len(e.NodeID) {", "\tif len(node) > 2*len(e.NodeID) {")],
    "anchorSpecNodeIDZero": [("op/endpoint.go", " && e.NodeID != [20]byte{}\n", "\n")],
}
ENDPOINT_NODEID_MUTANTS["endpointKeptVsAddedUnchecked"] = [("authz/bounds.go", "\t\t\tif a := c.Anchor(); a.HasEndpoint && e.Clashes(&a.Endpoint) {", "\t\t\tif a := c.Anchor(); a.HasEndpoint && false && e.Clashes(&a.Endpoint) {")]
for _where, _pkg in (("Fold", "./fold/"), ("Timeline", "./snapshot/"), ("CLI", "./cli/")):
    ENDPOINT_NODEID_MUTANTS["endpointKeptVsAddedUnchecked" + _where] = ENDPOINT_NODEID_MUTANTS["endpointKeptVsAddedUnchecked"]
    PACKAGES["endpointKeptVsAddedUnchecked" + _where] = _pkg
PACKAGES["endpointKeptVsAddedUnchecked"] = "./authz/"
ENDPOINT_NODEID_MUTANTS["endpointIPTakenOnlyAtAPortCLI"] = ENDPOINT_NODEID_MUTANTS["endpointIPTakenOnlyAtAPort"]
PACKAGES["endpointIPTakenOnlyAtAPortCLI"] = "./cli/"
for _name in ("endpointIPTaken", "endpointNodeIDTaken", "endpointIPTakenOnlyAtAPort"):
    for _where, _pkg in (("Fold", "./fold/"), ("Timeline", "./snapshot/"), ("Regen", "./regen/")):
        ENDPOINT_NODEID_MUTANTS[_name + _where] = ENDPOINT_NODEID_MUTANTS[_name]
        PACKAGES[_name + _where] = _pkg
MUTANTS.update(ENDPOINT_NODEID_MUTANTS)
PACKAGES.update({name: "./authz/" for name in ("endpointIPTaken", "endpointNodeIDTaken", "endpointIPTakenOnlyAtAPort", "endpointKeptPairRemoved", "endpointKeptPairsUnchecked")})
PACKAGES.update({name: "./op/" for name in ("endpointNodeIDLenAny", "endpointNodeIDZero", "addressDecodeKeepsBytes", "endpointP2PPortZero", "endpointP2PEqualsService", "endpointNoP2PPort")})
PACKAGES.update({name: "./snapshot/" for name in ("timelineEndpointRuleDiverges", "anchorsPrevEndpointUnchecked", "anchorsOfDropsEndpoint")})
PACKAGES.update({"regenEndpointPartial": "./regen/", "restoreNodeIDNonCanonical": "./state/", "restoreNodeIDZero": "./state/", "regenNodeIDZero": "./regen/", "manifestNodeIDZero": "./snapshot/",
    "endpointShowsNoP2P": "./optext/", "endpointShowsNoNodeID": "./optext/", "anchorSpecP2PEqualsPort": "./cli/", "anchorSpecNodeIDShort": "./cli/", "anchorSpecNodeIDZero": "./cli/:TestAnchorSpecsWithAddresses"})

CONNECT_MUTANTS = {
    "filterAllowsAll": [("anchor/peers.go", "\t\tif a.admits(req.Path) {", "\t\tif a.admits(req.Path) || true {")],
    "filterIgnoresID": [("anchor/peers.go", "\t\treturn a.allow.Load().admitsID(id)", "\t\treturn a.allow.Load() != nil")],
    "filterIgnoresUnmap": [("anchor/peers.go", "\t\tip := ap.Addr().Unmap()\n", "\t\tip := ap.Addr()\n")],
    "allowlistNoPrev": [("anchor/peers.go", "slices.Concat(cur, prev)", "slices.Concat(cur, prev[:0])")],
    "allowlistNotFromState": [("anchor/peers.go", "\tfor _, e := range l.ends {\n\t\tadd(", "\tfor _, e := range l.ends[:0] {\n\t\tadd(")],
    "allowlistNoPeers": [("anchor/peers.go", "\tfor _, p := range peers {\n\t\tadd(", "\tfor _, p := range peers[:0] {\n\t\tadd(")],
    "inboundZero": [("anchor/node.go", "\tcfg.P2P.MaxNumInboundPeers = c.MaxInboundPeers\n", "\tcfg.P2P.MaxNumInboundPeers = 0\n")],
    "filterOff": [("anchor/node.go", "\tcfg.FilterPeers = true\n", "")],
    "peersHostNames": [("anchor/node.go", "\tif _, err := parsePeers(c.Peers); err != nil {", "\tif _, err := parsePeers(c.Peers); false && err != nil {")],
    "noJitter": [("anchor/peers.go", "\treturn time.Duration(r.Int64N(int64(period/3) + 1))", "\treturn time.Duration(0 * r.Int64N(int64(period/3)+1))")],
    "dialTargetsSelf": [("anchor/peers.go", "\t\tif e.NodeID != self {\n\t\t\tout = append(out, hex", "\t\tif true {\n\t\t\tout = append(out, hex")],
    "pulsePeersNotFromState": [("anchor/peers.go", "\t\tif e.NodeID != self && !slices.Contains(out, u) {", "\t\tif false && e.NodeID != self && !slices.Contains(out, u) {")],
    "queryTakesLock": [("anchor/peers.go", "\treturn q.app.Query(ctx, req)\n", "\treturn q.Client.Query(ctx, req)\n")],
    "prevEndpointsNotRestored": [("anchor/snap.go", "\ta.prevEnds = prevEnds\n", "")],
    "prevEndpointsNotKept": [("anchor/app.go", "\ta.prevEnds = endpointsOf(before)\n", "")],
    "dialSkipsStateAnchors": [("anchor/node.go", "\t\t\tredial(d, dialTargets(n.App.allow.Load(), n.self), n.log)\n", "")],
}
MUTANTS.update(CONNECT_MUTANTS)
PACKAGES.update({name: "anchor:Test(PeersAreIPLiteralsAndInboundIsCapped|FilterAdmitsTheSetAndPeers|FilterQueryWhileTheAppIsLocked|RedialWaitsUpToAThirdOfThePeriod|AnchorsOfTheStateAreDialedAndAskedForPulses|PulsePeersFollowTheSet|PrevEndpointsRestoredFromTheSnapshot|Init)" for name in CONNECT_MUTANTS})
PACKAGES["dialSkipsStateAnchors"] = "anchor:TestAnchorsConnectFromTheState@stand"

ANCHOR_JOIN_MUTANTS = {
    "joinCommitUnbound": [("anchor/joinsnap.go", "\t\t!bytes.Equal(blocks[1].LastCommit.Hash(), next.LastCommitHash):", "\t\tfalse:")],
    "joinCommitUnverified": [("anchor/joinsnap.go", "\tif err := sets[0].VerifyCommitLight(doc.ChainID, blocks[1].LastBlockID, h, blocks[1].LastCommit); err != nil {", "\tif err := sets[0].VerifyCommitLight(doc.ChainID, blocks[1].LastBlockID, h, blocks[1].LastCommit); false && err != nil {")],
    "joinForkNotFatal": [("anchor/app.go", "\t\tcase a.fatal <- ErrTrustFork:", "\t\tcase <-a.fatal:")],
    "joinOwnKeyAtTUnchecked": [("anchor/app.go", " && (anchorIn(before, a.own) || anchorIn(a.s.Control().Anchors, a.own)) {", " && false {")],
    "joinOwnKeyAtTPrevOnly": [("anchor/app.go", "(anchorIn(before, a.own) || anchorIn(a.s.Control().Anchors, a.own))", "anchorIn(before, a.own)")],
    "joinTrustAnyHash": [("anchor/joinsnap.go", "!ok || hash != t.Hash {", "!ok || hash != hash {")],
    "joinTrustAhead": [("anchor/joinsnap.go", "\tif p.Last != t.Height || len(p.Blocks) == 0 || p.Blocks[len(p.Blocks)-1].Header.Height != t.Height {", "\tif len(p.Blocks) == 0 {")],
    "joinLateTrustsAll": [("anchortls/late.go", "\t\tif err := Verify(c, l.chainID, keys, l.now()); err != nil {", "\t\tif err := Verify(c, l.chainID, keys, l.now()); false && err != nil {")],
    "joinLateAfterAnyone": [("anchortls/late.go", "\t\t\treturn Verify(cert, l.chainID, l.keys, l.now())", "\t\t\treturn nil")],
    "joinLateNoAnchors": [("anchortls/late.go", "\tif len(keys) == 0 {\n\t\treturn ErrAnchor", "\tif false {\n\t\treturn ErrAnchor")],
    "joinNoRearm": [("anchor/joinsnap.go", "\treturn ss.SetOfflineStateSyncHeight(st.LastBlockHeight)\n", "\treturn nil\n")],
    "joinSameSetAnyPriority": [("anchor/joinsnap.go", " || v.VotingPower != w.VotingPower || v.ProposerPriority != w.ProposerPriority {", " || v.VotingPower != w.VotingPower {")],
    "joinNoRearmCall": [("anchor/node.go", "\tif err := rearmOfflineSync(cfg); err != nil {\n\t\treturn nil, err\n\t}\n", "")],
    "joinNoCrossCheck": [("anchor/joinsnap.go", "\t\tif !ok {\n\t\t\treturn n, fmt.Errorf(\"%w: %s and %s disagree\", ErrJoinPriorities, urls[from], url)", "\t\tif !ok && false {\n\t\t\treturn n, fmt.Errorf(\"%w: %s and %s disagree\", ErrJoinPriorities, urls[from], url)")],
    "joinCrossAsksSource": [("anchor/joinsnap.go", "\t\tif i == from {\n\t\t\tcontinue\n\t\t}\n\t\tok, key, err := same(url)", "\t\t_ = i\n\t\tok, key, err := same(url)")],
    "joinStartsUnfinished": [("anchor/app.go", "\tif a.pin != nil && a.s == nil {\n\t\treturn nil, ErrJoinUnfinished", "\tif false && a.pin != nil {\n\t\treturn nil, ErrJoinUnfinished")],
    "joinAnyBlockHash": [("anchor/joinsnap.go", " || !bytes.Equal(b.Hash(), signed[i][:]) {", " {")],
    "joinAnyHeight": [("anchor/joinsnap.go", "if b == nil || b.Height != h+int64(i) ||", "if b == nil ||")],
    "joinAnyLastSet": [("anchor/joinsnap.go", "\tcase !bytes.Equal(sets[0].Hash(), blocks[0].ValidatorsHash),\n", "\tcase false,\n")],
    "joinAnySet": [("anchor/joinsnap.go", "\t\t!bytes.Equal(sets[1].Hash(), next.ValidatorsHash),\n", "")],
    "joinAnyNextSet": [("anchor/joinsnap.go", "\t\t!bytes.Equal(sets[2].Hash(), next.NextValidatorsHash),\n", "")],
    "joinAnyParams": [("anchor/joinsnap.go", "\t\t!bytes.Equal(doc.ConsensusParams.Hash(), next.ConsensusHash),\n", "")],
    "joinAnyAppVersion": [("anchor/joinsnap.go", "\t\tnext.Version.App != doc.ConsensusParams.Version.App,\n", "")],
    "joinNoPin": [("anchor/app.go", "\tif a.pin != nil && req.Height == a.pin.Height && !bytes.Equal(req.Hash, a.pin.Hash[:]) {", "\tif false && a.pin != nil {")],
    "joinPinAnyHeight": [("anchor/app.go", " && req.Height == a.pin.Height && !bytes.Equal(", " && !bytes.Equal(")],
    "joinTrustHeightOne": [("anchor/joinsnap.go", " || h < 2 || len(hash)", " || h < 1 || len(hash)")],
    "joinStateTimeOfNext": [("anchor/joinsnap.go", "\t\tLastBlockTime:                    blocks[0].Time,", "\t\tLastBlockTime:                    blocks[1].Time,")],
    "joinStateSetsShifted": [("anchor/joinsnap.go", "\t\tLastValidators:                   sets[0],", "\t\tLastValidators:                   sets[1],")],
    "joinOwnKeyAccepted": [("anchor/joinsnap.go", "\t\tif v := cur.Anchor().Validator; bytes.Equal(v[:], own) {", "\t\tif v := cur.Anchor().Validator; false && bytes.Equal(v[:], own) {"),
                           ("anchor/joinsnap.go", "\t\tif bytes.Equal(a.Validator[:], own) {", "\t\tif false && bytes.Equal(a.Validator[:], own) {")],
    "joinKeepsFailedHome": [("anchor/joinsnap.go", "\terrs = append(errs, os.RemoveAll(nc.App.Dir), os.Remove(cfg.GenesisFile()), os.Remove(filepath.Join(home, NodeFile)))\n", "")],
}
MUTANTS.update(ANCHOR_JOIN_MUTANTS)
PACKAGES.update({name: "anchor:Test(CheckJoin|JoinState|ParseJoinTrust|TrustedBlockPinned|TrustPinFile|RearmOfflineSync|OwnKey.*|TrustedBlockAtInit|LateKeys|SameSet|CrossCheck|UnfinishedJoinDoesNotStart)" for name in ANCHOR_JOIN_MUTANTS})
PACKAGES["joinOwnKeyAccepted"] = "anchor:TestJoinFromSnapshotRefusals@stand"
PACKAGES["joinKeepsFailedHome"] = "anchor:TestJoinFromSnapshotRefusals@stand"
PACKAGES["joinNoRearmCall"] = "anchor:TestAnchorAddAndRemoveByTheCLI@stand"
PACKAGES.update({n: "./anchortls/" for n in ("joinLateTrustsAll", "joinLateAfterAnyone", "joinLateNoAnchors")})

INTRODUCE_MUTANTS = {
    "roundSkipsIntroduced": [("anchor/node.go", "\t\t\tredial(d, dialTargets(n.App.allow.Load(), n.self), n.log)\n\t\t\tn.redialIntroduced(d)\n", "\t\t\tredial(d, dialTargets(n.App.allow.Load(), n.self), n.log)\n")],
    "introducedEndsTwice": [("anchor/introduce.go", "\t\t\tif !slices.Contains(out.ends, e) {", "\t\t\tif len(e.Addr.Addr) != 0 || !slices.Contains(out.ends, e) {")],
    "introduceNoKick": [("anchor/introduce.go", "\t\tcase n.kick <- struct{}{}:", "\t\tcase <-n.stop:")],
    "dialSkipsIntroduced": [("anchor/node.go", "\tredial(d, dialTargets(n.App.intros.ends(n.App.clock()), n.self), n.log)", "\tredial(d, nil, n.log)")],
    "kickWaitsJitter": [("anchor/node.go", "\t\tcase <-n.kick:\n\t\t\tn.redialIntroduced(d)", "\t\tcase <-n.kick:\n\t\t\twait.Reset(jitter(period, r))")],
    "introductionWithoutEnds": [("anchor/introduce.go", "\t\tn.peers.ends = append(n.peers.ends, an.Endpoint)\n", "")],
    "introducedDialedAfterNotAfter": [("anchor/introduce.go", "\t\tif t > int64((*l)[i].until) {\n\t\t\tcontinue\n\t\t}\n\t\tfor _, e", "\t\tif t < 0 {\n\t\t\tcontinue\n\t\t}\n\t\tfor _, e")],
    "introduceNoRollback": [("fold/chain.go", "\tdefer f.s.Rollback(m)\n", "\t_ = m\n")],
    "introduceUnchecked": [("anchor/introduce.go", "\tif err := a.chain.Try(tx, max(now, a.time)); err != nil {", "\tif err := a.chain.Try(tx, max(now, a.time)); false && err != nil {")],
    "introduceAfterNotAfter": [("anchor/introduce.go", "\t\tif t <= int64((*l)[i].until) && ok(&(*l)[i].peers) {", "\t\tif t != 0 && ok(&(*l)[i].peers) {")],
    "introduceUnbounded": [("anchor/introduce.go", "\tif len(next) >= limit {", "\tif false && len(next) >= limit {")],
    "introduceTwice": [("anchor/introduce.go", "\t\t\tif x.id == n.id {\n\t\t\t\treturn nil", "\t\t\tif false {\n\t\t\t\treturn nil")],
    "introduceExpiredKept": [("anchor/introduce.go", "\t\t\tif t > int64(x.until) {\n\t\t\t\tcontinue", "\t\t\tif false && t > int64(x.until) {\n\t\t\t\tcontinue")],
    "introduceUnlocked": [("anchor/introduce.go", "\tabci.Lock()\n\tdefer abci.Unlock()\n", "")],
    "introduceUnlockLost": [("anchor/introduce.go", "\tdefer abci.Unlock()\n\treturn a.introduction(tx)\n", "\tn, err := a.introduction(tx)\n\tabci.Unlock()\n\treturn n, err\n")],
    "tryRollbackNotDeferred": [("fold/chain.go", "\tdefer f.s.Rollback(m)\n\treturn f.Apply(&f.env, t)\n", "\terr := f.Apply(&f.env, t)\n\tf.s.Rollback(m)\n\treturn err\n")],
    "introductionsUnchecked": [("anchor/node.go", " || c.MaxIntroductions < 1 || c.MaxIntroductions > maxIntroductions", "")],
}
MUTANTS.update(INTRODUCE_MUTANTS)
PACKAGES.update({name: "anchor:Test(Introduc.*|PeersAreIPLiteralsAndInboundIsCapped)" for name in INTRODUCE_MUTANTS})
PACKAGES.update({name: "fold:FuzzBlocks" for name in ("introduceNoRollback",)})
MUTANTS["introduceUnlimited"] = [("anchor/node.go", "n.calls.Wrap(maxTxBytes, n.serveIntroduce)", "n.serveIntroduce")]
PACKAGES["introduceUnlimited"] = "anchor:TestServiceLimitsByPool"
MUTANTS["tryNoStartBlock"] = [("fold/chain.go", "\t\treturn err\n\t}\n\tf.startBlock()\n\tm := f.s.Mark()\n", "\t\treturn err\n\t}\n\tm := f.s.Mark()\n")]
PACKAGES["tryNoStartBlock"] = "anchor:TestIntroduc.*"
MUTANTS["peersNotMarkedBeforeStart"] = [("anchor/app.go", "\t\ta.markPeers(nil, nil)\n\t\treturn\n", "\t\treturn\n")]
PACKAGES["peersNotMarkedBeforeStart"] = "anchor:TestPeersAdmittedBeforeTheChainStarts"

COSIGN_FOREIGN = "\tif added.Validator != me.validator || added.Freshness.Alg != me.freshness.Alg || !bytes.Equal(added.Freshness.Bytes, me.freshness.Bytes) {"
ANCHOR_SET_MUTANTS = {
    "anchorSetSignsForeignAdd": [("anchor/cosign.go", COSIGN_FOREIGN, "\tif false {")],
    "anchorSetIgnoresValidator": [("anchor/cosign.go", COSIGN_FOREIGN, "\tif added.Freshness.Alg != me.freshness.Alg || !bytes.Equal(added.Freshness.Bytes, me.freshness.Bytes) {")],
    "anchorSetIgnoresFreshness": [("anchor/cosign.go", COSIGN_FOREIGN, "\tif added.Validator != me.validator {")],
    "anchorSetIgnoresEndpointField": [("anchor/cosign.go", "\tif !added.HasEndpoint || added.Endpoint != me.endpoint {", "\tif !added.HasEndpoint || added.Endpoint.Addr != me.endpoint.Addr || added.Endpoint.Port != me.endpoint.Port || added.Endpoint.P2PPort != me.endpoint.P2PPort {")],
    "anchorSetIgnoresP2PPort": [("anchor/cosign.go", "\tif !added.HasEndpoint || added.Endpoint != me.endpoint {", "\tif !added.HasEndpoint || added.Endpoint.Addr != me.endpoint.Addr || added.Endpoint.Port != me.endpoint.Port || added.Endpoint.NodeID != me.endpoint.NodeID {")],
    "anchorSetIgnoresPort": [("anchor/cosign.go", "\tif !added.HasEndpoint || added.Endpoint != me.endpoint {", "\tif !added.HasEndpoint || added.Endpoint.Addr != me.endpoint.Addr || added.Endpoint.P2PPort != me.endpoint.P2PPort || added.Endpoint.NodeID != me.endpoint.NodeID {")],
    "anchorSetIgnoresAddress": [("anchor/cosign.go", "\tif !added.HasEndpoint || added.Endpoint != me.endpoint {", "\tif !added.HasEndpoint || added.Endpoint.Port != me.endpoint.Port || added.Endpoint.P2PPort != me.endpoint.P2PPort || added.Endpoint.NodeID != me.endpoint.NodeID {")],
    "anchorSetSignsWithSelfInRemove": [("anchor/cosign.go", "\t\tif r.ValidatorKey() == me.validator {", "\t\tif false {")],
    "anchorSetIgnoresChain": [("anchor/cosign.go", "\tif !bytes.Equal(o.ChainID, a.s.ChainID()) {", "\tif false {")],
    "anchorSetSignsTwoAdds": [("anchor/cosign.go", "o.Body.AnchorSet.Add.Len() != 1 {", "o.Body.AnchorSet.Add.Len() < 1 {")],
    "anchorSetAnyAuthor": [("anchor/cosign.go", " || !o.Author.IsRoot() || ", " || ")],
    "anchorSetNoNotAfterCheck": [("anchor/cosign.go", "\tif o.NotAfter < now || o.NotAfter-now > a.s.Params().NotAfterWindow {", "\tif false && (o.NotAfter < now || o.NotAfter-now > a.s.Params().NotAfterWindow) {")],
    "anchorSetFarNotAfter": [("anchor/cosign.go", " || o.NotAfter-now > a.s.Params().NotAfterWindow {", " {")],
    "anchorSetSignsAsMember": [("anchor/cosign.go", "\t\tif an.Validator == me.validator || a.s.Key(an.Freshness).ID == own {", "\t\tif false && (an.Validator == me.validator || a.s.Key(an.Freshness).ID == own) {")],
    "anchorSetMemberByValidatorOnly": [("anchor/cosign.go", " || a.s.Key(an.Freshness).ID == own {", " || false && a.s.Key(an.Freshness).ID == own {")],
    "anchorSetWithoutAddress": [("anchor/cosign.go", "\tif !me.addressed {\n\t\treturn sig.Signature{}, ErrCosignNoAddress", "\tif false {\n\t\treturn sig.Signature{}, ErrCosignNoAddress")],
    "anchorSetUnlocked": [("anchor/cosign.go", "\tabci.Lock()\n\tdefer abci.Unlock()\n\treturn a.anchorSetDraft", "\treturn a.anchorSetDraft")],
    "publicEndpointP2PSamePort": [("anchor/cosign.go", "\tif err != nil || port == ap.Port() {", "\tif err != nil {")],
    "publicEndpointMapped": [("anchor/cosign.go", " || ap.Addr().Is4In6() {", " {")],
    "publicEndpointUnchecked": [("anchor/node.go", "\tif c.PublicEndpoint != \"\" {\n\t\tif _, err := publicEndpoint(", "\tif false {\n\t\tif _, err := publicEndpoint(")],
    "joinInGenesis": [("anchor/init.go", "\tcase s.Join && member:", "\tcase s.Join && member && false:")],
    "joinNoPeers": [("anchor/init.go", "\tcase s.Join && (len(s.Peers) == 0 || len(s.PulsePeers) == 0):", "\tcase false:")],
    "joinReservedEndpoint": [("anchor/init.go", "\t\tif !params.PublicAddress(&ep.Addr, g.Params.NetworkPrefix) {", "\t\tif false && !params.PublicAddress(&ep.Addr, g.Params.NetworkPrefix) {")],
    "joinEndpointNotSaved": [("anchor/init.go", "\t\tnc.PublicEndpoint, out.Endpoint = s.Endpoint, ep", "\t\tout.Endpoint = ep")],
    "joinP2PLoopback": [("anchor/init.go", "\t\tif loopback(nc.P2P) {\n\t\t\treturn out, fmt.Errorf(\"%w: the p2p address", "\t\tif false {\n\t\t\treturn out, fmt.Errorf(\"%w: the p2p address")],
    "genesisAnchorTakesEndpoint": [("anchor/init.go", "\tcase !s.Join && s.Endpoint != \"\":", "\tcase false:")],
}
MUTANTS.update(ANCHOR_SET_MUTANTS)
PACKAGES.update({name: "anchor:Test(AnchorSet.*|OwnAnchorFromTheConfig|InitJoin|Init|ServiceLimitsByPool)" for name in ANCHOR_SET_MUTANTS})
MUTANTS["anchorSetUnlimited"] = [("anchor/node.go", "n.calls.Wrap(maxTxBytes, n.serveAnchorSet)", "n.serveAnchorSet")]
PACKAGES["anchorSetUnlimited"] = "anchor:TestServiceLimitsByPool"
MUTANTS["ownAnchorNoEndpoint"] = [("anchor/node.go", "newOwnAnchor(pv.Key.PubKey.Bytes(), &key, c.PublicEndpoint, c.P2P, nd.self)", "newOwnAnchor(pv.Key.PubKey.Bytes(), &key, \"\", c.P2P, nd.self)")]
PACKAGES["ownAnchorNoEndpoint"] = "anchor:TestAnchorAddAndRemoveByTheCLI@stand"

ANCHOR_CLI_MUTANTS = {
    "addSkipsPin": [("cli/anchor.go", "\ttc := anchortls.Client(chainID, func() ([]fresh.Anchor, error) { return pinned, nil }, time.Now)", "\t_ = pinned\n\ttc := anchortls.Client(chainID, nil, time.Now)\n\ttc.VerifyConnection = nil")],
    "addTrustsReplyBeyondSignature": [("cli/anchor.go", "\tif len(b) != sig.SignatureSize {", "\tif len(b) < sig.SignatureSize {")],
    "addAcceptsAnySignature": [("draft/draft.go", "\tif !pub.Verify(d.Message(), s) {", "\tif false && !pub.Verify(d.Message(), s) {")],
    "addSkipsIntroduce": [("cli/anchor.go", "\tif err := e.introduce(l, &c, tx); err != nil {", "\tif err := error(nil); err != nil {")],
    "addSkipsReadiness": [("cli/anchor.go", "\tif err := e.awaitReady(l, &c, &sp.anchor, wait); err != nil {", "\tif err := error(nil); err != nil {")],
    "addReadyAnyHeight": [("cli/anchor.go", "\tif ans.Pulse.Height < head {", "\tif false {")],
    "addReadyUnverified": [("cli/anchor.go", "\tif ans.Anchor != a.Freshness.ID() || !fresh.VerifyAnswer(chainID, &nonce, &ans, key) {", "\tif false && (ans.Anchor != a.Freshness.ID() || !fresh.VerifyAnswer(chainID, &nonce, &ans, key)) {")],
    "addReadyAnyClock": [("cli/anchor.go", "\tif t+fresh.DefaultLag < ans.Clock || ans.Clock+fresh.DefaultLag < t {", "\tif false {")],
    "addNoEarlyChecks": [("cli/anchor.go", "\tif err := e.addProblem(s, now, &sp); err != nil {", "\tif err := error(nil); err != nil {")],
    "addIgnoresChainID": [("cli/anchor.go", "\tif sp.chain != string(s.ChainID()) {", "\tif false {")],
    "addQueuedIgnored": [("cli/anchor.go", "\tif len(queued) > 0 {", "\tif false {")],
    "addRulesUnchecked": [("cli/anchor.go", "\tif v := s.Version(t); v < 1 {", "\tif v := s.Version(t); false && v < 1 {")],
    "opAnchorSetAddUnderRules1": [("cli/ops.go", "\t\tif len(as) > 0 && b.l.State().Version(b.now()) >= 1 {", "\t\tif false {")],
}
ANCHOR_CLI_MUTANTS.update({
    "addIntroduceAnyShare": [("cli/anchor.go", "\tif !overTwoThirds(n, len(set)) {", "\tif n == 0 {")],
    "addIntroduceAnyBound": [("cli/anchor.go", "\t\ttook[bound] = true\n", "\t\t_ = bound\n\t\tfor _, a := range set {\n\t\t\ttook[a.ID] = true\n\t\t}\n")],
    "addReadyNoOwnSignature": [("cli/anchor.go", "\tif !signedBy(chainID, &ans.Pulse, a.Freshness.ID(), key) {", "\tif false {")],
    "addReadyStartHead": [("cli/anchor.go", "\tif _, err := e.sync(l, 0); err != nil {\n\t\treturn err\n\t}\n\thead := l.Height()", "\thead := l.Height()")],
    "addUpgradePendingIgnored": [("cli/anchor.go", "\tif ctl := s.Control(); ctl.Pending(now) {", "\tif ctl := s.Control(); false && ctl.Pending(now) {")],
    "addUpgradePendingNewcomerUnchecked": [("cli/anchor.go", "\tcase v < next:", "\tcase false && v < next:")],
    "removeNoLiveCheck": [("cli/anchor.go", "\tif err := e.liveAfter(l, &c, key); err != nil {", "\tif err := error(nil); err != nil {")],
})
ANCHOR_CLI_MUTANTS.update({
    "liveAfterCountsRemoved": [("cli/anchor.go", "\t\tif cur[i].Validator == removed {\n\t\t\tcontinue\n\t\t}\n\t\ttotal++", "\t\ttotal++")],
    "overTwoThirdsAtTwoThirds": [("cli/anchor.go", "func overTwoThirds(n, set int) bool { return 3*n > 2*set }", "func overTwoThirds(n, set int) bool { return 3*n >= 2*set }")],
    "opAnchorSetChainAllowed": [("cli/ops.go", "\t\tif b.e.chainMode() {\n\t\t\treturn errAnchorSetChain", "\t\tif false {\n\t\t\treturn errAnchorSetChain")],
    "submitSendsAnchorSet": [("cli/chain.go", "\t\tif p.d.Op.Kind == op.KindAnchorSet {", "\t\tif false {")],
})
MUTANTS.update(ANCHOR_CLI_MUTANTS)
PACKAGES.update({name: "./cli/" for name in ANCHOR_CLI_MUTANTS})
MUTANTS["ledgerIgnoresRules"] = [("ledger/ledger.go", "\tl.chain = fold.NewReplica(s, v, t)\n\tl.Implements(rules)\n", "\tl.chain = fold.NewReplica(s, v, t)\n")]
MUTANTS["requestsSwapLimits"] = [("anchor/limit/limit.go", "\tl := New(total, perSource)\n\tl.burst, l.shared", "\tl := New(perSource, total)\n\tl.burst, l.shared")]
PACKAGES["requestsSwapLimits"] = "anchor/limit:TestNewRequestsKeepsItsLimits"
PACKAGES["ledgerIgnoresRules"] = "ledger:TestALedgerOpenedForNewerRulesFollowsTheUpgrade"

ROSTER_MUTANTS = {
    "rosterConfigOnly": [("roster/roster.go", "\t\tif e.Port == 0 {\n\t\t\tcontinue\n\t\t}\n\t\tip := e.Addr.Netip()", "\t\tif e.Port == 0 || true {\n\t\t\tcontinue\n\t\t}\n\t\tip := e.Addr.Netip()")],
    "rosterKeepsConfigWhenAllAddressed": [("roster/roster.go", "\tif addressless {\n\t\tfor _, b := range boot {", "\tif addressless || true {\n\t\tfor _, b := range boot {")],
    "rosterDropsAddressless": [("roster/roster.go", "\tif addressless {\n\t\tfor _, b := range boot {", "\tif addressless && false {\n\t\tfor _, b := range boot {")],
    "rosterRelayPortIgnored": [("roster/roster.go", "\t\tif relayPort != 0 {", "\t\tif relayPort != 0 && false {")],
}
MUTANTS.update(ROSTER_MUTANTS)
PACKAGES.update({name: "roster:Test.*" for name in ROSTER_MUTANTS})
MUTANTS["reflectPortUnchecked"] = [("anchor/node.go", "\t\tif err := reflectOnService(c.Reflect, c.Service); err != nil {", "\t\tif err := reflectOnService(c.Reflect, c.Service); false && err != nil {")]
PACKAGES["reflectPortUnchecked"] = "anchor:TestOwnAnchorFromTheConfig"

SWAP_MUTANTS = {
    "sourcesNeverSwapped": [("follow/pinned.go", "\tp.sources, p.tips = s.sources, s.tips\n", "\tp.tips = s.tips\n")],
    "tipsNeverSwapped": [("follow/pinned.go", "\tp.sources, p.tips = s.sources, s.tips\n", "\tp.sources = s.sources\n")],
    "nextNotWrapped": [("follow/pinned.go", "\tp.next %= len(p.sources)\n", "")],
    "movedNotCalled": [("follow/climb.go", "\t\tif p.moved != nil {", "\t\tif false && p.moved != nil {")],
}
MUTANTS.update(SWAP_MUTANTS)
PACKAGES.update({name: "follow:Test(SourcesSwap|Until)" for name in SWAP_MUTANTS})
GATE_SWAP_MUTANTS = {
    "gateRoundLiveSlice": [("gate/gate.go", "\t\th, a, m := g.ask(ctx, &eps[i], anchors, height())", "\t\th, a, m := g.ask(ctx, &g.endpoints[i], anchors, height())")],
    "triesLostOnSwap": [("gate/gate.go", "return t.Name == endpoints[i].Name }); j >= 0 {", "return t.Name == endpoints[i].Name }); j >= 0 && false {")],
    "statusByIndex": [("gate/gate.go", "\t\tif j := slices.IndexFunc(g.tries, func(t Try) bool { return t.Name == endpoints[i].Name }); j >= 0 {\n\t\t\tnext[i] = g.tries[j]\n\t\t}", "\t\tif i < len(g.tries) {\n\t\t\tnext[i] = g.tries[i]\n\t\t\tnext[i].Name = endpoints[i].Name\n\t\t}")],
    "answerSignerNotEntry": [("gate/gate.go", "\tif e.Anchor != (op.KeyID{}) && a.Anchor != e.Anchor {", "\tif false && e.Anchor != (op.KeyID{}) && a.Anchor != e.Anchor {")],
}
MUTANTS.update(GATE_SWAP_MUTANTS)
PACKAGES.update({name: "gate:Test.*" for name in GATE_SWAP_MUTANTS})

CHAIN_ROSTER_MUTANTS = {
    "rosterNotRebuilt": [("agent/chain/live.go", "\tif err := l.rebuild(); err != nil {\n\t\treturn fmt.Errorf(\"anchors", "\tif err := error(nil); err != nil {\n\t\treturn fmt.Errorf(\"anchors")],
    "pinsAfterTrusted": [("agent/chain/live.go", "\tif !trusted {\n\t\tk = anchortls.With(k, l.Settings.Pins)", "\tif true {\n\t\tk = anchortls.With(k, l.Settings.Pins)")],
    "rosterChangeUnreported": [("agent/chain/live.go", "\tif l.onRoster != nil {", "\tif false && l.onRoster != nil {")],
}
MUTANTS.update(CHAIN_ROSTER_MUTANTS)
PACKAGES.update({name: "agent/chain:Test.*" for name in CHAIN_ROSTER_MUTANTS})
MUTANTS["trustPeriodUnbounded"] = [("agent/config/config.go", " !TrustWithinTenure(l.TrustPeriod),", "")]
PACKAGES["trustPeriodUnbounded"] = "agent/config:Test.*"

MUTANTS["relayIndexNotReset"] = [("agent/reach/reach.go", "\tfor id, b := range w.best {\n\t\tif b.cur < b.n {\n\t\t\tcontinue\n\t\t}\n\t\tif j := slices.Index(", "\tfor id, b := range w.best {\n\t\tif true {\n\t\t\tcontinue\n\t\t}\n\t\tif j := slices.Index(")]
MUTANTS["relaysNotSwapped"] = [("agent/reach/reach.go", "\tif p == w.taken {\n\t\treturn false\n\t}", "\tif p == w.taken || w.taken != nil {\n\t\treturn false\n\t}")]
MUTANTS["reachAnchorsStatic"] = [("agent/reach/reach.go", "\ta := slices.Clone(anchors)\n\tw.anchors.Store(&a)", "\ta := slices.Clone(anchors)\n\tw.anchors.CompareAndSwap(nil, &a)")]
PACKAGES.update({name: "agent/reach:TestAnchorsAndRelaysSwap" for name in ("relayIndexNotReset", "relaysNotSwapped", "reachAnchorsStatic")})
MUTANTS["agentRelaysStatic"] = [("agent/run/run.go", "\ta.relays.Store(&relays)\n", "\ta.relays.CompareAndSwap(nil, &relays)\n")]
MUTANTS["agentReflectStatic"] = [("agent/run/run.go", "\ta.reflect.Store(&reflect)\n", "\ta.reflect.CompareAndSwap(nil, &reflect)\n")]
PACKAGES.update({name: "agent/run:TestRosterReachesRelaysAndReflectors" for name in ("agentRelaysStatic", "agentReflectStatic")})
MUTANTS["memberAnchorsStatic"] = [("agent/member/worker.go", "\ta := slices.Clone(anchors)\n\tw.anchors.Store(&a)", "\ta := slices.Clone(anchors)\n\tw.anchors.CompareAndSwap(nil, &a)")]
PACKAGES["memberAnchorsStatic"] = "agent/member:Test.*"
MUTANTS["joinNoRelayPort"] = [("cmd/writ-agent/join.go", "\tc.Endpoints.RelayPort = relayPort\n", "")]
PACKAGES["joinNoRelayPort"] = "cmd/writ-agent:TestJoin.*"
MUTANTS["bundleRelayPortMixed"] = [("bundle/bundle.go", "; j >= 0 && out[j].Relay.Port() != r.Port() {", "; j >= 0 && false {")]
PACKAGES["bundleRelayPortMixed"] = "./bundle/"

PHONE_ROSTER_MUTANTS = {
    "mobileRelaysStatic": [("agent/mobile/mobile.go", "\tc.setRelays(r.Relays())\n", "")],
    "mobileNotRebuilt": [("agent/chain/live.go", "\tif err := l.rebuild(); err != nil {", "\tif err := error(nil); err != nil {")],
    "mobileGatewaysNotRetargeted": [("agent/mobile/mobile.go", "\t\tc.inst.retarget(c.relay())", "\t\t_ = c.inst")],
    "mobileRelayInUseLost": [("agent/mobile/mobile.go", "\tc.relayAt.Store(int32(max(slices.Index(next, cur), 0)))", "\tc.relayAt.Store(int32(0 * max(slices.Index(next, cur), 0)))")],
    "mobileRelayPortIgnored": [("agent/mobile/mobile.go", "\tif p := n.RelayPort(); p != 0 {", "\tif p := n.RelayPort(); false && p != 0 {")],
}
MUTANTS.update(PHONE_ROSTER_MUTANTS)
PACKAGES.update({name: "agent/mobile:TestPhoneFollowsTheAnchorSet$" for name in PHONE_ROSTER_MUTANTS})
PACKAGES["mobileRelayPortIgnored"] = "agent/mobile:TestPhone(FollowsTheAnchorSet|TakesTheRelayPort)"
MUTANTS["mobilePinsAfterTrusted"] = [("agent/chain/live.go", "\tif !trusted {\n\t\tk = anchortls.With(k, l.Settings.Pins)", "\tif true {\n\t\tk = anchortls.With(k, l.Settings.Pins)")]
PACKAGES["mobilePinsAfterTrusted"] = "agent/mobile:TestPhonePinsOnlyUntilTrusted"
MUTANTS["mobileTrustPeriodUnbounded"] = [("agent/mobile/settings.go", " || !config.TrustWithinTenure(s.TrustPeriod) ||", " ||")]
PACKAGES["mobileTrustPeriodUnbounded"] = "agent/mobile:TestSettings"

CLI_ROSTER_MUTANTS = {
    "cliRPCOnly": [("cli/roster.go", "{ return roster.URLs(s, rpc) }", "{ _ = roster.URLs; return rpc }")],
    "cliKeepsRPCWhenAllAddressed": [("roster/roster.go", "\tif addressless {\n\t\tfor _, b := range boot {", "\tif addressless || true {\n\t\tfor _, b := range boot {")],
    "cliDevicesRelayOfBootOnly": [("cli/roster.go", "\treturn bundleOf(roster.Build(s, boot, port)), nil", "\treturn bundleOf(roster.Build(s, boot, port&0)), nil")],
    "cliDevicesNoBootRelay": [("cli/roster.go", "\t\tboot[i].URL, boot[i].Relay = entries[i].URL, entries[i].Relay\n", "\t\tboot[i].URL = entries[i].URL\n")],
    "cliTrustPeriodUnbounded": [("cli/chain.go", " || c.TrustPeriodSeconds > int64(authz.AnchorTenure) ||", " || c.TrustPeriodSeconds > int64(authz.AnchorTenure) && false ||")],
}
MUTANTS.update(CLI_ROSTER_MUTANTS)
MUTANTS["chainBootNoReflect"] = [("agent/chain/chain.go", "\t\tout[i].Reflect, _ = netip.ParseAddrPort(a.Reflect)\n", "")]
MUTANTS["chainBootNoRelay"] = [("agent/chain/chain.go", "\t\tout[i].Relay, _ = netip.ParseAddrPort(a.Relay)\n", "")]
PACKAGES.update({"chainBootNoReflect": "agent/chain:TestBootFrom", "chainBootNoRelay": "agent/chain:TestBootFrom"})
MUTANTS["freshOverThirdLoose"] = [("fresh/rule.go", "func OverThird(got, total uint64) bool { return total > 0 && 3*got > total }", "func OverThird(got, total uint64) bool { return total > 0 && 3*got >= total }")]
PACKAGES["freshOverThirdLoose"] = "./fresh/"
PACKAGES.update({name: "./cli/" for name in CLI_ROSTER_MUTANTS})
MUTANTS["clichainRPCOnly"] = [("agent/clichain/clichain.go", "{ return roster.URLs(l.State(), rpc) }", "{ _ = roster.URLs; return rpc }")]
MUTANTS["clichainNoAgedHint"] = [("agent/clichain/clichain.go", "\tif !errors.Is(err, cli.ErrUnreachable) || c.Now().Unix()-int64(l.Time()) <= int64(authz.AnchorTenure) {", "\tif true || c.Now().Unix()-int64(l.Time()) <= int64(authz.AnchorTenure) {")]
MUTANTS["clichainAgedAnyError"] = [("agent/clichain/clichain.go", "\tif !errors.Is(err, cli.ErrUnreachable) || c.Now().Unix()-int64(l.Time()) <= int64(authz.AnchorTenure) {", "\tif c.Now().Unix()-int64(l.Time()) <= int64(authz.AnchorTenure) {")]
PACKAGES.update({name: "agent/clichain:Test(AgedHome|RosterOfTheHome|Classify)" for name in ("clichainRPCOnly", "clichainNoAgedHint", "clichainAgedAnyError")})

MUTANTS["rosterNotRebuiltOnStand"] = [("agent/chain/live.go", "\tif err := l.rebuild(); err != nil {\n\t\treturn fmt.Errorf(\"anchors", "\tif err := error(nil); err != nil {\n\t\treturn fmt.Errorf(\"anchors")]
PACKAGES["rosterNotRebuiltOnStand"] = "agent/chain:TestClientWithOnlyTheGenesisAnchorFollowsTheSet@stand"

REPLACE_STAND_MUTANTS = {
    "r1Old": [
        ("anchor/app.go", "\tprevSet    []fresh.Anchor\n", "\tprevSet    []fresh.Anchor\n\tlagSet     []fresh.Anchor\n"),
        ("anchor/app.go", "\ta.prevSet = freshOf(a.s, before)\n", "\ta.prevSet, a.lagSet = a.lagSet, freshOf(a.s, before)\n"),
    ],
    "pulsePeersFrozen": [("anchor/node.go", "\tif p == nil || l == n.pulseFrom && n.pulseFrom != nil {\n", "\tif p == nil || n.pulseFrom != nil {\n")],
    "memberSignsAfterVote": [("anchor/pulse.go",
        "\tif p.keys != nil {\n\t\tif _, ok := p.keys(uint64(h)); !ok {\n\t\t\treturn nil\n\t\t}\n\t}\n\tnow := p.now()",
        "\tif p.keys != nil {\n\t\tkeys, ok := p.keys(uint64(h))\n\t\tif !ok || p.gate.lastSigned() == 0 && slices.ContainsFunc(keys, func(k fresh.Anchor) bool { return k.ID == p.id }) {\n\t\t\treturn nil\n\t\t}\n\t}\n\tnow := p.now()")],
}
MUTANTS.update(REPLACE_STAND_MUTANTS)
PACKAGES["r1Old"] = "agent/chain:TestPulseThroughAReplacementByTheCLI@stand"
PACKAGES["pulsePeersFrozen"] = "agent/chain:TestPulseThroughAReplacementOfOneOfTwo@stand"
PACKAGES["memberSignsAfterVote"] = "anchor:TestPulseCountsEachHeightOverItsOwnSet"
MUTANTS["keysAtCurForLastStand"] = [("anchor/app.go", "\tcase h == s.height:\n\t\treturn s.prev, true", "\tcase h == s.height:\n\t\treturn s.cur, true")]
PACKAGES["keysAtCurForLastStand"] = "agent/chain:TestPulseThroughAReplacementOfOneOfTwo@stand"

PULSE_RETRY_MUTANTS = {
    "pulseGatherNoRetry": [("anchor/pulse.go", "\t\t\tif err != nil && !errors.Is(err, ErrNoPulse) && actx.Err() == nil {\n", "\t\t\tif false {\n")],
    "pulseGatherRetryAny": [("anchor/pulse.go", "\t\t\tif err != nil && !errors.Is(err, ErrNoPulse) && actx.Err() == nil {\n", "\t\t\tif err != nil {\n")],
}
MUTANTS.update(PULSE_RETRY_MUTANTS)
PACKAGES.update({name: "anchor:TestPulseGatherRetriesATransportErrorOnce" for name in PULSE_RETRY_MUTANTS})

REVOKES_FIRST_MUTANTS = {
    "inviteSendsPastRevoke": [("cli/invite.go", "\tif err := e.revokesFirst(l); err != nil {\n\t\treturn 0, nil, nil, fmt.Errorf(\"invite: %w\", err)\n\t}\n", "")],
    "inviteFinishSendsPastRevoke": [("cli/invite.go", "\tif err := e.revokesFirst(l); err != nil {\n\t\tr.notice(h, invite.Notice{Outcome: invite.Cancelled})\n", "\tif err := error(nil); err != nil {\n\t\tr.notice(h, invite.Notice{Outcome: invite.Cancelled})\n")],
    "anchorDraftPastRevoke": [("cli/anchor.go", "\tif err := e.revokesFirst(l); err != nil {\n\t\treturn nil, err\n\t}\n", "")],
    "anchorSendPastRevoke": [("cli/anchor.go", "\tif err := e.revokesFirst(l); err != nil {\n\t\treturn 0, fmt.Errorf(", "\tif err := error(nil); err != nil {\n\t\treturn 0, fmt.Errorf(")],
    "revokesFirstCountsCounters": [("cli/dev.go", "\tps, err := e.collect(l, e.queue(), true, false)\n\tif err != nil {\n\t\treturn err\n\t}\n\tif len(ps) == 0 {", "\tps, err := e.collect(l, e.queue(), false, false)\n\tif err != nil {\n\t\treturn err\n\t}\n\tif len(ps) == 0 {")],
    "revokesFirstCountsApplied": [("cli/dev.go", "\t\t\tcase revoked(s, &d.Op, l.Time()):\n\t\t\t\tif revokesOnly {", "\t\t\tcase !revokesOnly && revoked(s, &d.Op, l.Time()):\n\t\t\t\tif revokesOnly {")],
    "revokesFirstNoExpiry": [("cli/dev.go", "\tif ps[0].d.Op.NotAfter <= l.Time() {\n", "\tif false {\n")],
}
MUTANTS.update(REVOKES_FIRST_MUTANTS)
PACKAGES.update({"inviteSendsPastRevoke": "agent/clichain:TestInviteOnChain", "inviteFinishSendsPastRevoke": "agent/clichain:TestInviteOnChain",
                 "anchorDraftPastRevoke": "cli:TestAnchorAddRefuses", "anchorSendPastRevoke": "cli:TestAnchorAddRefuses", "revokesFirstCountsCounters": "cli:TestRevokesFirst",
                 "revokesFirstCountsApplied": "cli:TestRevokesFirst", "revokesFirstNoExpiry": "cli:TestRevokesFirstNamesAnExpiredRevoke"})

FRESH_REPLAY_MUTANTS = {
    "freshNotReplayable": [("anchortls/client.go", "\treq.Header[\"Idempotency-Key\"] = nil\n", "")],
    "freshIdempotencyKeySent": [("anchortls/client.go", "\treq.Header[\"Idempotency-Key\"] = nil\n", "\treq.Header[\"Idempotency-Key\"] = []string{\"1\"}\n")],
}
MUTANTS.update(FRESH_REPLAY_MUTANTS)
PACKAGES.update({name: "gate:TestFreshAskAgainOnAConnectionClosedWhileIdle" for name in FRESH_REPLAY_MUTANTS})

ROSTER_SET_MUTANTS = {
    "chainEntryAnchorDropped": [("agent/chain/live.go", "gate.Entry{Name: e.URL, Anchor: e.Anchor, Endpoint: gate.NewHTTP(e.URL, l.fresh)}", "gate.Entry{Name: e.URL, Endpoint: gate.NewHTTP(e.URL, l.fresh)}")],
    "agentRosterUnsubscribed": [("agent/run/run.go", "\tsrc.SetOnRoster(a.useRoster)\n", "")],
    "memberRosterUnsubscribed": [("agent/run/member.go", "\tsrc.SetOnRoster(func(r *roster.Roster) { set(memberAnchors(r, client, maxAnswer)) })", "\t_, _, _, _ = src, set, client, maxAnswer")],
    "rosterChangeNoWake": [("agent/run/run.go", "\tcase a.moved <- struct{}{}:\n\tdefault:", "\tdefault:")],
    "mobileSourcesNotSwapped": [("agent/chain/live.go", "\tif err := l.Pinned.SetSources(sources, tips); err != nil {", "\tif err := l.Pinned.SetSources(sources[:0:0], tips); false && err != nil {")],
    "mobileServerAnchorsStatic": [("agent/mobile/mobile.go", "\tc.server.SetAnchors(serverAnchors(r, c.HTTP))\n", "")],
    "mobileRetargetWhileStale": [("agent/mobile/mobile.go", "\tif i.installed.Load() {\n\t\ti.target(via)", "\tif true {\n\t\ti.target(via)")],
}
MUTANTS.update(ROSTER_SET_MUTANTS)
PACKAGES["chainEntryAnchorDropped"] = "agent/chain:TestRosterFollowsTheState"
PACKAGES.update({name: "agent/run:TestRoster.*" for name in ("agentRosterUnsubscribed", "memberRosterUnsubscribed", "rosterChangeNoWake")})
PACKAGES.update({name: "agent/mobile:TestPhone(FollowsTheAnchorSet|AsksTheAnchorsOfTheState)$" for name in ("mobileSourcesNotSwapped", "mobileServerAnchorsStatic", "mobileRetargetWhileStale")})

MUTANTS["rosterWakeIgnored"] = [("agent/run/run.go", "\t\t\tcase <-a.moved:\n\t\t\t\tsoon.Reset(max(time.Until(last.Add(gap)), 0))\n", "")]
PACKAGES["rosterWakeIgnored"] = "agent/run:TestNewAllowWithoutEndpointRound"
MUTANTS["clichainRootRPCOnly"] = [("agent/clichain/clichain.go", "\tfor _, u := range rosterOf(l, k.RPC) {", "\tfor _, u := range k.RPC {")]
PACKAGES["clichainRootRPCOnly"] = "agent/clichain:TestRootAsksTheAnchorsOfTheHome"

MUTANTS["tlsKeysNeverRetaken"] = [("cli/chain.go", "\tk.cur.Store(&keySnapshot{set: anchortls.With(set, k.pinned)})\n", "\tk.cur.CompareAndSwap(nil, &keySnapshot{set: anchortls.With(set, k.pinned)})\n")]
PACKAGES["tlsKeysNeverRetaken"] = "./cli/"
MUTANTS["clichainKeysNotRetaken"] = [("agent/clichain/clichain.go", "\tkeys(f.l, f.k)\n\tnext := rosterOf(f.l, f.k.RPC)", "\tnext := rosterOf(f.l, f.k.RPC)")]
MUTANTS["clichainMovedNoRelink"] = [("agent/clichain/clichain.go", "err == nil && f.p.SetSources(s, t) == nil {", "err == nil && f.p.SetSources(s[:0], t) == nil {")]
PACKAGES.update({name: "agent/clichain:TestMovedTakesTheKeysAndTheAnchorsOfTheHome" for name in ("clichainKeysNotRetaken", "clichainMovedNoRelink")})

LEDGER_BEFORE_MUTANTS = {
    "ledgerBeforeDropsEndpoint": [("ledger/ledger.go", "state.Anchor{Validator: a.Validator, Freshness: k, Endpoint: a.Endpoint}", "state.Anchor{Validator: a.Validator, Freshness: k}")],
    "ledgerBeforeDropsSince": [("ledger/ledger.go", "\t\t\t\t\tb.Since = x.Time\n", "")],
    "ledgerBeforeSinceOfAddressless": [("ledger/ledger.go", "if b := &before[j]; a.HasEndpoint && b.Validator", "if b := &before[j]; b.Validator")],
}
MUTANTS.update(LEDGER_BEFORE_MUTANTS)
PACKAGES.update({name: "./ledger/" for name in LEDGER_BEFORE_MUTANTS})

ONE_IP_GUARD_MUTANTS = {
    "joinPeerAtEndpointIP": [("anchor/init.go", "\t\tif p, ok := peerAt(s.Peers, ep.Addr.Netip()); ok {", "\t\tif p, ok := peerAt(s.Peers, ep.Addr.Netip()); false && ok {")],
    "joinPeerAtEndpointFirstOnly": [("anchor/init.go", "\tfor _, p := range peers {\n\t\tif c, err := parsePeer(p); err == nil && c.addr.Addr() == ip {", "\tfor _, p := range peers[:min(len(peers), 1)] {\n\t\tif c, err := parsePeer(p); err == nil && c.addr.Addr() == ip {")],
    "addRPCAtIPUnchecked": [("cli/anchor.go", "\tif err := rpcAtIP(c.RPC, addressless(s), &sp.anchor.Endpoint); err != nil {", "\tif err := error(nil); err != nil {")],
    "rpcAtIPWithEveryAnchorAddressed": [("cli/anchor.go", "\tif !addressless {\n\t\treturn nil\n\t}\n\tip := e.Addr.Netip()", "\tip := e.Addr.Netip()")],
    "rpcAtIPMapped": [("cli/anchor.go", "err == nil && a.Unmap() == ip {", "err == nil && a == ip {")],
}
MUTANTS.update(ONE_IP_GUARD_MUTANTS)
PACKAGES.update({"joinPeerAtEndpointIP": "anchor:TestInitJoin", "joinPeerAtEndpointFirstOnly": "anchor:TestInitJoin",
    "addRPCAtIPUnchecked": "./cli/", "rpcAtIPWithEveryAnchorAddressed": "./cli/", "rpcAtIPMapped": "./cli/"})

MUTANTS["syncKeysNotGiven"] = [("cli/chain.go", "TLS: tc, Keys: keys.take}", "TLS: tc, Keys: func(*state.State) error { _ = keys; return nil }}")]
PACKAGES["syncKeysNotGiven"] = "./cli/"
MUTANTS["movedKeysOnlyOnNewList"] = [("agent/clichain/clichain.go", "\tkeys(f.l, f.k)\n\tnext := rosterOf(f.l, f.k.RPC)\n\tif slices.Equal(next, f.urls) {\n\t\treturn\n\t}\n", "\tnext := rosterOf(f.l, f.k.RPC)\n\tif slices.Equal(next, f.urls) {\n\t\treturn\n\t}\n\tkeys(f.l, f.k)\n")]
PACKAGES["movedKeysOnlyOnNewList"] = "agent/clichain:TestMovedTakesTheKeysAndTheAnchorsOfTheHome"

GENESIS_ENDPOINT_MUTANTS = {
    "genesisEndpointsDropped": [("state/genesis.go", "\t\tif addressed {\n\t\t\tanchor.Endpoint = a.Endpoint\n\t\t}\n", "")],
    "genesisEndpointAtRules0": [("state/genesis.go", "\t\tif a.HasEndpoint != addressed || addressed && (", "\t\tif !a.HasEndpoint && addressed || addressed && (")],
    "genesisEndpointNotPublic": [("state/genesis.go", " || !params.PublicAddress(&a.Endpoint.Addr, g.Params.NetworkPrefix)) {", ") {")],
    "genesisEndpointClashIgnored": [("state/genesis.go", "if b.Validator == a.Validator || addressed && a.Endpoint.Clashes(&b.Endpoint) {", "if b.Validator == a.Validator {")],
    "genesisEndpointInvalidAccepted": [("state/genesis.go", "addressed && (!a.Endpoint.Valid() ||", "addressed && (false ||")],
    "genesisVersionDropped": [("genesis/genesis.go", "AppVersion: g.AppVersion, Params: g.Params,", "Params: g.Params,")],
    "genesisEndpointNotCanonical": [("genesis/genesis.go", "if err != nil || e.String() != a.Endpoint {", "if err != nil {")],
    "timelineGenesisVersion0": [("snapshot/timeline.go", "tl.version = 0, 0, 0, state.Control{AppVersion: ix.origin.version}", "tl.version = 0, 0, 0, state.Control{}")],
    "timelineGenesisNoEndpoints": [("snapshot/timeline.go", "\t\tix.introAt[k] = 0\n\t\ttl.cur = append(tl.cur, state.Anchor{Validator: a.Validator, Freshness: k, Endpoint: a.Endpoint})", "\t\tix.introAt[k] = 0\n\t\ttl.cur = append(tl.cur, state.Anchor{Validator: a.Validator, Freshness: k})")],
    "timelineGenesisUnchecked": [("snapshot/timeline.go", "\tif _, err := g.State(); err != nil {\n\t\treturn ErrGenesisDoc\n\t}\n\to.version", "\to.version")],
    "cometGenesisVersion0": [("anchor/testnet.go", "ConsensusParams: cometParams(g.AppVersion),", "ConsensusParams: cometParams(0),")],
    "initIgnoresGenesisEndpoint": [("anchor/init.go", "\taddressed := member && g.Anchors[i].Endpoint != \"\"\n", "\taddressed := member && false\n")],
    "initOwnEndpointUnchecked": [("anchor/init.go", "\tif err != nil || ep != want {", "\tif err != nil {")],
    "initGenesisEndpointLoopback": [("anchor/init.go", "\tif loopback(listen) {\n\t\treturn op.Endpoint{}, fmt.Errorf(\"%w: the p2p address %q is a loopback address; the other anchors reach it at %s from the genesis\"", "\tif false && loopback(listen) {\n\t\treturn op.Endpoint{}, fmt.Errorf(\"%w: the p2p address %q is a loopback address; the other anchors reach it at %s from the genesis\"")],
    "cliGenesisRulesIgnored": [("cli/chain.go", "AppVersion: *rules, Params: params.Default(),", "AppVersion: 0, Params: params.Default(),")],
    "cliGenesisUnknownRules": [("cli/chain.go", "\tif known := e.rules(); *rules > known {", "\tif known := e.rules(); false && *rules > known {")],
}
GENESIS_ENDPOINT_MUTANTS.update({
    "genesisPairsAdjacent": [("state/genesis.go", "\t\tfor _, b := range g.Anchors[:i] {", "\t\tfor _, b := range g.Anchors[max(i-1, 0):i] {")],
    "endpointTailIgnored": [("op/endpoint.go", "e.Addr.Size == 4 && [12]byte(e.Addr.Addr[4:]) == [12]byte{} ||", "e.Addr.Size == 4 ||")],
    "endpointAnySize": [("op/endpoint.go", "return (e.Addr.Size == 4 && [12]byte(e.Addr.Addr[4:]) == [12]byte{} || e.Addr.Size == 16 && [12]byte(e.Addr.Addr[:12]) != v4InV6) &&", "return (e.Addr.Size != 16 || [12]byte(e.Addr.Addr[:12]) != v4InV6) &&")],
    "initPeersAtRules1": [("anchor/init.go", "\tcase !s.Join && addressed && (len(s.Peers) != 0 || len(s.PulsePeers) != 0):", "\tcase false:")],
    "initServicePortUnchecked": [("anchor/init.go", "\tif port, err := listenPort(service); err != nil || port != want.Port {", "\tif port, err := listenPort(service); err != nil || port == 0 {")],
    "initUnknownRules": [("anchor/init.go", "\tcase g.AppVersion > fold.Rules:", "\tcase false && g.AppVersion > fold.Rules:")],
    "cliRules1WithoutAnchors": [("cli/chain.go", "\tif *anchors == \"\" && *rules >= 1 {", "\tif false {")],
    "genesisSameValidatorOnly": [("genesis/genesis.go", "\treturn a.Validator == b.Validator && a.Freshness == b.Freshness", "\treturn a.Validator == b.Validator")],
    "joinKeepsListsWhenAddressed": [("anchor/joinsnap.go", "\tdone := !slices.ContainsFunc(set, func(a state.Anchor) bool { return a.Endpoint.Port == 0 })", "\tdone := false && !slices.ContainsFunc(set, func(a state.Anchor) bool { return a.Endpoint.Port == 0 })")],
    "joinDropsListsAlways": [("anchor/joinsnap.go", "\tdone := !slices.ContainsFunc(set, func(a state.Anchor) bool { return a.Endpoint.Port == 0 })", "\tdone := len(set) > 0 || !slices.ContainsFunc(set, func(a state.Anchor) bool { return a.Endpoint.Port == 0 })")],
    "joinCrossCheckListsOnly": [("anchor/joinsnap.go", "crossCheck(pulseTargets(nc.PulsePeers, buildAllowlist(nil, nil, endpointsOf(set)), nodeID{}), from,", "crossCheck(nc.PulsePeers, from,")],
    "crossCheckSourceCounted": [("anchor/joinsnap.go", "\tcounted := slices.Clone(source)\n", "\tcounted := slices.Clone(source[:0])\n")],
    "crossCheckByURL": [("anchor/joinsnap.go", "\t\tif !slices.Contains(counted, key) {", "\t\tif true || !slices.Contains(counted, key) {")],
    "lateBoundForgets": [("anchortls/late.go", "\treturn slices.Clone(l.bound)\n", "\treturn slices.Clone(l.bound[:0])\n")],
    "genesisRules2Unaddressed": [("state/genesis.go", "\taddressed := g.AppVersion >= 1\n", "\taddressed := g.AppVersion == 1\n")],
    "genesisEndpointsDroppedStand": [("state/genesis.go", "\t\tif addressed {\n\t\t\tanchor.Endpoint = a.Endpoint\n\t\t}\n", "")],
})
MUTANTS.update(GENESIS_ENDPOINT_MUTANTS)
PACKAGES.update({n: "state:TestGenesisAnchorEndpoints$" for n in ("genesisEndpointsDropped", "genesisEndpointAtRules0", "genesisEndpointNotPublic", "genesisEndpointClashIgnored", "genesisEndpointInvalidAccepted")})
PACKAGES.update({n: "genesis:TestGenesisEndpoints$" for n in ("genesisVersionDropped", "genesisEndpointNotCanonical")})
PACKAGES.update({n: "snapshot:TestIndex(AddressedGenesis|GenesisEndpointsBound)$" for n in ("timelineGenesisVersion0", "timelineGenesisNoEndpoints", "timelineGenesisUnchecked")})
PACKAGES["cometGenesisVersion0"] = "anchor:TestGenesisDocStartsAtTheGenesisRules$"
PACKAGES.update({n: "state:TestGenesisAnchorEndpoints$" for n in ("genesisPairsAdjacent", "endpointTailIgnored", "endpointAnySize")})
PACKAGES.update({n: "anchor:TestInit$" for n in ("initPeersAtRules1", "initServicePortUnchecked", "initUnknownRules")})
PACKAGES["cliRules1WithoutAnchors"] = "cli:TestChainGenesis$"
PACKAGES["genesisSameValidatorOnly"] = "anchor:TestInit$"
PACKAGES.update({n: "anchor:TestCrossCheck$" for n in ("crossCheckSourceCounted", "crossCheckByURL")})
PACKAGES["lateBoundForgets"] = "anchortls:TestLate$"
PACKAGES["genesisRules2Unaddressed"] = "state:TestGenesisAnchorEndpoints$"
PACKAGES.update({n: "anchor:TestJoinedAnchorOfAnAddressedNetworkKeepsNoLists@stand" for n in ("joinKeepsListsWhenAddressed", "joinCrossCheckListsOnly")})
PACKAGES["joinDropsListsAlways"] = "anchor:TestAnchorAddAndRemoveByTheCLI@stand"
PACKAGES["genesisEndpointsDroppedStand"] = "anchor:TestAddressedGenesisAnchorsNeedNoLists@stand"
PACKAGES.update({n: "anchor:TestInit$" for n in ("initIgnoresGenesisEndpoint", "initOwnEndpointUnchecked", "initGenesisEndpointLoopback")})
PACKAGES.update({n: "cli:TestChainGenesis$" for n in ("cliGenesisRulesIgnored", "cliGenesisUnknownRules")})

PULSE_SET_CHANGE_MUTANTS = {
    "gateNoClimbPastChange": [("gate/gate.go", "\t\tif a.Pulse.Height <= applied || !g.saved() {\n", "\t\tif true {\n")],
    "gateClimbAtApplied": [("gate/gate.go", "\t\tif a.Pulse.Height <= applied || !g.saved() {\n", "\t\tif a.Pulse.Height < applied || !g.saved() {\n")],
    "gateHeadNotBound": [("gate/gate.go", "\tif head.Time > t+uint64(g.cfg.Drift/time.Second) {", "\tif false && head.Time > t+uint64(g.cfg.Drift/time.Second) {")],
    "gateHeadBoundLoose": [("gate/gate.go", "head.Time > t+uint64(g.cfg.Drift/time.Second) {", "head.Time > t+uint64(g.cfg.Drift/time.Second)+1 {")],
    "gateLiveWithoutPulse": [("gate/gate.go", "\treturn g.provisional != 0 || err == nil && g.rule.Granted(boot)", "\treturn err == nil && g.rule.Granted(boot)")],
    "gateLiveAlways": [("gate/gate.go", "\treturn g.provisional != 0 || err == nil && g.rule.Granted(boot)", "\treturn true || g.provisional != 0 || err == nil && g.rule.Granted(boot)")],
    "followNoTrustBound": [("follow/follow.go", "\t\treturn ErrOld\n\t}\n\treturn nil\n}", "\t\treturn nil\n\t}\n\treturn nil\n}")],
    "followBoundNotFatal": [("follow/follow.go", "\t\treturn ErrOld\n\t}\n\treturn nil\n}", "\t\treturn ErrSource\n\t}\n\treturn nil\n}")],
    "followOpenIgnoresLive": [("follow/pinned.go", "\tif p.f.live == nil || p.base == nil || p.f.live() {\n\t\treturn 0\n", "\tif p.f.live == nil || p.base == nil {\n\t\treturn 0\n")],
    "followOpenFromLedger": [("follow/pinned.go", "\t\treturn 0\n\t}\n\treturn p.base()\n", "\t\treturn 0\n\t}\n\treturn p.since()\n")],
    "gateNoSavedGrant": [("gate/gate.go", "\t\tif a.Pulse.Height <= applied || !g.saved() {", "\t\tif a.Pulse.Height <= applied {")],
    "followHeadKeepsSince": [("follow/pinned.go", "\t\ttop, err = p.reach(ctx, p.f.l, to, aimExact)\n\t\tp.f.since = 0\n", "\t\ttop, err = p.reach(ctx, p.f.l, to, aimExact)\n")],
    "followClimbKeepsSince": [("follow/climb.go", "\tp.f.since = 0\n", "")],
    "followBoundNoDrift": [("follow/follow.go", ".Add(f.trust + f.drift))) {", ".Add(f.trust))) {")],
    "gateDriftOptional": [("gate/gate.go", " || cfg.Drift <= 0 ||", " ||")],
    "mobileNoLive": [("agent/mobile/mobile.go", "\tc.Pinned.SetLive(c.Gate.Live)\n", "")],
    "cliClimbToHighest": [("cli/pulse.go", "\t\t\tlow = min(low, ahead[i].Pulse.Height)", "\t\t\tlow = max(low, ahead[i].Pulse.Height)")],
    "followClimbNoSince": [("follow/climb.go", "\tp.f.since = p.open()\n", "")],
    "followHeadNoSince": [("follow/pinned.go", "\t\tp.f.since = p.open()\n", "")],
    "cliNoClimbAhead": [("cli/pulse.go", "\t\tif !ok && a.Pulse.Height > l.Height() && a.Pulse.Height <= maxPulseHeight {", "\t\tif false {")],
    "cliClimbAheadFirst": [("cli/pulse.go", "\tcase covered(len(got), len(keys)):\n", "\tcase covered(len(got), len(keys)) && len(ahead) == 0:\n")],
}
MUTANTS.update(PULSE_SET_CHANGE_MUTANTS)
PACKAGES.update({n: "gate:Test.*" for n in ("gateNoClimbPastChange", "gateClimbAtApplied", "gateHeadNotBound", "gateHeadBoundLoose", "gateLiveWithoutPulse", "gateLiveAlways")})
PACKAGES.update({n: "follow:TestHeadWithoutALiveTime" for n in ("followNoTrustBound", "followBoundNotFatal", "followOpenIgnoresLive", "followOpenFromLedger", "followClimbNoSince", "followHeadNoSince", "followHeadKeepsSince", "followClimbKeepsSince", "followBoundNoDrift")})
PACKAGES.update({n: "gate:Test.*" for n in ("gateNoSavedGrant", "gateDriftOptional")})
PACKAGES["mobileNoLive"] = "agent/mobile:TestPhoneAfterAnAnchorRemoval"
MUTANTS["gateNoClimbPastChangeStand"] = MUTANTS["gateNoClimbPastChange"]
PACKAGES["gateNoClimbPastChangeStand"] = "agent/mobile:TestPhoneThroughAReplacementOfOneOfTwo@stand"
PACKAGES["cliClimbToHighest"] = "cli:TestPulseFromSeveralAnchors"
PACKAGES.update({n: "cli:TestPulseFromSeveralAnchors" for n in ("cliNoClimbAhead", "cliClimbAheadFirst")})
RAISE_MUTANTS = {
    "gateRaiseKeepsWeights": [("gate/gate.go", "\t\t\tweights = weightsOf(anchors)\n", "")],
    "gateRaiseKeepsKeys": [("gate/gate.go", "\tif set, ok := g.sets(at); ok {", "\tif set, ok := g.sets(at); ok && false {")],
    "gateRaiseKeepsEndpoints": [("gate/gate.go", "\t\t\tif next != nil {\n", "\t\t\tif false && next != nil {\n")],
    "gateRaiseHidesRefreshError": [("gate/gate.go", "\t\t\tmoved = errors.Join(moved, err)\n", "\t\t\t_ = err\n")],
    "gateRefreshWithoutRaise": [("gate/gate.go", "\t\tif at := height(); at > top {", "\t\tif at := height(); at >= top {")],
    "gateIdentityByName": [("gate/gate.go", "func replaced(old, cur *Entry) bool { return old.Anchor != (op.KeyID{}) && old.Anchor != cur.Anchor }", "func replaced(old, cur *Entry) bool { return false }")],
    "gateConfigEntryReplaced": [("gate/gate.go", "func replaced(old, cur *Entry) bool { return old.Anchor != (op.KeyID{}) && old.Anchor != cur.Anchor }", "func replaced(old, cur *Entry) bool { return old.Anchor != cur.Anchor }")],
    "joinedKeepsRemoved": [("gate/gate.go", "\t\t\teps[i] = next[j]\n\t\t\torder = append(order, i)\n\t\t}\n", "\t\t\teps[i] = next[j]\n\t\t}\n\t\torder = append(order, i)\n")],
    "gateDisplacedFails": [("gate/gate.go", "; f && !gone[i] && j >= 0 {", "; f && j >= 0 {")],
    "joinedFirstOccurrence": [("gate/gate.go", "\t\tj := len(eps) - 1\n\t\tfor j >= 0 && eps[j].Name != n.Name {\n\t\t\tj--\n\t\t}\n", "\t\tj := slices.IndexFunc(eps, func(e Entry) bool { return e.Name == n.Name })\n")],
    "gateLeftNotRecorded": [("gate/gate.go", "\t\t\t\tif !gone[i] {\n\t\t\t\t\tg.record(eps[i].Name, m.code, 0)\n\t\t\t\t}\n", "")],
    "gateRaiseCountsRemoved": [("gate/gate.go", "\t\t\tif m.code == CodeOK && !slices.ContainsFunc(anchors,", "\t\t\tif false && m.code == CodeOK && !slices.ContainsFunc(anchors,")],
}
MUTANTS.update(RAISE_MUTANTS)
PACKAGES.update({n: "gate:Test.*" for n in RAISE_MUTANTS})
MUTANTS["chainNoLive"] = [("agent/chain/chain.go", "\tc.Pinned.SetLive(c.Gate.Live)\n", "")]
PACKAGES["chainNoLive"] = "agent/relayd:TestRelayAfterAnAnchorRemoval"
MUTANTS["liveRefreshUnpinned"] = [("agent/chain/live.go", "\tst, _ := l.Pinned.Standing()\n\treturn l.Reroster(st == follow.Trusted)\n}\n\nfunc (l *Live) NoteTimed", "\t_, _ = l.Pinned.Standing()\n\treturn l.Reroster(false)\n}\n\nfunc (l *Live) NoteTimed")]
PACKAGES["liveRefreshUnpinned"] = "agent/chain:TestRefreshPinsUntilTrusted"
CLI_CLIMB_MUTANTS = {
    "cliAheadNotRechecked": [("cli/pulse.go", "\t\tgot = append(got, ahead...)\n", "")],
    "cliClimbErrorRetried": [("cli/pulse.go", "synced != nil && !errors.Is(synced, ErrUnreachable) {", "synced != nil && false {")],
    "cliClimbErrorAnyFatal": [("cli/pulse.go", "synced != nil && !errors.Is(synced, ErrUnreachable) {", "synced != nil {")],
    "cliAheadAnyHeight": [("cli/pulse.go", " && a.Pulse.Height <= maxPulseHeight {", " {")],
}
MUTANTS.update(CLI_CLIMB_MUTANTS)
PACKAGES.update({n: "cli:TestPulseClimbedThroughAnAnchorRemoval" for n in CLI_CLIMB_MUTANTS})

FIRST_SNAPSHOT_MUTANTS = {
    "firstSnapshotNever": [("anchor/snap.go", "\tif s.last == 0 && !s.tried || setChanged {", "\tif setChanged {")],
    "firstSnapshotAfterLoad": [("anchor/snap.go", "\tif s.last == 0 && !s.tried || setChanged {", "\tif !s.tried || setChanged {")],
    "firstSnapshotEveryBlock": [("anchor/snap.go", "\tif s.last == 0 && !s.tried || setChanged {", "\tif s.last == 0 || setChanged {")],
    "firstSnapshotNotMarked": [("anchor/snap.go", "\tsn.ops, sn.triedAt, sn.tried = 0, a.time, true\n", "\tsn.ops, sn.triedAt = 0, a.time\n")],
    "setChangeNoSnapshot": [("anchor/snap.go", "\tif s.last == 0 && !s.tried || setChanged {", "\tif s.last == 0 && !s.tried {")],
    "setChangeAnyBlock": [("anchor/app.go", "\tif a.snaps.due(&a.cfg, a.time, a.update == a.height) {", "\tif a.snaps.due(&a.cfg, a.time, a.update > 0) {")],
    "cosignNoRetry": [("cli/anchor.go", "\tfor errors.Is(err, errNotUp) && time.Now().Before(deadline) {", "\tfor false && errors.Is(err, errNotUp) && time.Now().Before(deadline) {")],
    "cosignRetriesRefusals": [("cli/anchor.go", "\tfor errors.Is(err, errNotUp) && time.Now().Before(deadline) {", "\tfor err != nil && time.Now().Before(deadline) {")],
    "cosignNoDeadline": [("cli/anchor.go", "\tfor errors.Is(err, errNotUp) && time.Now().Before(deadline) {", "\tfor errors.Is(err, errNotUp) {")],
    "post503NotUp": [("cli/anchor.go", " || errors.As(err, &hs) && hs.code == http.StatusServiceUnavailable\n", " || errors.As(err, &hs) && false\n")],
    "cosignRefusedNotUp": [("cli/anchor.go", "\treturn errors.Is(err, syscall.ECONNREFUSED) || ", "\treturn ")],
    "cosignTimeoutNotUp": [("cli/anchor.go", "\t\terrors.As(err, &ne) && ne.Timeout() || ", "\t\terrors.As(err, &ne) && false || ")],
    "cosignWaitNotShared": [("cli/anchor.go", "\twait = max(time.Until(deadline), readyPoll).Round(time.Second)\n", "")],
    "rulesAfterIntroduce": [("cli/anchor.go", "\tif ctl := s.Control(); ctl.Pending(now) {\n\t\tif err := e.newcomerRules(s.ChainID(), &c, &sp.anchor, ctl.Next); err != nil {\n\t\t\treturn fmt.Errorf(\"rules %d from %s are pending: %w\", ctl.Next, optext.Stamp(ctl.At), err)\n\t\t}\n\t}\n", ""), ("cli/anchor.go", "\tif err := e.introduce(l, &c, tx); err != nil {\n\t\treturn err\n\t}\n", "\tif err := e.introduce(l, &c, tx); err != nil {\n\t\treturn err\n\t}\n\tif ctl := s.Control(); ctl.Pending(now) {\n\t\tif err := e.newcomerRules(s.ChainID(), &c, &sp.anchor, ctl.Next); err != nil {\n\t\t\treturn fmt.Errorf(\"rules %d from %s are pending: %w\", ctl.Next, optext.Stamp(ctl.At), err)\n\t\t}\n\t}\n")],
    "notUpNoReset": [("cli/anchor.go", " || errors.Is(err, syscall.ECONNRESET)", "")],
    "notUpNoHost": [("cli/anchor.go", " || errors.Is(err, syscall.EHOSTUNREACH)", "")],
    "notUpNoNet": [("cli/anchor.go", " || errors.Is(err, syscall.ENETUNREACH)", "")],
    "rulesBeforeNothing": [("cli/anchor.go", "\t\tif err := e.newcomerRules(s.ChainID(), &c, &sp.anchor, ctl.Next); err != nil {", "\t\tif err := e.newcomerRules(s.ChainID(), &c, &sp.anchor, ctl.Next); false && err != nil {")],
}
MUTANTS.update(FIRST_SNAPSHOT_MUTANTS)
PACKAGES.update({n: "anchor:TestFirstSnapshotAtTheFirstBlock|TestSnapshotAtEverySetChange|TestRestartBeforeFirstSnapshot|TestSnapshotAtAnchorSet|TestSnapshotPolicy|TestFailedFirstSnapshotFollowsTheSchedule" for n in ("firstSnapshotNever", "firstSnapshotAfterLoad", "firstSnapshotEveryBlock", "firstSnapshotNotMarked", "setChangeNoSnapshot", "setChangeAnyBlock")})
PACKAGES.update({n: "cli:TestAnchorAdd.*" for n in ("cosignNoRetry", "post503NotUp", "cosignRefusedNotUp", "cosignTimeoutNotUp", "cosignWaitNotShared", "rulesBeforeNothing", "rulesAfterIntroduce")})
PACKAGES.update({n: "cli:TestNotUp" for n in ("notUpNoReset", "notUpNoHost", "notUpNoNet")})
PACKAGES.update({n: "cli:TestAnchorAddStopsWaitingForTheNewcomer" for n in ("cosignRetriesRefusals", "cosignNoDeadline")})

ANDROID_MUTANTS = {
    "sysForwardsKeptNames": [("agent/mobile/resolve.go", "sys != nil && dns.Forwardable(q) {", "sys != nil {")],
    "sysForwardsWithGateway": [("agent/mobile/system.go", "\tif r.chosen() {\n\t\treturn nil\n\t}\n", "")],
    "sysNoUnsafe": [("agent/mobile/system.go", "\tif dns.Unsafe(reply, r.inside) {", "\tif false {")],
    "sysNoQuestionCheck": [("agent/mobile/system.go", "if n > limit || reply[2]&0x80 == 0 || !dns.SameQuestion(q, reply) {", "if n > limit || reply[2]&0x80 == 0 {")],
    "sysNoResponseBit": [("agent/mobile/system.go", "if n > limit || reply[2]&0x80 == 0 || !dns.SameQuestion(q, reply) {", "if n > limit || !dns.SameQuestion(q, reply) {")],
    "sysWrongIDEnds": [("agent/mobile/system.go", "\t\tif n < 12 || reply[0] != id[0] || reply[1] != id[1] {\n\t\t\tcontinue", "\t\tif n < 12 || reply[0] != id[0] || reply[1] != id[1] {\n\t\t\treturn nil")],
    "sysAcceptsInside": [("agent/mobile/system.go", "a.IsMulticast() || a.Is6() && inside(a) {", "a.IsMulticast() {")],
    "sysRefusesCarrier": [("agent/mobile/system.go", "a.IsMulticast() || a.Is6() && inside(a) {", "a.IsMulticast() || inside(a) {")],
    "sysAcceptsUnspecified": [("agent/mobile/system.go", "if a.IsUnspecified() || a.IsLoopback() ||", "if a.IsLoopback() ||")],
    "sysAcceptsMulticast": [("agent/mobile/system.go", "a.IsLoopback() || a.IsMulticast() || ", "a.IsLoopback() || ")],
    "sysKeepsTwice": [("agent/mobile/system.go", "if slices.Contains(s.servers, ap) || len(s.servers) == max {", "if len(s.servers) == max {")],
    "sysShortReply": [("agent/mobile/system.go", "\t\tif n < 12 || reply[0] != id[0] || reply[1] != id[1] {", "\t\tif reply[0] != id[0] || reply[1] != id[1] {")],
    "sysIDNotRestored": [("agent/mobile/system.go", "\t} else {\n\t\tcopy(reply[:2], q[:2])\n\t}\n\tr.tap.deliver(udp6(r.virtual, client, reply))\n}", "\t}\n\tr.tap.deliver(udp6(r.virtual, client, reply))\n}")],
    "sysNoClamp": [("agent/mobile/system.go", "\tdns.Clamp(out)\n", "")],
    "chosenNever": [("agent/mobile/choice.go", "func (c *choices) chosen() bool { return len(c.file.Load().gateways) > 0 || c.failed.Load() != nil }", "func (c *choices) chosen() bool { return false }")],
    "chosenIgnoresRefused": [("agent/mobile/choice.go", " || c.failed.Load() != nil }", " }")],
    "resolverNotBoundToChoice": [("agent/mobile/mobile.go", "params.NetworkName.Bytes(), s, c.choice.chosen)", "params.NetworkName.Bytes(), s, func() bool { return false })")],
    "bridgeStartWakesNone": [("agent/mobile/bridge/bridge.go", "\tclose(started)\n\tstarted = make(chan struct{})\n", "")],
    "bridgeSystemDNSNotToCore": [("agent/mobile/bridge/bridge.go", "\tif core != nil {\n\t\tcore.SetSystemDNS(system)\n\t}\n", "")],
    "sysAcceptsLoopback": [("agent/mobile/system.go", "a.IsUnspecified() || a.IsLoopback() ||", "a.IsUnspecified() ||")],
    "sysNoLimit": [("agent/mobile/system.go", "slices.Contains(s.servers, ap) || len(s.servers) == max {", "slices.Contains(s.servers, ap) {")],
    "sysMaxUnchecked": [("agent/mobile/settings.go", " || s.DNSSystemMax < 1 || s.DNSSystemMax > 16 {", " {")],
    "sysSharedDeadline": [("agent/mobile/system.go", "context.WithTimeout(ctx, left/time.Duration(len(sys.servers)-i))", "context.WithTimeout(ctx, left/time.Duration(1+0*i))")],
    "sysAnyIDTaken": [("agent/mobile/system.go", "\t\tif n < 12 || reply[0] != id[0] || reply[1] != id[1] {", "\t\tif n < 12 {")],
    "sysNoSizeCheck": [("agent/mobile/system.go", "if n > limit || reply[2]&0x80 == 0 || !dns.SameQuestion(q, reply) {", "if reply[2]&0x80 == 0 || !dns.SameQuestion(q, reply) {")],
    "sysRebindsOnly": [("agent/mobile/system.go", "\tif dns.Unsafe(reply, r.inside) {", "\tif dns.Rebinds(reply, r.inside) {")],
    "sysBadDropsAll": [("agent/mobile/system.go", "\t\t\tdropped = append(dropped, text)\n\t\t\tcontinue\n\t\t}\n\t\tap :=", "\t\t\treturn nil, []string{text}\n\t\t}\n\t\tap :=")],
    "sysWaitUnchecked": [("agent/mobile/settings.go", "positive := []config.Duration{s.DNSWait, s.DNSSystemWait, ", "positive := []config.Duration{s.DNSWait, ")],
    "phoneAnyPlatform": [("agent/mobile/join.go", "\tif !platform.Phone() {", "\tif false {")],
    "phoneAlwaysIOS": [("agent/mobile/join.go", "Platform: platform}", "Platform: invite.IOS}")],
    "inviteNoAndroid": [("invite/message.go", "r.Platform >= Linux && r.Platform <= Android", "r.Platform >= Linux && r.Platform <= IOS")],
    "inviteAndroidNotPhone": [("invite/message.go", "func (p Platform) Phone() bool { return p == IOS || p == Android }", "func (p Platform) Phone() bool { return p == IOS }")],
    "bridgeDropsSystemDNS": [("agent/mobile/bridge/bridge.go", "\tc.SetSystemDNS(system)\n\tcore = c", "\tcore = c")],
    "inspectNoVirtualDNS": [("agent/mobile/enrol.go", "VirtualDNS: VirtualDNS(prefix).String(), ", "")],
}
MUTANTS.update(ANDROID_MUTANTS)
PACKAGES.update({n: "agent/mobile:TestSystemForwarding|TestParseSystemDNS|TestSettingsSystemWait" for n in ANDROID_MUTANTS if n.startswith("sys")})
PACKAGES.update({n: "agent/mobile:TestJoin.*" for n in ("phoneAnyPlatform", "phoneAlwaysIOS")})
PACKAGES.update({n: "invite:TestRequestPlatforms" for n in ("inviteNoAndroid", "inviteAndroidNotPhone")})
PACKAGES.update({n: "agent/mobile/bridge:TestBridge.*" for n in ("bridgeDropsSystemDNS", "inspectNoVirtualDNS", "bridgeSystemDNSNotToCore", "chosenNever", "chosenIgnoresRefused", "resolverNotBoundToChoice")})
PACKAGES.update({"bridgeStartWakesNone": "agent/mobile/bridge:TestWaitChange.*", "sysShortReply": "agent/mobile:TestAskRefuses"})

UNCOVERED_RULE_MUTANTS = {
    "rootSigDupIndex": [("op/envelope.go", "uint8(idx) <= e.rootSigs[i-1].Index", "uint8(idx) < e.rootSigs[i-1].Index")],
    "rootSigDupIndexFold": [("op/envelope.go", "uint8(idx) <= e.rootSigs[i-1].Index", "uint8(idx) < e.rootSigs[i-1].Index")],
    "sigNonCanonicalKey": [("sig/sig.go", "err != nil || !bytes.Equal(p.Bytes(), raw) {", "err != nil || !bytes.Equal(p.Bytes(), p.Bytes()) {")],
    "grantSelf": [("fold/kinds.go", "\tif known && a.Self(subject) {\n\t\treturn ErrRight\n\t}\n", "")],
    "grantNoFactLimit": [("fold/kinds.go", "\t\tif !f.rules.Fits(x.era, x.t, authz.Need{Facts: 1}) {", "\t\tif false {")],
    "foldForeignChain": [("fold/fold.go", "\tif !bytes.Equal(o.ChainID, f.s.ChainID()) {", "\tif false && !bytes.Equal(o.ChainID, f.s.ChainID()) {")],
    "foldExtendNoRight": [("fold/kinds.go", "\tif !authz.Extend(x.actor(), era.Issuer) {", "\tif false {")],
    "foldRevokeEraNoRight": [("fold/kinds.go", "\tif !authz.RevokeEra(x.actor(), f.s.Era(e)) {", "\tif false {")],
    "foldRevokeSubjectNoRight": [("fold/kinds.go", "\tif !authz.RevokeSubject(x.actor(), k) {", "\tif false {")],
    "foldRevokeDeadEra": [("fold/kinds.go", "\tif !f.s.OwnAlive(e, x.t) {\n\t\treturn ErrState\n\t}\n\tif !authz.RevokeEra", "\tif !authz.RevokeEra")],
}
MUTANTS.update(UNCOVERED_RULE_MUTANTS)
PACKAGES.update({"rootSigDupIndex": "op:TestRootSignatureOrder", "rootSigDupIndexFold": "fold:TestOneRootKeyCannotMeetThresholdTwice",
                 "sigNonCanonicalKey": "sig:TestEd25519NonCanonicalKeyRejected", "grantSelf": "fold:TestGrantToItselfRefused",
                 "grantNoFactLimit": "fold:TestGrantOverIssuerFactLimit"})
PACKAGES.update({n: "fold:TestRefusalsInFold" for n in ("foldForeignChain", "foldExtendNoRight", "foldRevokeEraNoRight", "foldRevokeSubjectNoRight", "foldRevokeDeadEra")})

HEAVY_BODY_MUTANTS = {
    "heavyReadAfterSlot": [("anchor/limit/limit.go", "\treturn l.Read(maxBody, func(w http.ResponseWriter, req *http.Request) {\n\t\tsrc := Source(req)\n\t\tif !l.Take(src) {\n\t\t\thttp.Error(w, \"busy\", http.StatusTooManyRequests)\n\t\t\treturn\n\t\t}\n\t\tdefer l.Release(src)\n\t\th(w, req)\n\t})", "\treturn func(w http.ResponseWriter, req *http.Request) {\n\t\tsrc := Source(req)\n\t\tif !l.Take(src) {\n\t\t\thttp.Error(w, \"busy\", http.StatusTooManyRequests)\n\t\t\treturn\n\t\t}\n\t\tdefer l.Release(src)\n\t\tl.Read(maxBody, h)(w, req)\n\t}")],
    "heavyBodyNoDeadline": [("anchor/limit/limit.go", "\tif rc.SetReadDeadline(time.Now().Add(wait)) != nil {", "\tif rc.SetReadDeadline(time.Time{}) != nil {")],
    "heavyBodyUnbounded": [("anchor/limit/limit.go", "\tif err != nil || int64(len(b)) > maxBody {\n\t\treturn nil, false", "\tif err != nil {\n\t\treturn nil, false")],
    "rpcUnlimited": [("anchor/node.go", "call, get := n.calls.Wrap(n.cfg.MaxRPCBody, n.rpc.ServeHTTP), n.calls.Wrap(0, n.rpc.ServeHTTP)", "call, get := n.rpc.ServeHTTP, n.rpc.ServeHTTP")],
    "rpcNotRouted": [("anchor/node.go", "\tm.Handle(\"/\", n.rpcRoute())\n", "\tm.Handle(\"/\", n.rpc)\n")],
    "heavyBodyKeepsDeadline": [("anchor/limit/limit.go", "\treturn b, rc.SetReadDeadline(time.Time{}) == nil", "\treturn b, true")],
    "bodyWaitInNanoseconds": [("anchor/node.go", "\twait := time.Duration(c.ServiceHeaderMS) * time.Millisecond\n", "\twait := time.Duration(c.ServiceHeaderMS)\n")],
    "rpcLimitFromBlocks": [("anchor/node.go", "limit.NewCalls(c.RPCMaxRequests, c.RPCSourceRequests, c.RPCBurstRequests, c.RPCSharedRequests, wait, most)", "limit.NewCalls(c.Blocks.MaxRequests, c.Blocks.SourceRequests, c.RPCBurstRequests, c.RPCSharedRequests, wait, most)")],
    "rpcLimitUnchecked": [("anchor/node.go", "\tif c.RPCSourceRequests < 1 {", "\tif false {")],
    "rpcTotalUnchecked": [("anchor/node.go", "\tif c.RPCMaxRequests >= c.ServiceMaxConns {", "\tif false {")],
}
HEAVY_BODY_MUTANTS["introduceSmallBody"] = [("anchor/node.go", "n.calls.Wrap(maxTxBytes, n.serveIntroduce)", "n.calls.Wrap(maxBlocksQuery, n.serveIntroduce)")]
HEAVY_BODY_MUTANTS["anchorSetSmallBody"] = [("anchor/node.go", "n.calls.Wrap(maxTxBytes, n.serveAnchorSet)", "n.calls.Wrap(maxBlocksQuery, n.serveAnchorSet)")]
MUTANTS.update(HEAVY_BODY_MUTANTS)
PACKAGES.update({n: "anchor/limit" if HEAVY_BODY_MUTANTS[n][0][0] == "anchor/limit/limit.go" else "anchor:TestRPCHasItsOwnLimit|TestIntroduceAnswersByOutcome|TestAnchorSetAnswersByOutcome|TestServiceLimitsByPool|TestRPCLimitsConfig|TestRequestLimitsFromTheConfig" for n in HEAVY_BODY_MUTANTS})

LAYER_MUTANTS = {
    "layersCoreOnTop": [("docs/packages.md", "## 1. Core", "## 9. Core")],
    "layersCLIBelowLedger": [("docs/packages.md", "| `cli/queue` | the queue of drafts |\n", ""), ("docs/packages.md", "| `merkle` | the hash tree over facts |\n", "| `merkle` | the hash tree over facts |\n| `cli/queue` | the queue of drafts |\n")],
    "layersMissingPackage": [("docs/packages.md", "| `cli/tint` | terminal colours |\n", "")],
    "layersGhostPackage": [("docs/packages.md", "| `cli/tint` | terminal colours |\n", "| `cli/tint` | terminal colours |\n| `ghost` | nothing |\n")],
    "layersCoreUsesBase": [("merkle/merkle.go", "import (\n\t\"crypto/sha256\"\n", "import (\n\t\"crypto/sha256\"\n\t_ \"github.com/crn4/writ/internal/osfile\"\n")],
    "layersCoreUsesTime": [("merkle/merkle.go", "import (\n\t\"crypto/sha256\"\n", "import (\n\t\"crypto/sha256\"\n\t_ \"time\"\n")],
    "layersAgentUsesAnchor": [("agent/keys/keys.go", "\t\"github.com/crn4/writ/codec\"\n", "\t\"github.com/crn4/writ/codec\"\n\t_ \"github.com/crn4/writ/anchor/cmtblock\"\n")],
    "layersPhoneUsesCLIChain": [("agent/mobile/enrol.go", "\t\"github.com/crn4/writ/bundle\"\n", "\t\"github.com/crn4/writ/bundle\"\n\t_ \"github.com/crn4/writ/agent/clichain\"\n")],
    "layersPhoneUsesCLI": [("agent/mobile/enrol.go", "\t\"github.com/crn4/writ/bundle\"\n", "\t\"github.com/crn4/writ/bundle\"\n\t_ \"github.com/crn4/writ/cli/chain\"\n")],
}
MUTANTS.update(LAYER_MUTANTS)
PACKAGES.update({n: "internal/layers:TestLayers" for n in LAYER_MUTANTS})

ANCHOR_CLIENT_MUTANTS = {
    "clientFollowsRedirects": [("anchortls/client.go", "\treturn &http.Client{Transport: tr, Timeout: o.Timeout, CheckRedirect: refuseRedirect}", "\treturn &http.Client{Transport: tr, Timeout: o.Timeout}")],
    "freshClientFollowsRedirects": [("anchortls/client.go", "\treturn &http.Client{Transport: c.Transport, Timeout: d, CheckRedirect: refuseRedirect}", "\treturn &http.Client{Transport: c.Transport, Timeout: d}")],
    "clientNoHeaderBound": [("anchortls/client.go", "\tif o.MaxHeader <= 0 {\n\t\to.MaxHeader = DefaultMaxHeader\n\t}\n", "")],
    "postTruncates": [("anchortls/client.go", "\tif int64(len(b)) > limit {", "\tif false {")],
    "clientScanSkipsDefault": [("cli/chain/chain.go", "func New(addr string,", "var _ = http.DefaultClient\n\nfunc New(addr string,")],
    "clientScanSkipsAgent": [("agent/clichain/clichain.go", "\treturn anchortls.NewClient(k.TLS, anchortls.Options{})\n", "\treturn &http.Client{Transport: &http.Transport{TLSClientConfig: k.TLS}}\n")],
    "postReadsRefusals": [("anchortls/client.go", "\tif res.StatusCode != http.StatusOK {\n\t\treturn nil, res.StatusCode, nil\n\t}\n", "")],
    "gateLongAnswerUnreachable": [("gate/gate.go", "\t\tif errors.Is(err, anchortls.ErrTooLong) {\n\t\t\treturn nil, nil, invalid(err)\n\t\t}\n", "")],
    "withBoundInPlace": [("anchortls/client.go", "\ttc = tc.Clone()\n", "")],
    "chainHidesStatus": [("cli/chain/chain.go", "\t\tif res.StatusCode != http.StatusOK {\n\t\t\treturn fmt.Errorf(\"%w: the anchor answered %d %s\", ErrRPC, res.StatusCode, http.StatusText(res.StatusCode))\n\t\t}\n", "")],
}
MUTANTS.update(ANCHOR_CLIENT_MUTANTS)
PACKAGES.update({"clientNoHeaderBound": "anchortls:TestClientBounds", "postTruncates": "anchortls:TestClientBounds", "clientScanSkipsDefault": "internal/layers:TestAnchorClientsComeFromAnchortls", "clientScanSkipsAgent": "internal/layers:TestAnchorClientsComeFromAnchortls",
                 "postReadsRefusals": "agent/chain:TestFailedRoundLogged", "gateLongAnswerUnreachable": "agent/chain:TestFailedRoundLogged", "withBoundInPlace": "anchortls:TestWithBoundLeavesTheConfig", "chainHidesStatus": "./cli/chain/",
                 "clientFollowsRedirects": "anchortls:TestClientRefusesRedirects", "freshClientFollowsRedirects": "anchortls:TestClientRefusesRedirects"})

ANCHOR_URL_MUTANTS = {
    "anchorURLAnyPath": [("bundle/bundle.go", "\tif err != nil || !ValidURL(s) || u.Path != \"\" {\n\t\treturn netip.AddrPort{}, false", "\tif err != nil || !ValidURL(s) {\n\t\treturn netip.AddrPort{}, false")],
    "anchorURLAnyEndpoint": [("bundle/bundle.go", "\tif err != nil || !endpoint.Valid(h) || params.CarrierGrade.Contains(h.Addr().Unmap()) {\n\t\treturn netip.AddrPort{}, false", "\tif err != nil || params.CarrierGrade.Contains(h.Addr().Unmap()) {\n\t\treturn netip.AddrPort{}, false")],
    "anchorURLCarrier": [("bundle/bundle.go", "\tif err != nil || !endpoint.Valid(h) || params.CarrierGrade.Contains(h.Addr().Unmap()) {\n\t\treturn netip.AddrPort{}, false", "\tif err != nil || !endpoint.Valid(h) {\n\t\treturn netip.AddrPort{}, false")],
    "agentURLOwnRule": [("agent/config/config.go", "\t\tif _, ok := bundle.AnchorAddress(a.URL); !ok {", "\t\tif _, ok := bundle.AnchorAddress(a.URL); !ok && !strings.HasPrefix(a.URL, \"https://\") {")],
    "lagUnbounded": [("agent/config/config.go", "\treturn f.Lag <= Duration(fresh.DefaultLag*time.Second)", "\treturn f.Lag > 0")],
    "agentLagUnchecked": [("agent/config/config.go", " !f.LagWithinProtocol(),", "")],
    "phoneLagUnchecked": [("agent/mobile/settings.go", " || !s.Freshness.LagWithinProtocol()", "")],
    "cliRPCStoredUnnormalised": [("cli/chain.go", "\t\trpc[i] = u\n", "")],
    "cliRPCAnyPath": [("cli/chain.go", " || strings.HasSuffix(u, \"/\") ||", " ||")],
    "cliChainKeepsRawRPC": [("cli/chain.go", "\tif c.RPC, err = parseRPC(strings.Join(c.RPC, \",\")); err != nil {", "\tif _, err = parseRPC(strings.Join(c.RPC, \",\")); err != nil {")],
    "cliRPCKeepsSlash": [("cli/chain.go", "\t\tu = strings.TrimSuffix(u, \"/\")\n", "")],
}
MUTANTS.update(ANCHOR_URL_MUTANTS)
PACKAGES.update({"anchorURLAnyPath": "bundle:TestAnchorAddress", "anchorURLAnyEndpoint": "bundle:TestAnchorAddress", "anchorURLCarrier": "bundle:TestAnchorAddress",
                 "agentURLOwnRule": "agent/config:Test.*", "cliRPCKeepsSlash": "cli:TestParseRPC.*", "cliRPCStoredUnnormalised": "cli:TestParseRPC.*", "cliRPCAnyPath": "cli:TestParseRPC.*", "cliChainKeepsRawRPC": "cli:TestChainConfigIsChecked",
                 "lagUnbounded": "agent/config:Test.*", "agentLagUnchecked": "agent/config:Test.*", "phoneLagUnchecked": "agent/mobile:TestSettings"})

MUTANTS["bootInOrder"] = [("follow/boot.go", "\to := rand.Perm(len(b.Sources))\n", "\to := rand.Perm(len(b.Sources))\n\tfor i := range o {\n\t\to[i] = i\n\t}\n")]
PACKAGES["bootInOrder"] = "follow:TestBootShufflesSources"

MUTANTS["clearPartialKeeps"] = [("follow/boot.go", "\treturn true, os.RemoveAll(dir)\n}", "\treturn false, nil\n}")]
MUTANTS["agentNoClearPartial"] = [("agent/chain/chain.go", "\tif cleared, err := follow.ClearPartial(filepath.Join(p.Dir, \"ledger\")); err != nil {", "\tif cleared, err := false, error(nil); err != nil {")]
MUTANTS["phoneNoClearPartial"] = [("agent/mobile/mobile.go", "\tcleared, err := follow.ClearPartial(filepath.Join(dir, ledgerDir))\n", "\tcleared, err := false, error(nil)\n")]
MUTANTS["clearPartialAnyError"] = [("follow/boot.go", "\tif _, err := os.Lstat(filepath.Join(dir, ledger.GenesisFile)); !errors.Is(err, os.ErrNotExist) {", "\tif _, err := os.Lstat(filepath.Join(dir, ledger.GenesisFile)); err == nil {")]
MUTANTS["clearPartialAnyLedger"] = [("follow/boot.go", "\tif _, err := os.Lstat(filepath.Join(dir, ledger.GenesisFile)); !errors.Is(err, os.ErrNotExist) {\n\t\treturn false, err\n\t}\n", "")]
MUTANTS["phoneClearAfterBoot"] = [("agent/mobile/mobile.go", "\tcleared, err := follow.ClearPartial(filepath.Join(dir, ledgerDir))\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\tif cleared {\n\t\tc.log.Warn(\"the ledger directory has no genesis; it is removed and built again\")\n\t}\n\tbooted := false\n\tif set.Snapshot {\n\t\tif booted, err = c.boot(&r); err != nil {\n\t\t\treturn nil, err\n\t\t}\n\t}\n", "\tbooted := false\n\tif set.Snapshot {\n\t\tif booted, err = c.boot(&r); err != nil {\n\t\t\treturn nil, err\n\t\t}\n\t}\n\tcleared, err := follow.ClearPartial(filepath.Join(dir, ledgerDir))\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\tif cleared {\n\t\tc.log.Warn(\"the ledger directory has no genesis; it is removed and built again\")\n\t}\n")]
MUTANTS["agentClearAfterBoot"] = [("agent/chain/chain.go", "\tif cleared, err := follow.ClearPartial(filepath.Join(p.Dir, \"ledger\")); err != nil {\n\t\treturn nil, err\n\t} else if cleared {\n\t\tlog.Warn(\"the ledger directory has no genesis; it is removed and built again\")\n\t}\n\tsnap, err := snapshotOf(&p, g, log)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\tbooted, started := false, false\n\tif p.Light.Snapshot && root.Height >= 2 {\n\t\tif booted, started, err = snap.Boot(ctx, filepath.Join(p.Dir, \"ledger\"), root); err != nil {\n\t\t\treturn nil, err\n\t\t} else if started {\n\t\t\tremoveHead(filepath.Join(p.Dir, headFile), log)\n\t\t}\n\t}\n\tif err := ctx.Err(); err != nil {\n\t\treturn nil, err\n\t}\n", "\tsnap, err := snapshotOf(&p, g, log)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\tbooted, started := false, false\n\tif p.Light.Snapshot && root.Height >= 2 {\n\t\tif booted, started, err = snap.Boot(ctx, filepath.Join(p.Dir, \"ledger\"), root); err != nil {\n\t\t\treturn nil, err\n\t\t} else if started {\n\t\t\tremoveHead(filepath.Join(p.Dir, headFile), log)\n\t\t}\n\t}\n\tif err := ctx.Err(); err != nil {\n\t\treturn nil, err\n\t}\n\tif cleared, err := follow.ClearPartial(filepath.Join(p.Dir, \"ledger\")); err != nil {\n\t\treturn nil, err\n\t} else if cleared {\n\t\tlog.Warn(\"the ledger directory has no genesis; it is removed and built again\")\n\t}\n")]
PACKAGES["agentClearAfterBoot"] = "agent/chain:TestALedgerWithoutGenesisIsAFirstStart$"
MUTANTS["phoneClearErrorShadowed"] = [("agent/mobile/mobile.go", "\tcleared, err := follow.ClearPartial(filepath.Join(dir, ledgerDir))\n\tif err != nil {\n\t\treturn nil, err\n\t}\n", "\tcleared, cerr := follow.ClearPartial(filepath.Join(dir, ledgerDir))\n\tif cerr != nil {\n\t\treturn nil, cerr\n\t}\n")]
PACKAGES["phoneClearErrorShadowed"] = "agent/mobile:TestPhoneRebuildsALedgerWithoutGenesis"
PACKAGES.update({"clearPartialAnyError": "follow:TestClearPartial", "clearPartialAnyLedger": "follow:TestClearPartial", "phoneClearAfterBoot": "agent/mobile:TestPhoneStartsFromASnapshot"})
PACKAGES.update({"clearPartialKeeps": "follow:TestClearPartial", "agentNoClearPartial": "agent/chain:TestLedgerWithoutGenesisIsBuiltAgain", "phoneNoClearPartial": "agent/mobile:TestPhoneRebuildsALedgerWithoutGenesis"})

MUTANTS["phoneSettleErrorDropped"] = [("agent/mobile/mobile.go", "\terr = errors.Join(err, r.settle())", "\tr.settle()")]
PACKAGES["phoneSettleErrorDropped"] = "agent/mobile:TestRoundSettleError"

MUTANTS["staleKeepsForward"] = [("agent/run/run.go", "\tif t.forward != nil {\n\t\tt.forward(nil)\n\t}\n", "")]
MUTANTS["forwardNotWired"] = [("agent/run/run.go", "\tinst.names, inst.forward = p.names.Set, p.names.SetUpstream\n", "\tinst.names = p.names.Set\n")]
PACKAGES.update({"staleKeepsForward": "agent/run:TestAddressed", "forwardNotWired": "agent/run:TestForwardingFollowsFreshness"})

MUTANTS["phoneSettleErrorReplaces"] = [("agent/mobile/mobile.go", "\terr = errors.Join(err, r.settle())", "\tif serr := r.settle(); serr != nil {\n\t\terr = serr\n\t}")]
MUTANTS["phoneSettleErrorRetries"] = [("agent/mobile/mobile.go", "\terr = errors.Join(err, r.settle())\n\tif ok {", "\terr = errors.Join(err, r.settle())\n\tif ok && err == nil {")]
MUTANTS["phoneRebuildErrorDropped"] = [("agent/chain/live.go", "\t\treturn fmt.Errorf(\"anchors: %w\", err)\n", "\t\treturn nil\n")]
MUTANTS["phoneSettleSwallows"] = [("agent/mobile/mobile.go", "\tc.NoteTimed(c.Gate.Timed())\n\treturn err\n", "\tc.NoteTimed(c.Gate.Timed())\n\t_ = err\n\treturn nil\n")]
PACKAGES["phoneSettleSwallows"] = "agent/mobile:TestPhoneSettleReportsAFailedRebuild"
MUTANTS["forwardNoop"] = [("agent/run/run.go", "\tinst.names, inst.forward = p.names.Set, p.names.SetUpstream\n", "\tinst.names, inst.forward = p.names.Set, func(*dnsd.Upstream) {}\n")]
PACKAGES.update({"phoneSettleErrorReplaces": "agent/mobile:TestRoundSettleError", "phoneSettleErrorRetries": "agent/mobile:TestRoundSettleError",
                 "phoneRebuildErrorDropped": "agent/mobile:TestPhoneSettleReportsAFailedRebuild", "forwardNoop": "agent/run:TestForwardingFollowsFreshness"})

MUTANTS["phoneHeadOnlyOnSuccess"] = [("agent/mobile/mobile.go", "\tif trusted {\n\t\tc.keepHead()\n\t}", "\tif trusted && err == nil {\n\t\tc.keepHead()\n\t}")]
PACKAGES["phoneHeadOnlyOnSuccess"] = "agent/mobile:TestPhoneSettleReportsAFailedRebuild"

MUTANTS["chainBootIgnoresContext"] = [("agent/chain/start.go", "\th, err := b.Run(ctx)", "\th, err := b.Run(context.Background())")]
MUTANTS["chainBootNoRetry"] = [("agent/chain/start.go", "Round: s.For, Pause: s.Pause,", "Round: s.For, Pause: 0,")]
PACKAGES["chainBootNoRetry"] = "agent/chain:TestOpen.*Snapshot.*"
PACKAGES["chainBootIgnoresContext"] = "agent/chain:TestOpenStopsTheSnapshotAttemptWithItsContext"

MUTANTS["runOpenIgnoresContext"] = [("agent/run/run.go", "\tch, err := chain.Open(ctx, cp, log)", "\tch, err := chain.Open(context.Background(), cp, log)")]
MUTANTS["memberOpenIgnoresContext"] = [("agent/run/member.go", "\tch, err := chain.Open(ctx, chain.Params{", "\tch, err := chain.Open(context.Background(), chain.Params{")]
MUTANTS["relayOpenIgnoresContext"] = [("agent/relayd/run.go", "\tch, err := chain.Open(ctx, chain.Params{", "\tch, err := chain.Open(context.Background(), chain.Params{")]
MUTANTS["chainOpenOnCancelled"] = [("agent/chain/chain.go", "\tif err := ctx.Err(); err != nil {\n\t\treturn nil, err\n\t}\n\theadPath, ledgerDir", "\theadPath, ledgerDir")]
PACKAGES.update({"runOpenIgnoresContext": "agent/run:TestAgentFromConfig", "relayOpenIgnoresContext": "agent/relayd:TestRelayStartsFromASnapshot",
                 "chainOpenOnCancelled": "agent/chain:TestOpenStopsTheSnapshotAttemptWithItsContext", "memberOpenIgnoresContext": "agent/run:TestPoolMemberMode"})

MUTANTS["bootRunOnStopped"] = [("follow/boot.go", "func (b *Boot) Run(ctx context.Context) (uint64, error) {\n\tif err := ctx.Err(); err != nil {\n\t\treturn 0, err\n\t}\n", "func (b *Boot) Run(ctx context.Context) (uint64, error) {\n")]
PACKAGES["bootRunOnStopped"] = "follow:TestBootAfterACrashReplays"

MUTANTS["checkStatusPassesAll"] = [("anchortls/client.go", "\tif err != nil || res.StatusCode == http.StatusOK {\n\t\treturn res, err\n\t}", "\tif true {\n\t\treturn res, err\n\t}")]
MUTANTS["rpcClientNoStatus"] = [("anchor/service.go", "\treturn rpchttp.NewWithClient(addr, \"/websocket\", anchortls.CheckStatus(c))", "\treturn rpchttp.NewWithClient(addr, \"/websocket\", c)")]
MUTANTS["checkStatusKeepsBody"] = [("anchortls/client.go", "\tres.Body.Close()\n\treturn nil, fmt.Errorf(", "\treturn nil, fmt.Errorf(")]
PACKAGES.update({"checkStatusPassesAll": "anchortls:TestCheckStatus", "rpcClientNoStatus": "anchor:TestRPCClientShowsTheAnchorsRefusal", "checkStatusKeepsBody": "anchortls:TestCheckStatusFreesTheConnection"})

MUTANTS["agentTLSWallClock"] = [("agent/chain/live.go", "\tl.HTTP = anchortls.NewClient(anchortls.Client(cfg.ChainID, l.Keys, l.Now), cfg.Options)", "\tl.HTTP = anchortls.NewClient(anchortls.Client(cfg.ChainID, l.Keys, time.Now), cfg.Options)")]
MUTANTS["phoneTLSWallClock"] = [("agent/chain/live.go", "\tl.HTTP = anchortls.NewClient(anchortls.Client(cfg.ChainID, l.Keys, l.Now), cfg.Options)", "\tl.HTTP = anchortls.NewClient(anchortls.Client(cfg.ChainID, l.Keys, time.Now), cfg.Options)")]
MUTANTS["phoneTLSNeverExpires"] = [("agent/chain/live.go", "\tl.HTTP = anchortls.NewClient(anchortls.Client(cfg.ChainID, l.Keys, l.Now), cfg.Options)", "\tl.HTTP = anchortls.NewClient(anchortls.Client(cfg.ChainID, l.Keys, func() time.Time { return time.Unix(0, 0) }), cfg.Options)")]
MUTANTS["agentKeepsIdleAtTime"] = [("agent/chain/live.go", "\tif timed && !l.timed {\n\t\tl.HTTP.CloseIdleConnections()", "\tif false && timed && !l.timed {\n\t\tl.HTTP.CloseIdleConnections()")]
MUTANTS["agentClosesIdleEveryStep"] = [("agent/chain/live.go", "\tif timed && !l.timed {\n\t\tl.HTTP.CloseIdleConnections()", "\tif timed {\n\t\tl.HTTP.CloseIdleConnections()")]
MUTANTS["phoneKeepsIdleAtTime"] = [("agent/chain/live.go", "\tif timed && !l.timed {\n\t\tl.HTTP.CloseIdleConnections()", "\tif false && timed && !l.timed {\n\t\tl.HTTP.CloseIdleConnections()")]
PACKAGES.update({"phoneTLSWallClock": "agent/mobile:TestPhoneChecksAnchorsOnTheGatesTime", "phoneTLSNeverExpires": "agent/mobile:TestPhoneChecksAnchorsOnTheGatesTime",
                 "agentKeepsIdleAtTime": "agent/chain:TestIdleConnectionsCloseWhenTimeIsKnown", "agentClosesIdleEveryStep": "agent/chain:TestIdleConnectionsCloseWhenTimeIsKnown",
                 "phoneKeepsIdleAtTime": "agent/mobile:TestPhoneSettleClosesIdleConnectionsOnceTimed"})

MUTANTS["agentStepUnwired"] = [("agent/chain/chain.go", "\ttimed := c.NoteTimed(c.Gate.Timed())", "\ttimed := c.Gate.Timed()")]
MUTANTS["phoneSettleUnwired"] = [("agent/mobile/mobile.go", "\tc.NoteTimed(c.Gate.Timed())\n\treturn err\n", "\treturn err\n")]
MUTANTS["phoneClosesIdleEveryRound"] = [("agent/chain/live.go", "\tif timed && !l.timed {\n\t\tl.HTTP.CloseIdleConnections()", "\tif timed {\n\t\tl.HTTP.CloseIdleConnections()")]
PACKAGES.update({"agentStepUnwired": "agent/chain:TestStepClosesIdleConnectionsOnceTimed", "phoneSettleUnwired": "agent/mobile:TestPhoneSettleClosesIdleConnectionsOnceTimed",
                 "phoneClosesIdleEveryRound": "agent/mobile:TestPhone.*IdleConnections.*"})
PACKAGES["agentTLSWallClock"] = "agent/chain:TestNodeChecksAnchorsOnTheGatesTime"

MUTANTS["agentTLSNeverExpires"] = [("agent/chain/live.go", "\tl.HTTP = anchortls.NewClient(anchortls.Client(cfg.ChainID, l.Keys, l.Now), cfg.Options)", "\tl.HTTP = anchortls.NewClient(anchortls.Client(cfg.ChainID, l.Keys, func() time.Time { return time.Unix(0, 0) }), cfg.Options)")]
MUTANTS["agentTLSGrantOnly"] = [("agent/chain/live.go", "\tl.HTTP = anchortls.NewClient(anchortls.Client(cfg.ChainID, l.Keys, l.Now), cfg.Options)", "\tl.HTTP = anchortls.NewClient(anchortls.Client(cfg.ChainID, l.Keys, func() time.Time { return time.Unix(int64(l.Gate.Granted()), 0) }), cfg.Options)")]
PACKAGES.update({"agentTLSNeverExpires": "agent/chain:TestNode.*GatesTime", "agentTLSGrantOnly": "agent/chain:TestNode.*GatesTime"})

MUTANTS["layersLibraryUsesTerm"] = [("cli/qr/qr.go", "package qr\n", "package qr\n\nimport _ \"golang.org/x/term\"\n")]
PACKAGES["layersLibraryUsesTerm"] = "internal/layers:TestLayers"
LAYER_TEST_MUTANTS = {
    "layersLibraryTestUsesTerm": [("cli/qr/qr_test.go", "package qr\n", "package qr\n\nimport _ \"golang.org/x/term\"\n")],
    "layersCoreXTestUsesTerm": [("fold/vectors_test.go", "package fold_test\n", "package fold_test\n\nimport _ \"golang.org/x/term\"\n")],
    "layersHelperUsesTerm": [("roster/rostertest/rostertest.go", "package rostertest\n", "package rostertest\n\nimport _ \"golang.org/x/term\"\n")],
    "layersLibraryTestUsesCometBFT": [("fold/vectors_test.go", "package fold_test\n", "package fold_test\n\nimport _ \"github.com/cometbft/cometbft/types\"\n")],
    "layersHelperTestUsesTerm": [("internal/opgen/largest_test.go", "package opgen\n", "package opgen\n\nimport _ \"golang.org/x/term\"\n")],
    "layersRaceTestUsesTerm": [("snapshot/race_test.go", "package snapshot\n", "package snapshot\n\nimport _ \"golang.org/x/term\"\n")],
    "layersFollowTestUsesWireGuard": [("follow/root_test.go", "package follow\n", "package follow\n\nimport _ \"golang.zx2c4.com/wireguard/conn\"\n")],
}
MUTANTS.update(LAYER_TEST_MUTANTS)
PACKAGES.update({n: "internal/layers:TestLayers" for n in LAYER_TEST_MUTANTS})

MUTANTS["phoneDataDirIdentity"] = [("agent/mobile/root.go", "\tidentityTag  = \"writ/phone-ledger\\x00\"", "\tidentityTag  = \"writ/phone-ledger-2\\x00\"")]
MUTANTS["phoneDataDirRootVersion"] = [("agent/mobile/root.go", "\trootVersion  = 2\n", "\trootVersion  = 3\n")]
PACKAGES.update({"phoneDataDirIdentity": "agent/mobile:TestPhoneStartsOnTheDataDirOfAnEarlierBuild", "phoneDataDirRootVersion": "agent/mobile:TestPhoneStartsOnTheDataDirOfAnEarlierBuild"})

MUTANTS["agentHeadOnlyOnSuccess"] = [("agent/chain/chain.go", "\terr := c.Reroster(trusted)\n\tc.keepHead()\n", "\terr := c.Reroster(trusted)\n\tif err == nil {\n\t\tc.keepHead()\n\t}\n")]
MUTANTS["agentSettleSwallows"] = [("agent/chain/chain.go", "\tc.keepHead()\n\treturn err\n", "\tc.keepHead()\n\t_ = err\n\treturn nil\n")]
PACKAGES.update({"agentHeadOnlyOnSuccess": "agent/chain:TestSettleKeepsTheHeadWhenTheAnchorsCannotBeRebuilt", "agentSettleSwallows": "agent/chain:TestSettleKeepsTheHeadWhenTheAnchorsCannotBeRebuilt"})

MUTANTS["stepSettleResetsOk"] = [("agent/chain/chain.go", "(ok bool, err error) (bool, error) {\n\treturn ok, errors.Join(err, c.settle())", "(ok bool, err error) (bool, error) {\n\tif serr := c.settle(); serr != nil {\n\t\treturn false, serr\n\t}\n\treturn ok, err")]
MUTANTS["stepDropsSettle"] = [("agent/chain/chain.go", "(ok bool, err error) (bool, error) {\n\treturn ok, errors.Join(err, c.settle())", "(ok bool, err error) (bool, error) {\n\tc.settle()\n\treturn ok, err")]
PACKAGES.update({"stepSettleResetsOk": "agent/chain:TestAStepKeepsTheClimbsResultBesideAFailedSettle", "stepDropsSettle": "agent/chain:TestAStepKeepsTheClimbsResultBesideAFailedSettle"})

MUTANTS["headerCheckIgnoresStop"] = [("agent/chain/live.go", "\tctx, cancel := context.WithTimeout(l.Settings.Ctx, l.Settings.Check)", "\tctx, cancel := context.WithTimeout(context.Background(), l.Settings.Check)")]
MUTANTS["roundSkipsSettle"] = [("agent/chain/chain.go", "\tok, err := c.Gate.Round(ctx, anchors, height)\n\treturn ok, errors.Join(err, c.settle())", "\treturn c.Gate.Round(ctx, anchors, height)")]
PACKAGES.update({"headerCheckIgnoresStop": "agent/chain:TestHeaderCheckStopsWithTheProcess", "roundSkipsSettle": "agent/chain:TestRound.*"})

MUTANTS["roundSettlesFirst"] = [("agent/chain/chain.go", "\tok, err := c.Gate.Round(ctx, anchors, height)\n\treturn ok, errors.Join(err, c.settle())", "\tserr := c.settle()\n\tok, err := c.Gate.Round(ctx, anchors, height)\n\treturn ok, errors.Join(err, serr)")]
MUTANTS["roundDropsGateError"] = [("agent/chain/chain.go", "\tok, err := c.Gate.Round(ctx, anchors, height)\n\treturn ok, errors.Join(err, c.settle())", "\tok, _ := c.Gate.Round(ctx, anchors, height)\n\treturn ok, c.settle()")]
PACKAGES.update({"roundSettlesFirst": "agent/chain:TestRound.*", "roundDropsGateError": "agent/chain:TestRound.*"})

MUTANTS["phoneIgnoresSavedRoot"] = [("agent/mobile/mobile.go", "\tc.trust = trustFor(n, r.trust, c.l.Height())", "\tc.trust = trustFor(n, follow.Trust{}, c.l.Height())")]
MUTANTS["grantFieldsSwapped"] = [("fresh/rule.go", "\tdst = codec.AppendUint(dst, s.Grant.Height)\n\tdst = codec.AppendUint(dst, s.Grant.Time)", "\tdst = codec.AppendUint(dst, s.Grant.Time)\n\tdst = codec.AppendUint(dst, s.Grant.Height)"), ("fresh/rule.go", "\tif g.Height, err = d.Uint(); err != nil {", "\tif g.Time, err = d.Uint(); err != nil {"), ("fresh/rule.go", "\tif g.Time, err = d.Uint(); err != nil || decodeBase(&d, &g.Base) != nil {", "\tif g.Height, err = d.Uint(); err != nil || decodeBase(&d, &g.Base) != nil {")]
PACKAGES.update({"phoneIgnoresSavedRoot": "agent/mobile:TestPhoneKeepsAChainItFollowed", "grantFieldsSwapped": "agent/mobile:TestPhoneKeepsAChainItFollowed"})

MUTANTS["firstBootKeepsHead"] = [("agent/chain/chain.go", "\t\tif booted, started, err = snap.Boot(ctx, filepath.Join(p.Dir, \"ledger\"), root); err != nil {\n\t\t\treturn nil, err\n\t\t} else if started {\n\t\t\tremoveHead(filepath.Join(p.Dir, headFile), log)\n\t\t}", "\t\tif booted, started, err = snap.Boot(ctx, filepath.Join(p.Dir, \"ledger\"), root); err != nil {\n\t\t\treturn nil, err\n\t\t} else if started {\n\t\t}")]
MUTANTS["bootOverALedger"] = [("agent/chain/start.go", "\tif _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {\n\t\treturn false, false", "\tif _, err := os.Lstat(dir); false && !errors.Is(err, fs.ErrNotExist) {\n\t\treturn false, false")]
PACKAGES.update({"firstBootKeepsHead": "agent/relayd:TestRelayStartsFromASnapshot", "bootOverALedger": "agent/mobile:TestPhoneKeepsAChainItFollowed"})

MUTANTS["phoneBootSavesOnAttempt"] = [("agent/mobile/mobile.go", "\ttried, started, err := c.snapshot().Boot(c.ctx, filepath.Join(c.dir, ledgerDir), trust)\n\tif started {", "\ttried, started, err := c.snapshot().Boot(c.ctx, filepath.Join(c.dir, ledgerDir), trust)\n\t_ = started\n\tif tried {")]
PACKAGES["phoneBootSavesOnAttempt"] = "agent/mobile:TestPhoneKeepsNoTrustedBlockAfterAFailedSnapshot"

BESIDE_MUTANTS = {
    "besideNever": [("agent/chain/chain.go", "\tif !booted && p.Light.Snapshot && root.Height >= 2 && l.Height() < uint64(root.Height) {", "\tif !booted && false && p.Light.Snapshot && root.Height >= 2 && l.Height() < uint64(root.Height) {")],
    "besideAtTheTrustedBlock": [("agent/chain/chain.go", " && l.Height() < uint64(root.Height) {\n\t\tknown, _ := ledgerAnchors(", " && l.Height() <= uint64(root.Height) {\n\t\tknown, _ := ledgerAnchors(")],
    "besideTwiceInOneStart": [("agent/chain/chain.go", "\tif !booted && p.Light.Snapshot && root.Height >= 2 && l.Height()", "\tif (!booted || true) && p.Light.Snapshot && root.Height >= 2 && l.Height()")],
    "besideNoRebind": [("agent/chain/chain.go", "\t\tif got.Replaced {\n", "\t\tif false && got.Replaced {\n")],
    "besideStoppedContinues": [("agent/chain/chain.go", "\t\tif err := ctx.Err(); err != nil {\n\t\t\treturn nil, err\n\t\t}\n\t\tif got.Replaced {", "\t\tif got.Replaced {")],
    "pinnedWallClock": [("agent/chain/chain.go", "follow.NewPinned(l, root, sources, c.Now,", "follow.NewPinned(l, root, sources, wall,")],
    "snapshotWallIgnored": [("agent/chain/chain.go", "\treturn &Snapshot{Genesis: g, Pins: pinned, Now: p.Wall,", "\treturn &Snapshot{Genesis: g, Pins: pinned, Now: nil,")],
    "agentNoSettle": [("agent/chain/chain.go", "\tif restored, err := follow.Settle(filepath.Join(p.Dir, \"ledger\")); err != nil {", "\tif restored, err := false, error(nil); err != nil {")],
    "phoneNoSettle": [("agent/mobile/mobile.go", "\trestored, err := follow.Settle(filepath.Join(dir, ledgerDir))\n", "\trestored, err := false, error(nil)\n")],
    "phoneBesideNever": [("agent/mobile/mobile.go", "!booted && set.Snapshot && want.Height >= 2 && want.Height > int64(c.l.Height()) {", "!booted && false && set.Snapshot && want.Height >= 2 && want.Height > int64(c.l.Height()) {")],
    "phoneBesideTwiceInOneStart": [("agent/mobile/mobile.go", "!booted && set.Snapshot && want.Height >= 2", "(!booted || true) && set.Snapshot && want.Height >= 2")],
    "bootBesideRefused": [("follow/boot.go", "\tif _, err := os.Lstat(b.Dir); !b.Beside && !errors.Is(err, os.ErrNotExist) {", "\tif _, err := os.Lstat(b.Dir); !errors.Is(err, os.ErrNotExist) {")],
    "bootBesideInstalls": [("follow/boot.go", "\tif b.Beside {\n\t\treturn ledger.Replace(", "\tif false {\n\t\treturn ledger.Replace(")],
    "settleKeepsStaging": [("follow/boot.go", "\t\treturn restored, os.RemoveAll(dir + \".new\")\n", "\t\treturn restored, nil\n")],
    "replaceRemovesOld": [("ledger/ledger.go", "\tif err := rename(to, old); err != nil {\n\t\treturn err\n\t}\n", "\tif err := os.RemoveAll(to); err != nil {\n\t\treturn err\n\t}\n")],
    "replaceNoRollback": [("ledger/ledger.go", "\t\tif back := rename(old, to); back != nil {", "\t\tif back := error(nil); back != nil {")],
    "replaceKeepsOld": [("ledger/ledger.go", "\tif err := osfile.SyncDir(filepath.Dir(to)); err == nil {\n\t\tos.RemoveAll(old)\n\t}\n", "")],
    "replaceKeepsStale": [("ledger/ledger.go", "\told := to + \".old\"\n\tif err := os.RemoveAll(old); err != nil {\n\t\treturn err\n\t}\n", "\told := to + \".old\"\n")],
    "restoreNever": [("ledger/ledger.go", "\tif err := os.Rename(old, dir); err != nil {\n\t\treturn false, err\n\t}\n", "")],
    "besideKeepsHead": [("agent/chain/chain.go", "root, l.Height(), known, func() error { return dropHead(headPath) })", "root, l.Height(), known, func() error { return nil })")],
    "besideHeadNotRemoved": [("follow/boot.go", "\tif b.Before != nil {\n\t\tif err := b.Before(); err != nil {\n\t\t\treturn 0, errors.Join(ErrInstall, err)\n\t\t}\n\t}\n", "")],
    "besideHeadOnAttempt": [("agent/chain/chain.go", "\t\tgot, err := snap.Beside(ctx, ledgerDir, root, l.Height(), known, func() error { return dropHead(headPath) })", "\t\tdropHead(headPath)\n\t\tgot, err := snap.Beside(ctx, ledgerDir, root, l.Height(), known, nil)")],
    "besideHeadAfterSwap": [("follow/boot.go", "\tif b.Before != nil {\n\t\tif err := b.Before(); err != nil {\n\t\t\treturn 0, errors.Join(ErrInstall, err)\n\t\t}\n\t}\n\tif err := b.install(); err != nil {\n\t\treturn 0, errors.Join(ErrInstall, err)\n\t}\n", "\tif err := b.install(); err != nil {\n\t\treturn 0, errors.Join(ErrInstall, err)\n\t}\n\tif b.Before != nil {\n\t\tif err := b.Before(); err != nil {\n\t\t\treturn 0, errors.Join(ErrInstall, err)\n\t\t}\n\t}\n")],
    "besideBeforeErrorIgnored": [("follow/boot.go", "\t\tif err := b.Before(); err != nil {", "\t\tif err := b.Before(); err != nil && false {")],
    "besideRoundsUnbounded": [("agent/chain/start.go", "\t\tb.Rounds = s.Rounds\n", "\t\tb.Rounds = 0\n")],
    "besideOneRound": [("agent/chain/start.go", "\tif s.Once || beside && s.Rounds < 2 {", "\tif s.Once || beside {")],
    "bootRoundsIgnored": [("follow/boot.go", "\t\tif b.Rounds > 0 && n+1 >= b.Rounds {", "\t\tif false {")],
    "bootRoundsOneMore": [("follow/boot.go", "\t\tif b.Rounds > 0 && n+1 >= b.Rounds {", "\t\tif b.Rounds > 0 && n >= b.Rounds {")],
    'bootRecordRefuses': [('follow/boot.go', '\tos.Remove(b.marker())\n\tos.Remove(b.refusal())\n\treturn h, true, nil\n', '\tos.Remove(b.refusal())\n\treturn h, true, os.Remove(b.marker())\n')],
    "settleKeepsStranded": [("follow/boot.go", "\tif _, err := os.Lstat(dir + \".stranded\"); err == nil {", "\tif _, err := os.Lstat(dir + \".stranded\"); err == nil && false {")],
    "wayBackNoUnknownSet": [("gate/gate.go", "\t\tg.unknown = !passed && sum.answered > 0 && sum.unknown == sum.answered\n", "\t\tg.unknown = false\n")],
    "wayBackNoBelowBase": [("agent/chain/chain.go", "\t\tc.below.Store(true)\n", "")],
    "wayBackWhenTrusted": [("agent/chain/chain.go", "!c.strandable || st != follow.Pending {", "!c.strandable || st == follow.Refused {")],
    "wayBackNotFatal": [("follow/follow.go", " || errors.Is(err, ErrStranded)\n}", "\n}")],
    "phoneRootAfterSwap": [("agent/mobile/mobile.go", ", func() error { return saveRoot(c.dir, &next) })", ", nil)")],
    "phoneBesideSwapIgnored": [("agent/mobile/mobile.go", "\tif err != nil {\n\t\treturn nil, err\n\t}\n\tif got.Replaced {", "\tif err != nil && false {\n\t\treturn nil, err\n\t}\n\tif got.Replaced {")],
    "besideSwapIgnored": [("agent/chain/start.go", "\tcase errors.Is(err, ledger.ErrSwap):\n", "\tcase false && errors.Is(err, ledger.ErrSwap):\n")],
    "phoneBesideAtTheTrustedBlock": [("agent/mobile/mobile.go", "want.Height >= 2 && want.Height > int64(c.l.Height()) {", "want.Height >= 2 && want.Height >= int64(c.l.Height()) {")],
    "wayBackAnyAnswer": [("gate/gate.go", "\t\tg.unknown = !passed && sum.answered > 0 && sum.unknown == sum.answered\n", "\t\tg.unknown = !passed && sum.unknown > 0\n")],
    "wayBackAnyClimbError": [("agent/chain/chain.go", "\tif errors.Is(err, follow.ErrBelowBase) {\n\t\tc.below.Store(true)\n\t}\n", "\tif err != nil {\n\t\tc.below.Store(true)\n\t}\n")],
    "wayBackAnyAttempt": [("agent/chain/chain.go", "\t\tstrandable, fails = got.Stranding, got.Fails\n", "\t\tstrandable, fails = true, got.Fails\n")],
    "wayBackSignatureVerifiable": [("gate/outcome.go", "errors.Is(m.err, errPulse) || errors.Is(m.err, errSignature)", "errors.Is(m.err, errPulse)")],
    "besideBusyNotMarked": [("agent/chain/start.go", "\"failed\", fails, \"err\", err)\n\treturn Beside{Stranding: true, Fails: fails}, nil\n", "\"failed\", fails, \"err\", err)\n\treturn Beside{Fails: fails}, nil\n")],
    'refusalIgnored': [('follow/boot.go', '\t\tif held {\n\t\t\treturn 0, errors.Join(fmt.Errorf(', '\t\tif held && false {\n\t\t\treturn 0, errors.Join(fmt.Errorf(')],
    'refusalNotWritten': [('follow/boot.go', '\tif err := osfile.WriteAtomic(b.refusal(), r, 0o600); err != nil {\n\t\treturn err\n\t}\n', '\t_ = r\n')],
    "refusalKeptForAnotherBlock": [("follow/boot.go", "\tif err := os.Remove(b.refusal()); err != nil && !errors.Is(err, os.ErrNotExist) {", "\tif err := error(nil); err != nil && !errors.Is(err, os.ErrNotExist) {")],
    'refusalAnyTrustedBlock': [('follow/boot.go', '\trest, ok := bytes.CutPrefix(r, own[:len(own)-1])\n', "\trest, ok := r[max(bytes.LastIndexByte(r, ':'), 0):], len(own) > 0\n")],
    "besideNoLedgerKeys": [("agent/chain/start.go", "\tkeys = anchortls.With(anchortls.With(keys, s.Pins), extra)\n", "\tkeys = anchortls.With(keys, s.Pins)\n\t_ = extra\n")],
    "bootTransportUnfit": [("follow/boot.go", "\tcase errors.Is(err, ErrNoSnapshot), errors.Is(err, ErrLarge):", "\tcase errors.Is(err, ErrNoSnapshot), errors.Is(err, ErrLarge), errors.As(err, new(*url.Error)):")],
    "openBesideNoLedgerKeys": [("agent/chain/chain.go", "root, l.Height(), known, func() error { return dropHead(headPath) })", "root, l.Height(), known[:0], func() error { return dropHead(headPath) })")],
    "phoneBesideNoLedgerKeys": [("agent/mobile/mobile.go", "next.trust, below, known, func() error", "next.trust, below, known[:0], func() error")],
    "besideNoRosterURLs": [("agent/chain/chain.go", "\t\tsnap.URLs = BesideURLs(l.State(), bootFrom(p.Anchors), p.RelayPort, snap.URLs)\n", "")],
    "phoneBesideNoRosterURLs": [("agent/mobile/mobile.go", "\ts.URLs = urls\n", "\t_ = urls\n")],
    "besideURLsNoState": [("agent/chain/start.go", "\t\t\tout = append(out, u)\n", "")],
    "partialConflictBusy": [("follow/boot.go", "\tcase errors.Is(err, ErrAnotherRoot):\n\t\treturn replyFault\n", "\tcase errors.Is(err, ErrAnotherRoot):\n\t\treturn replyAgain\n")],
    "partialConflictUnmarked": [("follow/pinned.go", "\tif slices.Contains(p.conflict, true) {\n\t\treturn fmt.Errorf(\"%w: %w: %v\", ErrPending, ErrAnotherRoot, err)\n\t}\n", "")],
    "belowBaseAllSources": [("follow/pinned.go", "\t\t} else if !silent(err) {\n", "\t\t} else if true {\n")],
    "belowBaseLostToSilence": [("follow/pinned.go", "\tif gone != nil {\n\t\treturn nil, gone\n\t}\n", "\t_ = gone\n")],
    "wipeKeepsRefused": [("agent/mobile/root.go", "ledgerDir + \".old\", ledgerDir + \".refused\", strandedFile}", "ledgerDir + \".old\", strandedFile}")],
    'besideFinalNoUpgrade': [('follow/boot.go', '\tcase errors.Is(err, ErrUpgrade):\n\t\tif beside {', '\tcase false && errors.Is(err, ErrUpgrade):\n\t\tif beside {')],
    "besideTriedOtherT": [("follow/boot.go", " || f[0]+\":\"+f[1]+\"\\n\" != string(trustRecord(b.Root))", "")],
    "besideLocalAsksOthers": [("follow/boot.go", "\tcase Fatal(err), errors.Is(err, ErrAhead):", "\tcase Fatal(err):")],
    "strandedNoEvidence": [("agent/chain/chain.go", "\treturn c.below.Load() || c.upgrade.Load() || c.Gate.Unknown()\n", "\treturn true\n")],
    "besideNoConfiguredURLs": [("agent/chain/start.go", "\tout := slices.Clone(configured)\n", "\tout := slices.Clone(configured[:0])\n")],
    'refusedOnFirstStart': [('follow/boot.go', '\tif !b.Beside || !refused {', '\tif !refused {')],
    "phoneRootOnFailure": [("agent/mobile/mobile.go", "\tif got.Replaced {\n\t\t*r = next\n\t}\n", "\t*r = next\n\t_ = got\n")],
    "unknownSticky": [("gate/gate.go", "\t\tg.unknown = !passed && ", "\t\tg.unknown = g.unknown || !passed && ")],
    "besideBeginNotBuilding": [("follow/boot.go", "\t\treturn b.mark(b.fails, true)\n", "\t\treturn b.mark(b.fails, false)\n")],
    "besideNoCrashIncrement": [("follow/boot.go", "\t\tb.fails = min(fails+1, maxFails)\n", "\t\tb.fails = fails\n")],
    "besideTimeoutFinal": [("follow/boot.go", "\t\tcase try.Err() != nil:\n\t\t\treturn h, false, err\n", "\t\tcase try.Err() != nil:\n\t\t\treturn h, true, err\n")],
    "besideSettledNotStrandable": [("agent/chain/start.go", "no snapshot is taken before the term of this refusal ends, \"+after, \"ledger\", below, \"trusted\", root.Height, \"failed\", fails, \"err\", err)\n\t\treturn Beside{Stranding: true, Fails: fails}, nil\n", "no snapshot is taken before the term of this refusal ends, \"+after, \"ledger\", below, \"trusted\", root.Height, \"failed\", fails, \"err\", err)\n\t\treturn Beside{Fails: fails}, nil\n")],
    'besideTriedNotStrandable': [('agent/chain/start.go', 'root.Height, "failed", fails)\n\t\treturn Beside{Stranding: true, Fails: fails}, nil\n\t}\n', 'root.Height, "failed", fails)\n\t\treturn Beside{Fails: fails}, nil\n\t}\n')],
    "firstStartCountsBesideRecord": [("follow/boot.go", "\treturn len(raw) == 0 || strings.HasSuffix(string(raw), \":true\\n\")\n", "\treturn len(raw) >= 0\n")],
    "wipeKeepsTriedTemp": [("agent/mobile/root.go", "strandedFile, ledgerDir + \".refused\", ledgerDir + \".tried\"}", "strandedFile, ledgerDir + \".refused\"}")],
    "besideOtherErrNotStrandable": [("agent/chain/start.go", "\"failed\", fails, \"err\", err)\n\treturn Beside{Stranding: true, Fails: fails}, nil\n", "\"failed\", fails, \"err\", err)\n\treturn Beside{Stranding: errors.Is(err, follow.ErrBusy), Fails: fails}, nil\n")],
    "firstStartBesideCrashIgnored": [("follow/boot.go", "\treturn len(raw) == 0 || strings.HasSuffix(string(raw), \":true\\n\")\n", "\treturn len(raw) == 0\n")],
    "noWayBack": [("agent/chain/chain.go", "\tif err := c.checkStranded(); err != nil {\n", "\tif err := c.checkStranded(); false && err != nil {\n")],
    "strandedNoPause": [("agent/chain/chain.go", "\t\tc.stopAt = now.Add(d)\n", "\t\tc.stopAt = now\n")],
    "strandedRedraws": [("agent/chain/chain.go", "\tif c.stopAt.IsZero() {\n", "\tif true {\n")],
    "strandedBlocks": [("agent/chain/chain.go", "\t\tc.stopAt = now.Add(d)\n", "\t\ttime.Sleep(d)\n\t\tc.stopAt = now.Add(d)\n")],
    "strandedNotCleared": [("agent/chain/chain.go", "\t\tc.stopAt = time.Time{}\n\t\tc.stopsAt.Store(0)\n", "\t\tc.stopsAt.Store(0)\n")],
    "strandedWaitsInStep": [("agent/chain/chain.go", "\tif err := c.checkStranded(); err != nil {\n\t\treturn false, err\n\t}\n", "\tif c.strandable && c.evidence() {\n\t\tselect {\n\t\tcase <-ctx.Done():\n\t\t\treturn false, ctx.Err()\n\t\tcase <-time.After(c.strandedPause):\n\t\t\treturn false, follow.ErrStranded\n\t\t}\n\t}\n")],
    "besideAsksAbsentAgain": [("follow/boot.go", "\t\tif b.spent[i] != replyAgain {\n\t\t\tcontinue\n", "\t\tif false {\n\t\t\tcontinue\n")],
    "replaceSwapUnmarked": [("ledger/ledger.go", "\t\t\treturn errors.Join(ErrSwap, err, back)\n", "\t\t\treturn errors.Join(err, back)\n")],
    "restoreKeepsOld": [("ledger/ledger.go", "\t\treturn false, os.RemoveAll(old)\n", "\t\treturn false, nil\n")],
}
MUTANTS.update(BESIDE_MUTANTS)
PACKAGES.update({n: "agent/relayd:TestRelayBelowAnIncompatibleChangeOfTheAnchors$" for n in ("besideNever", "besideNoRebind")})
PACKAGES["besideAtTheTrustedBlock"] = "agent/relayd:TestRelayAboveItsLedgerStartsBesideFromASnapshot$"
PACKAGES.update({n: "agent/relayd:TestRelayBelowTheBaseStartsAgainFromASnapshot$" for n in ("besideTwiceInOneStart", "besideKeepsHead", "besideHeadNotRemoved", "besideHeadOnAttempt")})
PACKAGES.update({"besideStoppedContinues": "agent/chain:TestAStoppedStartBelowTheTrustedBlockIsTriedAgain$", "agentNoSettle": "agent/chain:TestAnInterruptedReplacementOfTheLedgerIsSettled$", "phoneNoSettle": "agent/mobile:TestPhoneSettlesAnInterruptedReplacementOfTheLedger$"})
PACKAGES.update({n: "agent/chain:TestAStartBesideByAClockSetBackIsRefusedByThePulse$" for n in ("pinnedWallClock", "snapshotWallIgnored")})
PACKAGES.update({n: "agent/mobile:TestPhoneBelowTheBaseStartsAgainFromASnapshot$" for n in ("phoneBesideNever", "phoneBesideTwiceInOneStart")})
PACKAGES.update({n: "follow:Test(BootBeside|Replace|Settle)$" for n in ("bootBesideRefused", "bootBesideInstalls", "settleKeepsStaging", "replaceRemovesOld", "replaceNoRollback",
                                                                       "replaceKeepsOld", "replaceKeepsStale", "restoreNever", "restoreKeepsOld")})
PACKAGES["replaceSwapUnmarked"] = "ledger:TestReplaceThatCannotPutTheOldLedgerBack$"
PACKAGES["besideNoLedgerKeys"] = "agent/chain:TestBesideTrustsTheAnchorsOfTheLedger$"
PACKAGES["openBesideNoLedgerKeys"] = "agent/chain:TestOpenBesideTrustsTheAnchorsOfTheLedger$"
PACKAGES["phoneBesideNoLedgerKeys"] = "agent/mobile:TestPhoneBesideTrustsTheAnchorsOfTheLedger$"
PACKAGES.update({n: "agent/chain:TestOpenBesideAsksTheAnchorsOfTheLedgersState$" for n in ("besideNoRosterURLs", "besideURLsNoState")})
PACKAGES["phoneBesideNoRosterURLs"] = "agent/mobile:TestPhoneBesideAsksTheAnchorsOfTheLedgersState$"
PACKAGES.update({n: "follow:Test(BootBesideAnotherBlockFromOneSource|BootFirstStartAnotherBlockFromOneSource|BootSilence|BootRoundVerdict)$" for n in ("partialConflictBusy", "partialConflictUnmarked")})
PACKAGES.update({n: "follow:TestBelowBase.*$" for n in ("belowBaseAllSources", "belowBaseLostToSilence")})
PACKAGES.update({n: "agent/chain:TestStrandedStopsAfterAPause$" for n in ("strandedNoPause", "strandedRedraws", "strandedBlocks", "strandedNotCleared")})
PACKAGES["wipeKeepsRefused"] = "agent/mobile:TestResetRemovesTheRecordOfARefusal$"
PACKAGES.update({n: "follow:Test(BesideRoundVerdict|BesideAfterCrashes|BesideStopsAtUnknownRules)$" for n in ("besideFinalNoUpgrade", "besideTriedOtherT", "besideLocalAsksOthers")})
PACKAGES["strandedNoEvidence"] = "agent/chain:Test(ABusyStartBesideKeepsTheLedger|BesideWithAnchorsNoTransportTrustsKeepsRunning)$"
PACKAGES["besideNoConfiguredURLs"] = "agent/chain:TestBesideAsksTheConfiguredAnchorsToo$"
PACKAGES["refusedOnFirstStart"] = "follow:Test(BootFirstStartIgnoresARefusal|ARefusalIsDroppedForAnotherTrustedBlockAndOnAFirstStart)$"
PACKAGES["phoneRootOnFailure"] = "agent/mobile:TestPhoneBesideTrustsTheAnchorsOfTheLedger$"
PACKAGES["unknownSticky"] = "gate:TestUnknownIsForTheLastRound$"
PACKAGES["strandedWaitsInStep"] = "agent/relayd:TestRelayBelowTheBaseStartsAgainFromASnapshot$"
PACKAGES["besideAsksAbsentAgain"] = "follow:TestBesideDoesNotAskAgainAnAnchorWithoutASnapshot$"
PACKAGES.update({n: "follow:Test(Boot|Beside|FirstStart).*" for n in ("besideBeginNotBuilding", "besideNoCrashIncrement", "besideTimeoutFinal", "firstStartCountsBesideRecord")})
PACKAGES["besideSettledNotStrandable"] = "agent/chain:TestBesideFailedVerdict$"
PACKAGES["besideTriedNotStrandable"] = "agent/chain:Test(BesideAfterACrashIsStrandable|BesideFailedVerdict)$"
PACKAGES["wipeKeepsTriedTemp"] = "agent/mobile:TestResetRemovesTheRecordOfAnAttempt$"
PACKAGES["besideOtherErrNotStrandable"] = "agent/chain:Test(BesideFailedVerdict|BesideWithAnUnreadableRecordIsStrandable)$"
PACKAGES["firstStartBesideCrashIgnored"] = "follow:Test(Boot|Beside|FirstStart).*"
PACKAGES["bootTransportUnfit"] = "follow:Test(BootSilence|BootKeepsAskingAnAnchorThatClosesItsConnections|BootRoundVerdict)$"
PACKAGES.update({n: "follow:Test(BootBesideRefusesATrustedBlockOnce|BootSilence|BootRoundVerdict|BesideRefusal.*|ARefusalIsDropped.*)$" for n in ("refusalIgnored", "refusalNotWritten", "refusalKeptForAnotherBlock", "refusalAnyTrustedBlock")})
PACKAGES.update({n: "gate:TestUnknown$" for n in ("wayBackAnyAnswer", "wayBackSignatureVerifiable")})
PACKAGES["wayBackAnyClimbError"] = "agent/chain:TestNoteBelow$"
PACKAGES["wayBackAnyAttempt"] = "agent/chain:TestAStartWhoseSwapCannotPutTheLedgerBackFails$"
PACKAGES["besideBusyNotMarked"] = "agent/chain:Test(BesideFailedVerdict|BesideWithoutASnapshot)$"
PACKAGES.update({n: "follow:Test(BootBeside.*|Replace|Settle)$" for n in ("besideHeadAfterSwap", "besideBeforeErrorIgnored", "bootRoundsOneMore", "bootRecordRefuses", "settleKeepsStranded")})
PACKAGES.update({n: "agent/chain:TestABusyStartBesideKeepsTheLedger$" for n in ("besideRoundsUnbounded", "besideOneRound")})
PACKAGES["bootRoundsIgnored"] = "follow:TestBootBesideRounds$"
PACKAGES.update({n: "agent/relayd:Test(RelayBelowTheBaseStartsAgainFromASnapshot|RelayBelowAnIncompatibleChangeOfTheAnchors)$" for n in ("noWayBack", "wayBackNoUnknownSet", "wayBackNoBelowBase", "wayBackNotFatal")})
PACKAGES["wayBackWhenTrusted"] = "agent/chain:TestStrandedOnlyWhilePending$"
PACKAGES.update({n: "agent/mobile:TestPhoneBelowTheBaseStartsAgainFromASnapshot$" for n in ("phoneRootAfterSwap", "phoneBesideSwapIgnored")})
PACKAGES["besideSwapIgnored"] = "agent/chain:TestAStartWhoseSwapCannotPutTheLedgerBackFails$"
PACKAGES["phoneBesideAtTheTrustedBlock"] = "agent/mobile:Test(PhoneKeepsAChainItFollowed|PhoneStartsFromASnapshot)$"

MUTANTS["phoneRosterUnsubscribed"] = [("agent/mobile/mobile.go", "\tc.server = reach.New(c.serverConfig(r))\n\tc.SetOnRoster(c.rosterChanged)\n", "\tc.server = reach.New(c.serverConfig(r))\n")]
PACKAGES["phoneRosterUnsubscribed"] = "agent/mobile:TestPhoneFollowsTheAnchorSet"

MUTANTS["cmdWallClockTLS"] = [("cmd/writ-relay/main.go", "\t\"syscall\"\n", "\t\"syscall\"\n\t\"time\"\n\n\t\"github.com/crn4/writ/anchortls\"\n"), ("cmd/writ-relay/main.go", "\terrUsage   = errors.New(\"usage:\\n\" + usage)\n", "\terrUsage   = errors.New(\"usage:\\n\" + usage)\n\t_          = anchortls.Client(nil, nil, time.Now)\n")]
PACKAGES["cmdWallClockTLS"] = "internal/layers:TestNodesCheckAnchorsOnTheGatesClock"

MUTANTS["relayLinksPlan"] = [("cmd/writ-relay/main.go", "\t\"github.com/crn4/writ/agent/relayd\"\n", "\t\"github.com/crn4/writ/agent/relayd\"\n\t_ \"github.com/crn4/writ/agent/nodeplan\"\n")]
PACKAGES["relayLinksPlan"] = "internal/layers:TestRelayLinksNoNodePlan"
LARGEST_MUTANTS = {
    "largestShortLabels": [("internal/opgen/largest.go", "\treturn s + strings.Repeat(\"a\", codec.MaxLabelSize-len(s))", "\treturn s + strings.Repeat(\"a\", codec.MaxLabelSize-1-len(s))")],
    "largestShortList": [("internal/opgen/largest.go", "\titems := make([]op.Path, lim.MaxList)", "\titems := make([]op.Path, lim.MaxList-1)")],
    "largestNoTag": [("internal/opgen/largest.go", "\t\tenvelope(\"tag\", op.KindAssert, ", "\t\tenvelope(\"tag\", op.KindRetire, ")],
}
MUTANTS.update(LARGEST_MUTANTS)
PACKAGES.update({n: "internal/opgen:TestLargestOperations$" for n in LARGEST_MUTANTS})

MUTANTS["loaderRootTwice"] = [("state/restore.go", " || slices.Contains(c.RootKeys[:i], k) {", " || false && slices.Contains(c.RootKeys[:i], k) {")]
MUTANTS["loaderRootMinority"] = [("state/restore.go", "t > uint64(n) || !RootThreshold(uint8(t), int(n)) {", "t > uint64(n) {")]
MUTANTS["genesisRootMinority"] = [("state/genesis.go", "!RootThreshold(g.Threshold, n) || ", "")]
MUTANTS["rootThresholdHalf"] = [("state/genesis.go", "return int(threshold)*2 > keys", "return int(threshold)*2 >= keys")]
PACKAGES.update({name: "state:TestLoaderRefusesARootSetGenesisWouldRefuse|TestRootThreshold" for name in ("loaderRootTwice", "loaderRootMinority", "genesisRootMinority", "rootThresholdHalf")})
MUTANTS["loaderDeadRoot"] = [("state/restore.go", " || s.keys[k].Dead || slices.Contains(", " || slices.Contains(")]
PACKAGES["loaderDeadRoot"] = "state:TestLoaderRefusesARootSetGenesisWouldRefuse"
MUTANTS["primeRootIndexZero"] = [("fold/replay.go", "add(s.Key(roots[r.Index]).Alg, s.Key(roots[r.Index]).Raw(), msg, r.Sig)", "add(s.Key(roots[0]).Alg, s.Key(roots[0]).Raw(), msg, r.Sig)")]
MUTANTS["primeSkipsNext"] = [("fold/replay.go", "\t\t\tnext++\n", "")]
MUTANTS["primeNoTransfer"] = [("fold/replay.go", "\t\t\t\tadd(s.Key(key).Alg, s.Key(key).Raw(), msg, sigs[next])\n", "\t\t\t\t_ = key\n")]
PACKAGES.update({name: "fold:TestPrime.*" for name in ("primeRootIndexZero", "primeSkipsNext", "primeNoTransfer")})
MUTANTS["nodesReuseAnyKey"] = [("nodes/nodes.go", "if n, ok := d.Lookup(id); ok && SameKey(&n.Key, alg, raw) {", "if n, ok := d.Lookup(id); ok {")]
MUTANTS["poolsReuseAnyKey"] = [("nodes/nodes.go", "if p, ok := d.Pool(id); ok && SameKey(&p.Key, alg, raw) {", "if p, ok := d.Pool(id); ok {")]
MUTANTS["sameKeyAnyAlg"] = [("nodes/nodes.go", "return k.Alg() == alg && bytes.Equal(", "return bytes.Equal(")]
MUTANTS["lookupOffByOne"] = [("nodes/nodes.go", "return bytes.Compare(d.ids[i].ID[:], id[:]) >= 0 }", "return bytes.Compare(d.ids[i].ID[:], id[:]) > 0 }")]
MUTANTS["poolLookupOffByOne"] = [("nodes/nodes.go", "return bytes.Compare(d.pools[i].ID[:], id[:]) >= 0 }", "return bytes.Compare(d.pools[i].ID[:], id[:]) > 0 }")]
MUTANTS["signersReuseAnyKey"] = [("anchor/mailbox.go", "ok && nodes.SameKey(&old[j].key, k.Alg, k.Raw()) {", "ok && (true || nodes.SameKey(&old[j].key, k.Alg, k.Raw())) {")]
PACKAGES.update({name: "nodes" for name in ("nodesReuseAnyKey", "poolsReuseAnyKey", "sameKeyAnyAlg")})
PACKAGES.update({name: "nodes" for name in ("lookupOffByOne", "poolLookupOffByOne")})
PACKAGES["signersReuseAnyKey"] = "anchor:TestSignersReuse.*"
MUTANTS["nodesNeverReuse"] = [("nodes/nodes.go", "\tif d != nil {\n\t\tif n, ok := d.Lookup(id);", "\tif false && d != nil {\n\t\tif n, ok := d.Lookup(id);")]
MUTANTS["signersNeverReuse"] = [("anchor/mailbox.go", "if j, ok := searchSigner(old, &k.ID); ok && nodes.SameKey(", "if j, ok := searchSigner(old, &k.ID); false && ok && nodes.SameKey(")]
PACKAGES["nodesNeverReuse"] = "nodes"
MUTANTS["parseNoLengthCheck"] = [("nodes/nodes.go", "\tif len(raw) > len(b) {\n\t\treturn sig.PublicKey{}, false\n\t}\n", "")]
MUTANTS["signerSearchOffByOne"] = [("anchor/mailbox.go", "return compareIDs(&list[i].id, id) >= 0 })", "return compareIDs(&list[i].id, id) > 0 })")]
PACKAGES["parseNoLengthCheck"] = "nodes"
PACKAGES["signerSearchOffByOne"] = "anchor:TestSignersReuse.*|TestMailbox.*"
PACKAGES["signersNeverReuse"] = "anchor:TestSignersReuse.*"

PUBLISH_MUTANTS = {
    "publishOwnTunnel": [("cli/gateway/gateway.go", "if !vpnName(r.Ifc) || r.Ifc == own || r.Prefix.Bits() == 0 {", "if !vpnName(r.Ifc) || r.Prefix.Bits() == 0 {")],
    "publishAnyInterface": [("cli/gateway/gateway.go", "if !vpnName(r.Ifc) || r.Ifc == own || r.Prefix.Bits() == 0 {", "if r.Ifc == own || r.Prefix.Bits() == 0 {")],
    "publishAnyUtunNumber": [("cli/gateway/gateway.go", "\t_, err := strconv.ParseUint(n, 10, 16)\n\treturn err == nil", "\treturn true")],
    "publishUnroutable": [("cli/gateway/gateway.go", " || holdsReserved(r.Prefix) {", " {")],
    "publishReservedWithinOnly": [("cli/gateway/gateway.go", "\t\tif p.Overlaps(q) {", "\t\tif q.Bits() <= p.Bits() && q.Contains(p.Addr()) {")],
    "publishNoAbsorb": [("cli/gateway/gateway.go", "return o.Prefix != r.Prefix && o.Prefix.Bits() <= r.Prefix.Bits() && o.Prefix.Contains(r.Prefix.Addr()) ||", "return false ||")],
    "publishTwinHighestName": [("cli/gateway/gateway.go", "o.Prefix == r.Prefix && o.Ifc < r.Ifc", "o.Prefix == r.Prefix && o.Ifc > r.Ifc")],
    "publishNoCompact": [("cli/gateway/gateway.go", "\tp.Routes = slices.CompactFunc(p.Routes, func(a, b VPNRoute) bool { return a.Prefix == b.Prefix })\n", "")],
    "publishUnsorted": [("cli/gateway/gateway.go", "\tslices.SortFunc(p.Routes, func(a, b VPNRoute) int { return a.Prefix.Addr().Compare(b.Prefix.Addr()) })\n", "")],
    "publishAnyPort": [("cli/gateway/gateway.go", "if r.Port != 53 || r.Domain", "if r.Domain")],
    "publishScopedAnyInterface": [("cli/gateway/gateway.go", "(r.Ifc == \"\" || r.Ifc == own || !vpnName(r.Ifc))", "(r.Ifc == \"\" || r.Ifc == own)")],
    "publishScopedOwnTunnel": [("cli/gateway/gateway.go", "(r.Ifc == \"\" || r.Ifc == own || !vpnName(r.Ifc))", "(r.Ifc == \"\" || !vpnName(r.Ifc))")],
    "publishScopedAll": [("cli/gateway/gateway.go", "r.Domain != \"\" && (r.Ifc", "false && (r.Ifc")],
    "publishDNSAnyPath": [("cli/gateway/gateway.go", " || !throughOffered(routes, p.Routes, a) {", " {")],
    "publishDNSFirstRoute": [("cli/gateway/gateway.go", "\t\tcase r.Prefix.Bits() > best:", "\t\tcase best < 0:")],
    "publishDNSOutsideOffered": [("cli/gateway/gateway.go", "\treturn ok && found && ifc == route\n", "\treturn ok && (!found || ifc == route)\n")],
    "publishDNSAmbiguous": [("cli/gateway/gateway.go", "\t\tcase r.Prefix.Bits() == best && r.Ifc != ifc:\n\t\t\tok = false\n", "")],
    "publishDNSOverMax": [("cli/gateway/gateway.go", " || len(p.DNS) == op.MaxDNS || ", " || ")],
    "publishDNSTwice": [("cli/gateway/gateway.go", "if slices.Contains(p.DNS, a) || slices.Contains(p.Dropped, a) {", "if slices.Contains(p.Dropped, a) {")],
    "publishDroppedTwice": [("cli/gateway/gateway.go", "if slices.Contains(p.DNS, a) || slices.Contains(p.Dropped, a) {", "if slices.Contains(p.DNS, a) {")],
    "publishDroppedLoopback": [("cli/gateway/gateway.go", "\tp.Dropped = slices.DeleteFunc(p.Dropped, func(a netip.Addr) bool { return a.IsLoopback() })\n", "")],
    "netstatCloned": [("cli/gateway/gateway.go", "strings.ContainsAny(flags, \"WLm\")", "strings.ContainsAny(flags, \"Lm\")")],
    "netstatLinkLayer": [("cli/gateway/gateway.go", "strings.ContainsAny(flags, \"WLm\")", "strings.ContainsAny(flags, \"Wm\")")],
    "netstatMulticast": [("cli/gateway/gateway.go", "strings.ContainsAny(flags, \"WLm\")", "strings.ContainsAny(flags, \"WL\")")],
    "netstatHostIgnored": [("cli/gateway/gateway.go", "netstatPrefix(f[0], strings.Contains(flags, \"H\"))", "netstatPrefix(f[0], false)")],
    "netstatUnmasked": [("cli/gateway/gateway.go", "\treturn p, p.Masked() == p\n", "\treturn p, true\n")],
    "netstatBeforeHeader": [("cli/gateway/gateway.go", "if !header || len(f) < 4 {", "if header && false || len(f) < 4 {")],
    "scutilMapped": [("cli/gateway/gateway.go", "cur.Servers = append(cur.Servers, a.Unmap())", "cur.Servers = append(cur.Servers, a)")],
    "scutilPortIgnored": [("cli/gateway/gateway.go", "\t\t\tcur.Port, _ = strconv.Atoi(value)\n", "")],
    "scutilInterfaceIgnored": [("cli/gateway/gateway.go", "\t\t\t\tcur.Ifc = value[open+1 : close]\n", "\t\t\t\t_ = value[open+1 : close]\n")],
    "scutilDomainIgnored": [("cli/gateway/gateway.go", "\t\t\tcur.Domain = value\n", "")],
    "scutilBlankInside": [("cli/gateway/gateway.go", "\t\tif cur == nil || t == \"\" {\n\t\t\tcur = nil\n", "\t\tif cur == nil {\n")],
    "publishIfconfigKeepsInterface": [("cli/gateway/gateway.go", "\t\t\tcur = \"\"\n\t\t\tif ok && ", "\t\t\tif ok && ")],
    "ifconfigNameWithSpace": [("cli/gateway/gateway.go", "if ok && !strings.ContainsAny(name, \" \\t\") {", "if ok {")],
}
MUTANTS.update(PUBLISH_MUTANTS)
MUTANTS["genesisMarshalNoAppVersion"] = [("genesis/genesis.go", "\tb, err := json.MarshalIndent(g, \"\", \"  \")", "\tc := *g\n\tc.AppVersion = 0\n\tb, err := json.MarshalIndent(&c, \"\", \"  \")")]
PACKAGES["genesisMarshalNoAppVersion"] = "./genesis/"
PACKAGES.update({name: "cli/gateway" for name in PUBLISH_MUTANTS})
MUTANTS["nodesBranchNeverReuse"] = [("nodes/nodes.go", "if n, ok := d.Lookup(id); ok && SameKey(&n.Key, alg, raw) {", "if n, ok := d.Lookup(id); false && ok && SameKey(&n.Key, alg, raw) {")]
MUTANTS["anchorDirectoryForgets"] = [("anchor/endpoints.go", "\t\tkeys, known = old.signers, old.Directory\n", "\t\tkeys, known = nil, nil\n")]
PACKAGES["nodesBranchNeverReuse"] = "fold:TestNodesRebuildTakesParsedKeys"
PACKAGES["anchorDirectoryForgets"] = "anchor:TestSignersReuse.*"
MUTANTS["memberExitsEarly"] = [("agent/member/worker.go", "\treturn uint64(max(w.cfg.Now().Unix(), 0)) >= na ||", "\treturn uint64(max(w.cfg.Now().Unix(), 0))+1 >= na ||")]
PACKAGES["memberExitsEarly"] = "agent/member:TestWorkerStopsAtNotAfter"
MUTANTS["anchorParentAnyReaper"] = [("cmd/writ-anchor/parent.go", "\t\tfor ; now == pid; now = ppid() {", "\t\tfor ; now != 1; now = ppid() {")]
PACKAGES["anchorParentAnyReaper"] = "cmd/writ-anchor:TestWatchParent"
MUTANTS["ledgerGenesisInPlace"] = [("ledger/ledger.go", "\treturn replaceFile(filepath.Join(dir, GenesisFile), b, true)\n}", "\treturn writeNew(filepath.Join(dir, GenesisFile), b)\n}")]
PACKAGES["ledgerGenesisInPlace"] = "ledger:TestInitWritesNoPartialGenesis"
MUTANTS["relayNoDirLock"] = [("cmd/writ-relay/main.go", "\tunlock, err := osfile.Lock(filepath.Join(dir, lockFile))\n", "\tunlock, err := func() {}, error(nil)\n\t_ = filepath.Join\n")]
PACKAGES["relayNoDirLock"] = "cmd/writ-relay:TestSecondRelayRefused"
MUTANTS["dnsdLoopIgnoresStale"] = [("agent/dnsd/forward.go", "\t\tif ctx.Err() != nil || !current() {\n", "\t\tif ctx.Err() != nil {\n")]
PACKAGES["dnsdLoopIgnoresStale"] = "agent/dnsd:TestStaleStopsTheResolverLoop"
MUTANTS["gateFailureNeverLate"] = [("gate/gate.go", "\t\tif g.failedLate(clock) {\n", "\t\tif false && g.failedLate(clock) {\n")]
PACKAGES["gateFailureNeverLate"] = "gate:TestFailureAfterASleep.*"
MUTANTS["lateFailureLoggedLate"] = [("gate/gate.go", "miss{class: classNoAnswer, err: fmt.Errorf(\"%w: %w\", errLateFailure, err)}", "miss{class: classLate, err: fmt.Errorf(\"%w: %w\", errLateFailure, err)}")]
PACKAGES["lateFailureLoggedLate"] = "gate:TestFailureAfterASleep.*"
MUTANTS["gateAskedUnsent"] = [("gate/outcome.go", "\tif !m.unsent {\n\t\to.asked++\n", "\tif true {\n\t\to.asked++\n")]
PACKAGES["gateAskedUnsent"] = "gate:TestUnsentRequestIsNotAsked"
MUTANTS["followAheadAsSource"] = [("follow/follow.go", "\t\t\treturn ErrAhead\n", "\t\t\treturn ErrSource\n")]
PACKAGES["followAheadAsSource"] = "follow:TestHeadWithinTheDrift"
MUTANTS["rootAheadAsSource"] = [("follow/root.go", "\t\treturn ErrAhead\n", "\t\treturn ErrSource\n")]
PACKAGES["rootAheadAsSource"] = "follow:TestRoot"
MUTANTS["followAheadBeforeSignatures"] = [("follow/follow.go", "\thash, err := block.VerifySigned(f.chainID, h, c, vals)\n", "\tif err := f.ahead(h.Time); err != nil {\n\t\treturn err\n\t}\n\thash, err := block.VerifySigned(f.chainID, h, c, vals)\n")]
PACKAGES["followAheadBeforeSignatures"] = "follow:TestHeadWithinTheDrift"
MUTANTS["rootAheadBeforeSignatures"] = [("follow/root.go", "\tif _, err := block.VerifySigned(chainID, h, c, vals); err != nil {\n", "\tif h.Time.After(timeOf(now.Add(drift))) {\n\t\treturn ErrAhead\n\t}\n\tif _, err := block.VerifySigned(chainID, h, c, vals); err != nil {\n")]
PACKAGES["rootAheadBeforeSignatures"] = "follow:TestRoot"
MUTANTS["pinnedAheadBeforeSignatures"] = [("follow/pinned.go", "\tif !f.signed(l, d) {\n", "\tif err := f.ahead(h.Time); err != nil {\n\t\treturn nil, err\n\t}\n\tif !f.signed(l, d) {\n")]
PACKAGES["pinnedAheadBeforeSignatures"] = "follow:TestPinnedHeadsWithinTheDrift"
MUTANTS["ledgerGenesisFirst"] = [("ledger/ledger.go", "\tif err := writeNew(filepath.Join(dir, BlocksFile), nil); err != nil {\n\t\treturn err\n\t}\n\treturn replaceFile(filepath.Join(dir, GenesisFile), b, true)\n}", "\tif err := replaceFile(filepath.Join(dir, GenesisFile), b, true); err != nil {\n\t\treturn err\n\t}\n\treturn writeNew(filepath.Join(dir, BlocksFile), nil)\n}")]
PACKAGES["ledgerGenesisFirst"] = "ledger:TestInitWritesNoPartialGenesis"
MUTANTS["relayUnlocksEarly"] = [("cmd/writ-relay/main.go", "\tdefer unlock()\n", "\tunlock()\n")]
PACKAGES["relayUnlocksEarly"] = "cmd/writ-relay:TestRelayHoldsTheLockWhileRunning"
MUTANTS["dnsdLateReplyAfterStale"] = [("agent/dnsd/forward.go", "\t\tif dns.Unsafe(reply, u.inside) || !current() {\n", "\t\tif dns.Unsafe(reply, u.inside) {\n")]
PACKAGES["dnsdLateReplyAfterStale"] = "agent/dnsd:TestStaleDropsALateReply"
MUTANTS["resumeAnySource"] = [("snapstart/snapstart.go", "\tif p.Source == source && p.Size > 0 {", "\tif p.Size > 0 {")]
PACKAGES["resumeAnySource"] = "follow:TestResumeStartsOverForAnotherSource$"
MUTANTS["resumeForgets"] = [("follow/boot.go", "\tfile, h, err := snapstart.Resume(", "\tb.part = snapstart.Partial{}\n\tfile, h, err := snapstart.Resume(")]
PACKAGES["resumeForgets"] = "follow:TestBootResumes$"
MUTANTS["pieceIdleFlat"] = [("snapstart/blocks.go", "\t\tp.idle.Reset(p.timeout)\n", "")]
PACKAGES["pieceIdleFlat"] = "follow:TestHTTPPieceIdle$"
MUTANTS["pieceNoPrefix"] = [("snapstart/blocks.go", "\t\t\tp.Data = p.Data[:got]\n", "\t\t\tp.Data = nil\n")]
PACKAGES["pieceNoPrefix"] = "follow:TestHTTPPieceIdle$"
MUTANTS["pieceNoLengthCap"] = [("snapstart/blocks.go", "\tif res.ContentLength > b.max {\n", "\tif false {\n")]
PACKAGES["pieceNoLengthCap"] = "follow:TestHTTPPieceIdle$"
MUTANTS["pieceLengthMismatch"] = [("snapstart/blocks.go", "\tif err != nil || int64(at)+int64(n) != res.ContentLength {\n", "\tif err != nil {\n")]
PACKAGES["pieceLengthMismatch"] = "follow:TestHTTPPiece$"
MUTANTS["bootNoSourceBudget"] = [("follow/boot.go", "\t\tcase v <= replyQuiet && b.over(i):\n", "\t\tcase false:\n")]
PACKAGES["bootNoSourceBudget"] = "follow:TestBootTrickleIsBounded$"
MUTANTS["firstStartHoldIgnored"] = [("follow/boot.go", "\tcase !b.Beside && !busy && spent > 0 && (last || time.Since(start) >= b.hold()):\n", "\tcase !b.Beside && !busy && spent > 0 && (last || true):\n")]
PACKAGES["firstStartHoldIgnored"] = "follow:TestBootFirstStartAnotherBlockFromOneSource$"
MUTANTS["firstStartNeverEnds"] = [("follow/boot.go", "\tcase !b.Beside && !busy && spent > 0 && (last || time.Since(start) >= b.hold()):\n", "\tcase false && last:\n")]
PACKAGES["firstStartNeverEnds"] = "follow:TestBootRoundVerdict$"
MUTANTS["firstStartEndsWhileBusy"] = [("follow/boot.go", "\tcase !b.Beside && !busy && spent > 0 && (last || time.Since(start) >= b.hold()):\n", "\tcase !b.Beside && spent > 0 && (last || time.Since(start) >= b.hold()):\n")]
PACKAGES["firstStartEndsWhileBusy"] = "follow:TestBootRoundVerdict$"
MUTANTS["verdictAfterTheRound"] = [("follow/boot.go", "\t\tcase try.Err() != nil:\n\t\t\treturn h, false, err\n", "\t\tcase try.Err() != nil && v <= replyQuiet:\n\t\t\treturn h, false, err\n")]
PACKAGES["verdictAfterTheRound"] = "follow:TestBootNoVerdictAfterTheRound$"
MUTANTS["verdictAnotherRootAfterPending"] = [("follow/boot.go", "\tcase errors.Is(err, ErrAnotherRoot):\n", "\tcase errors.Is(err, ErrPending):\n\t\treturn replyAgain\n\tcase errors.Is(err, ErrAnotherRoot):\n")]
PACKAGES["verdictAnotherRootAfterPending"] = "follow:TestBootVerdict$"
MUTANTS["verdictFatalNotStop"] = [("follow/boot.go", "\tcase Fatal(err), errors.Is(err, ErrAhead):", "\tcase errors.Is(err, ErrAhead):")]
PACKAGES["verdictFatalNotStop"] = "follow:TestBootVerdict$"
MUTANTS["statusAfterOpen"] = [("cmd/writ-agent/serve.go", "\tgo serveStatus(srv, log)\n\ta, err := open(starting.Waiting)\n", "\ta, err := open(starting.Waiting)\n\tgo serveStatus(srv, log)\n")]
PACKAGES["statusAfterOpen"] = "cmd/writ-agent:TestStatusAnswersWhileOpening$"
MUTANTS["statusOpenFailKeepsSocket"] = [("cmd/writ-agent/serve.go", "\tif err != nil {\n\t\tsrv.Close()\n\t\treturn nil, err\n", "\tif err != nil {\n\t\treturn nil, err\n")]
PACKAGES["statusOpenFailKeepsSocket"] = "cmd/writ-agent:TestStatusOpenFails$"
MUTANTS["statusSetKeepsCache"] = [("agent/statusd/statusd.go", "\ts.src, s.last = src, nil\n", "\ts.src = src\n")]
PACKAGES["statusSetKeepsCache"] = "agent/statusd:TestStartingThenSet$"
MUTANTS["statusNoFallback"] = [("cmd/writ-agent/main.go", "\tcase statusd.CodeSnapshot:\n", "\tcase \"\":\n")]
PACKAGES["statusNoFallback"] = "cmd/writ-agent:TestStatusAnswersWhileOpening$"
PACKAGES["bootPieceOverrun"] = "follow:TestBootRefusesAPieceBeyondTheSize$"
PACKAGES["bootUnusableRetried"] = "follow:TestBootRoundVerdict$"
PACKAGES.update({n: "follow:Test(BootVerdict|BootRoundVerdict|BesideRoundVerdict)$" for n in ("unfitNoErrTooLong", "unfitNoErrCheck")})
MUTANTS["ownerNotFirst"] = [("follow/boot.go", "\tif at > 0 {\n", "\tif false {\n")]
PACKAGES["ownerNotFirst"] = "follow:TestBootAsksTheOwnerFirst$"
MUTANTS["blameLastSource"] = [("follow/boot.go", "\tcase spent == len(b.spent):\n\t\treturn h, true, b.blame\n", "\tcase spent == len(b.spent):\n\t\treturn h, true, err\n")]
PACKAGES["blameLastSource"] = "follow:TestBootReportsTheFaultySource$"
MUTANTS["blameAbsentOverFault"] = [("follow/boot.go", "\t\t\tif v == replyFault || b.blame == nil {\n", "\t\t\tif true {\n")]
PACKAGES["blameAbsentOverFault"] = "follow:TestBootReportsTheFaultySource$"
MUTANTS["waitingNotStarted"] = [("agent/chain/start.go", "\ts.wait(true, nil)\n\tdefer s.wait(false, nil)\n", "\tdefer s.wait(false, nil)\n")]
PACKAGES["waitingNotStarted"] = "agent/chain:TestOpenReportsTheSnapshotWait$"
MUTANTS["waitingNoRounds"] = [("agent/chain/start.go", "\t\t\ts.wait(true, err)\n", "")]
PACKAGES["waitingNoRounds"] = "agent/chain:TestOpenReportsTheSnapshotWait$"
MUTANTS["waitingNeverEnds"] = [("agent/chain/start.go", "\tdefer s.wait(false, nil)\n", "")]
PACKAGES["waitingNeverEnds"] = "agent/chain:TestOpenReportsTheSnapshotWait$"
MUTANTS["lastRoundIgnored"] = [("follow/boot.go", "\tcase !b.Beside && !busy && spent > 0 && (last || time.Since(start) >= b.hold()):\n", "\tcase !b.Beside && !busy && spent > 0 && (last && false || time.Since(start) >= b.hold()):\n")]
PACKAGES["lastRoundIgnored"] = "follow:TestBootOneRoundVerdict$"
MUTANTS["budgetWholeAttempt"] = [("follow/boot.go", "\t\treturn all / 2\n", "\t\treturn all\n")]
PACKAGES["budgetWholeAttempt"] = "follow:TestBootBesideTricklingOwner$"
MUTANTS["budgetCountsSilence"] = [("follow/boot.go", "\t\tif held = held || got; held {\n", "\t\tif held = true; held {\n")]
PACKAGES["budgetCountsSilence"] = "follow:TestBootWaitsForSilentAnchors$"
MUTANTS["noContinuation"] = [("follow/boot.go", "\t\tif err == nil || !b.resuming(i) ||", "\t\tif true || !b.resuming(i) ||")]
PACKAGES["noContinuation"] = "follow:TestBootTwoAnchorsThatCutTheirAnswers$"
MUTANTS["continueAfterGone"] = [("follow/boot.go", " > replyQuiet || errors.Is(err, ErrSnapshotGone) {\n\t\t\treturn h, err", " > replyQuiet {\n\t\t\treturn h, err")]
PACKAGES["continueAfterGone"] = "follow:TestBootGoneDropsThePartial$"
MUTANTS["partialKeptAfterTurn"] = [("follow/boot.go", "\t\tb.part = snapstart.Partial{}\n\t\tif v > replyQuiet {", "\t\tif v > replyQuiet {")]
PACKAGES["partialKeptAfterTurn"] = "follow:Test(BootDropsThePartialOfAFaultySource|BootGoneDropsThePartial)$"
MUTANTS["partialDroppedAtTheDeadline"] = [("follow/boot.go", "\t\tcase try.Err() != nil:\n\t\t\treturn h, false, err\n", "\t\tcase try.Err() != nil:\n\t\t\tb.part = snapstart.Partial{}\n\t\t\treturn h, false, err\n")]
PACKAGES["partialDroppedAtTheDeadline"] = "follow:TestBootAsksTheOwnerFirst$"
MUTANTS["fileLostAtTheDeadline"] = [("follow/boot.go", "\t\tif ctx.Err() != nil && kind(err, b.Beside) <= replyQuiet {\n", "\t\tif false {\n")]
PACKAGES["fileLostAtTheDeadline"] = "follow:TestBootKeepsTheFileWhenTheRoundCutsItsCheck$"
MUTANTS["faultyFileKeptAtTheDeadline"] = [("follow/boot.go", "\t\tif ctx.Err() != nil && kind(err, b.Beside) <= replyQuiet {\n", "\t\tif ctx.Err() != nil {\n")]
PACKAGES["faultyFileKeptAtTheDeadline"] = "follow:TestBootDropsAFileThatFailsItsCheckAtTheDeadline$"
MUTANTS["fileKeptBeforeTheDeadline"] = [("follow/boot.go", "\t\tif ctx.Err() != nil && kind(err, b.Beside) <= replyQuiet {\n", "\t\tif kind(err, b.Beside) <= replyQuiet {\n")]
PACKAGES["fileKeptBeforeTheDeadline"] = "follow:TestBootQuietCheckFailureDropsTheFile$"
MUTANTS["completePartialKept"] = [("snapstart/snapstart.go", "\t\t\tfile, h := p.Data, p.Height\n\t\t\t*p = Partial{}\n", "\t\t\tfile, h := p.Data, p.Height\n")]
PACKAGES["completePartialKept"] = "follow:TestBootDropsAFileThatFailsItsCheckAtTheDeadline$"
MUTANTS["completePartialAskedAgain"] = [("snapstart/snapstart.go", "\t\tif p.Size > 0 && off == p.Size {\n", "\t\tif false {\n"), ("snapstart/snapstart.go", "\t\tif err != nil {\n\t\t\treturn nil, 0, err\n\t\t}\n\t}\n}\n", "\t\tif err != nil {\n\t\t\treturn nil, 0, err\n\t\t}\n\t\tif off == p.Size {\n\t\t\tfile, h := p.Data, p.Height\n\t\t\t*p = Partial{}\n\t\t\treturn file, h, nil\n\t\t}\n\t}\n}\n")]
PACKAGES["completePartialAskedAgain"] = "follow:TestBootKeepsTheFileWhenTheRoundCutsItsCheck$"
MUTANTS["checkUnderTheRound"] = [("follow/boot.go", "\th, err = b.build(limited, ", "\th, err = b.build(ctx, ")]
PACKAGES["checkUnderTheRound"] = "follow:TestBootBudgetBoundsTheCheck$"
MUTANTS["noMissTolerated"] = [("follow/boot.go", " || misses > maxMisses || ", " || misses > 0 || ")]
PACKAGES["noMissTolerated"] = "follow:TestBootTurns$"
MUTANTS["missesUnbounded"] = [("follow/boot.go", " || misses > maxMisses || ", " || ")]
PACKAGES["missesUnbounded"] = "follow:TestBootTurnEndsAfterMisses$"
MUTANTS["halfBudgetInOneRound"] = [("follow/boot.go", "\tif b.Pause > 0 && b.unspent() > 1 {\n", "\tif b.unspent() > 1 {\n")]
PACKAGES["halfBudgetInOneRound"] = "follow:TestBootTurns$"
MUTANTS["pausesNotCounted"] = [("follow/boot.go", "\t\tif held = held || got; held {\n", "\t\tif held = held || got; got {\n")]
PACKAGES["pausesNotCounted"] = "follow:TestBootStingyOwnerIsBounded$"
MUTANTS["budgetNotInTheCall"] = [("follow/boot.go", "\tif budget := b.budget(); budget > 0 {\n", "\tif budget := b.budget(); false && budget > 0 {\n")]
PACKAGES["budgetNotInTheCall"] = "follow:TestBootBesideTricklingOwner$"
MUTANTS["pieceNoLengthPathCap"] = [("snapstart/blocks.go", "\t\tif int64(len(raw)) > b.max {\n", "\t\tif false {\n")]
PACKAGES["pieceNoLengthPathCap"] = "follow:TestHTTPPieceWithoutLength$"
MUTANTS["statusMultiLine"] = [("agent/statusd/statusd.go", "strings.Cut(err.Error(), \"\\n\")", "strings.Cut(err.Error(), \"\\x00\")")]
PACKAGES["statusMultiLine"] = "agent/statusd:TestStartingThenSet$"
MUTANTS["statusNoFallbackInCommand"] = [("cmd/writ-agent/main.go", "\tif errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {\n\t\tif line, ok := startingLine", "\tif false && errors.Is(err, syscall.ECONNREFUSED) {\n\t\tif line, ok := startingLine")]
PACKAGES["statusNoFallbackInCommand"] = "cmd/writ-agent:TestStatusCommandWhileStarting$"
MUTANTS["statusClosedAfterTeardown"] = [("cmd/writ-agent/serve.go", "\tstop := context.AfterFunc(ctx, func() { s.status.Close() })\n\tdefer stop()\n", "")]
PACKAGES["statusClosedAfterTeardown"] = "cmd/writ-agent:TestStatusAnswersWhileOpening$"
MUTANTS["noPauseBetweenCuts"] = [("follow/boot.go", "\t\tif sleep(try, b.between(misses)) != nil {\n", "\t\tif false {\n")]
PACKAGES["noPauseBetweenCuts"] = "follow:TestBootPausesBetweenCuts$"
MUTANTS["halveWithSpentAnchors"] = [("follow/boot.go", "b.unspent() > 1 {", "len(b.Sources) > 1 {")]
PACKAGES["halveWithSpentAnchors"] = "follow:TestBootBesideHalfBudgetOnlyWithAnotherAnchor$"
MUTANTS["bootOpenNotInstall"] = [("follow/boot.go", "\tl, err := openLedger(b.staging(), fold.Ed25519P256{})\n\tif err != nil {\n\t\treturn 0, errors.Join(ErrInstall, err)\n", "\tl, err := openLedger(b.staging(), fold.Ed25519P256{})\n\tif err != nil {\n\t\treturn 0, err\n")]
PACKAGES["bootOpenNotInstall"] = "follow:TestBootLocalFailureEndsTheRetries$"
MUTANTS["pauseKeepsTheBuildRecord"] = [("follow/boot.go", "\t\treturn h, true, errors.Join(err, b.unmark())\n", "\t\treturn h, true, err\n")]
PACKAGES["pauseKeepsTheBuildRecord"] = "follow:TestAStopInThePauseBetweenRoundsIsNoCrash$"
MUTANTS["stopInPauseMarksBuilding"] = [("follow/boot.go", "\tif b.fails == 0 {\n\t\treturn errors.Join(err, os.Remove(b.marker()))\n\t}\n\treturn errors.Join(err, b.mark(b.fails, false))\n", "\treturn errors.Join(err, b.mark(b.fails, ctx.Err() != nil))\n")]
PACKAGES["stopInPauseMarksBuilding"] = "follow:TestAStopInThePauseBetweenRoundsIsNoCrash$"

STRANDED_MUTANTS = {
    "besideAnotherRootFinal": [("follow/boot.go", "\tcase errors.Is(err, ErrAnotherRoot):\n\t\treturn replyFault\n", "\tcase errors.Is(err, ErrAnotherRoot):\n\t\tif beside {\n\t\t\treturn replySettled\n\t\t}\n\t\treturn replyFault\n")],
    "besideAbsentFinal": [("follow/boot.go", "\tcase spent == len(b.spent):\n\t\treturn h, true, b.blame\n", "\tcase spent == len(b.spent) && b.Beside:\n\t\treturn h, true, settle(b.blame)\n\tcase spent == len(b.spent):\n\t\treturn h, true, b.blame\n")],
    "besideCrashFinal": [("follow/boot.go", "\t\treturn errors.Join(ErrTried, b.mark(b.fails, false))\n", "\t\treturn errors.Join(settle(ErrTried), b.mark(b.fails, false))\n")],
    'besideFailNotCounted': [('follow/boot.go', '\t\tb.fails = min(b.fails+1, maxFails)\n\t\tif errors.Is(err, ErrRoot)', '\t\tif errors.Is(err, ErrRoot)')],
    "besideStopCounts": [("follow/boot.go", "\tif ctx.Err() == nil {\n\t\tb.fails = min(b.fails+1, maxFails)\n", "\tif true {\n\t\tb.fails = min(b.fails+1, maxFails)\n")],
    "besideMarkAfterDownload": [("follow/boot.go", "snapstart.Resume(limited, b.marking(b.Sources[i]), i,", "snapstart.Resume(limited, b.Sources[i], i,")],
    'besideExpiredNotRecorded': [('follow/boot.go', '\t\tif errors.Is(err, ErrRoot) || errors.Is(err, ErrExpired) || errors.Is(err, ErrUpgrade) {', '\t\tif errors.Is(err, ErrRoot) || errors.Is(err, ErrUpgrade) {')],
    'refusalIgnoresRules': [('follow/boot.go', '\tif !ruled || rules != strconv.FormatUint(fold.Rules, 10) {', '\tif _ = rules; !ruled {')],
    'refusalWithoutRules': [('follow/boot.go', '+":"+strconv.FormatUint(fold.Rules, 10)+"\\n"...)', '+"\\n"...)')],
    'besideUpgradeNotRecorded': [('follow/boot.go', '\t\tif errors.Is(err, ErrRoot) || errors.Is(err, ErrExpired) || errors.Is(err, ErrUpgrade) {', '\t\tif errors.Is(err, ErrRoot) || errors.Is(err, ErrExpired) {')],
    "strandedResetOnEvidence": [("agent/chain/chain.go", "\tif c.stopAt.IsZero() {\n\t\tif !c.evidence() {", "\tif !c.evidence() {\n\t\tc.stopAt = time.Time{}\n\t\treturn nil\n\t}\n\tif c.stopAt.IsZero() {\n\t\tif !c.evidence() {")],
    "strandedPauseFlat": [("agent/chain/chain.go", "strandedPause: strandedPause(time.Duration(p.Light.StrandedPause), time.Duration(p.Light.StrandedPauseMax), fails),", "strandedPause: time.Duration(p.Light.StrandedPause),")],
    "strandedPauseUncapped": [("agent/chain/chain.go", "\treturn max(min(d, most), base)\n", "\treturn max(d, base)\n")],
    "strandedNoStatus": [("agent/chain/chain.go", "\t\tc.stopsAt.Store(c.stopAt.Unix())\n", "")],
    "firstStartNotStrandable": [("agent/chain/chain.go", "\tstrandable, fails := booted && !started, 0\n", "\tstrandable, fails := false, 0\n")],
    "snapshotTLSRealClock": [("agent/chain/start.go", "func() ([]fresh.Anchor, error) { return keys, nil }, s.now()), s.Options)", "func() ([]fresh.Anchor, error) { return keys, nil }, time.Now), s.Options)")],
    "snapshotClockNoHint": [("agent/chain/start.go", "\tif !stopped && errors.Is(err, anchortls.ErrExpired) {", "\tif false {")],
    "pauseMaxUnchecked": [("agent/config/config.go", ", l.StrandedPauseMax < l.StrandedPause, l.StrandedPauseMax > Duration(24*time.Hour):", ":")],
    "strandedPauseNoFloor": [("agent/config/config.go", "l.StrandedPause < MinStrandedPause,", "l.StrandedPause <= 0,")],
    "pauseMaxDefaultShort": [("agent/config/config.go", "StrandedPauseMax: Duration(4 * time.Hour)}", "StrandedPauseMax: Duration(time.Hour)}")],
    "triedOldLayout": [("follow/boot.go", "\":\" + failsTag + \":\" + strconv.Itoa(fails)", "\":\" + strconv.Itoa(fails)")],
    "triedUnbounded": [("follow/boot.go", "\tif err != nil || fails < 0 || fails > maxFails {", "\tif err != nil || fails < 0 {")],
    "markWriteIgnored": [("follow/boot.go", "\t\tif merr := m.b.begin(); merr != nil {\n\t\t\treturn Piece{}, errors.Join(ErrInstall, merr)\n\t\t}\n", "\t\tm.b.begin()\n")],
    'refusedForgetsFails': [('follow/boot.go', '\t\terr := b.tried()\n\t\tif held {\n', '\t\tif held {\n\t\t\treturn 0, ErrRefused\n\t\t}\n\t\terr := b.tried()\n\t\tif held {\n')],
    "besideFinalNoFails": [("agent/chain/start.go", "no snapshot is taken before the term of this refusal ends, \"+after, \"ledger\", below, \"trusted\", root.Height, \"failed\", fails, \"err\", err)\n\t\treturn Beside{Stranding: true, Fails: fails}, nil", "no snapshot is taken before the term of this refusal ends, \"+after, \"ledger\", below, \"trusted\", root.Height, \"failed\", fails, \"err\", err)\n\t\treturn Beside{Stranding: true}, nil")],
    "strandedStopNotCleared": [("agent/chain/chain.go", "\t\tc.stopAt = time.Time{}\n\t\tc.stopsAt.Store(0)\n", "\t\tc.stopAt = time.Time{}\n")],
    "statusNoStranding": [("agent/run/public.go", "\tout.Snapshot, out.StopsAt = a.chain.Stranding()\n", "")],
    "markWithoutByte": [("follow/boot.go", "\tif len(p.Data) > 0 {\n\t\tif merr := m.b.begin(); merr != nil {", "\tif true {\n\t\tif merr := m.b.begin(); merr != nil {")],
    "refusedKeepsStop": [("agent/chain/chain.go", "\tif err := c.checkStranded(); err != nil {\n\t\treturn false, err\n\t}\n\tif st, err := c.Pinned.Standing(); st == follow.Refused {\n\t\treturn false, err\n\t}\n", "\tif st, err := c.Pinned.Standing(); st == follow.Refused {\n\t\treturn false, err\n\t}\n\tif err := c.checkStranded(); err != nil {\n\t\treturn false, err\n\t}\n")],
}
MUTANTS.update(STRANDED_MUTANTS)
PACKAGES.update({n: "follow:Test(BesideRoundVerdict|BootVerdict|BootBesideAnotherBlockFromOneSource)$" for n in ("besideAnotherRootFinal", "besideAbsentFinal")})
PACKAGES.update({n: "follow:Test(BesideAfterCrashes|BesideCrashGuard|BesideCountsACrashInTheDownload)$" for n in ("besideCrashFinal", "besideMarkAfterDownload")})
PACKAGES.update({n: "follow:Test(BesideRoundVerdict|BootBeside|AStopInThePauseBetweenRoundsIsNoCrash|BesideCountsAFailedAttempt)$" for n in ("besideFailNotCounted", "besideStopCounts")})
PACKAGES["besideExpiredNotRecorded"] = "follow:TestBootBesideRefusesATrustedBlockOnce$"
PACKAGES["refusalIgnoresRules"] = "follow:TestBesideRefusal.*"
PACKAGES["refusalWithoutRules"] = "follow:TestBesideRefusal.*"
PACKAGES["besideUpgradeNotRecorded"] = "follow:TestBesideStartsOnUnknownRulesDownloadOncePerTerm$"
MUTANTS["besideDataRecorded"] = [("follow/boot.go", "\t\tif errors.Is(err, ErrRoot) || errors.Is(err, ErrExpired) || errors.Is(err, ErrUpgrade) {", "\t\tif b.marked {")]
PACKAGES["besideDataRecorded"] = "follow:TestBesideFailureWithoutASignedVerdictRecordsNoRefusal$"
MUTANTS["besideFailureRecorded"] = [("follow/boot.go", "\t\tif errors.Is(err, ErrRoot) || errors.Is(err, ErrExpired) || errors.Is(err, ErrUpgrade) {", "\t\tif true {")]
PACKAGES["besideFailureRecorded"] = "follow:TestBesideFailureWithoutASignedVerdictRecordsNoRefusal$"
MUTANTS["heldLogIgnored"] = [("agent/chain/start.go", "\tif errors.Is(err, follow.ErrRoot) || errors.Is(err, follow.ErrExpired) {", "\tif false {")]
PACKAGES["heldLogIgnored"] = "agent/chain:TestBesideFailedTellsWhenTheNextStartAsks$"
PACKAGES.update({n: "agent/chain:Test(Stranded.*|BesideWithoutASnapshot)$" for n in ("strandedResetOnEvidence", "strandedPauseFlat", "strandedPauseUncapped", "strandedNoStatus")})
PACKAGES["firstStartNotStrandable"] = "agent/chain:TestAFirstStartWithoutASnapshotIsStrandable$"
PACKAGES.update({n: "agent/chain:TestSnapshotTransportUsesTheWallClock$" for n in ("snapshotTLSRealClock", "snapshotClockNoHint")})
PACKAGES["pauseMaxUnchecked"] = "agent/config:.*"
PACKAGES["pauseMaxDefaultShort"] = "agent/config:TestLoad"
PACKAGES["strandedPauseNoFloor"] = "agent/config:TestLoadRefuses"
MUTANTS["portLockAnyInode"] = [("internal/proctest/lock_unix.go", " || !os.SameFile(held, named) {", " || false && !os.SameFile(held, named) {")]
MUTANTS["portLockKept"] = [("internal/proctest/lock_unix.go", "\tos.Remove(l.path)\n\terr := l.f.Close()", "\terr := l.f.Close()")]
MUTANTS["portLocksNotSwept"] = [("internal/proctest/lock_unix.go", "\t\tif l, ok := lockIn(dir, e.Name()); ok {", "\t\tif l, ok := lockIn(dir, e.Name()); ok && false {")]
MUTANTS["portLockUnlockedFirst"] = [("internal/proctest/lock_unix.go", "\tos.Remove(l.path)\n\terr := l.f.Close()\n", "\terr := l.f.Close()\n\tos.Remove(l.path)\n")]
MUTANTS["portDirUnchecked"] = [("internal/proctest/lock_unix.go", "\tif portDirReady() != nil {\n\t\treturn nil, false", "\tif false {\n\t\treturn nil, false")]
MUTANTS["portDirNotSwept"] = [("internal/proctest/lock_unix.go", "\tswept.Do(func() { sweep(dir) })\n", "")]
MUTANTS["portLockClosedTwice"] = [("internal/proctest/lock_unix.go", "\tif l.f == nil {\n\t\treturn os.ErrClosed\n\t}\n", "")]
MUTANTS["freeBaseNoReason"] = [("internal/proctest/proctest.go", "\tif err := portDirReady(); err != nil {\n\t\tt.Fatalf(\"no free ports: %v\", err)\n\t}\n", "")]
MUTANTS["portDirAnyOwner"] = [("internal/proctest/lock_unix.go", " || !ok || int(st.Uid) != uid {", " || !ok || int(st.Uid) == uid && false {")]
PACKAGES.update({n: "internal/proctest:Test(OnePortHeldByOneProcessAtATime|AReleasedPortLeavesNoFile|FreeBaseLeavesNoFiles|SweepRemovesOnlyFreeLocks|APortDirectoryNotOwnedPrivatelyIsRefused|APortDirectoryOfAnotherUserIsRefused|TheFirstLockSweepsFreeLocks|ASecondCloseLeavesTheNextHolder|FreeBaseNamesABadPortDirectory)$" for n in ("portLockAnyInode", "portLockKept", "portLocksNotSwept", "portLockUnlockedFirst", "portDirUnchecked", "portDirAnyOwner", "portDirNotSwept", "portLockClosedTwice", "freeBaseNoReason")})
PACKAGES.update({n: "follow:TestTriedRecord" for n in ("triedOldLayout", "triedUnbounded")})
PACKAGES["markWriteIgnored"] = "follow:TestBesideMarkThatCannotBeWritten"
PACKAGES["refusedForgetsFails"] = "follow:TestBootBesideRefusesATrustedBlockOnce"
PACKAGES["besideFinalNoFails"] = "agent/chain:TestBesideFailedVerdict"

REFUSAL_TERM_MUTANTS = {
    "refusalForever": [("follow/boot.go", "\treturn true, !at.After(now) && now.Before(until), until\n", "\t_ = now\n\treturn true, true, until\n")],
    "refusalFutureHeld": [("follow/boot.go", "\treturn true, !at.After(now) && now.Before(until), until\n", "\treturn true, now.Before(until), until\n")],
    "refusalTermNoGrowth": [("follow/boot.go", "\tp := max(b.Term(b.fails), 0)\n", "\tp := max(b.Term(0), 0)\n")],
    "refusalNoSpread": [("follow/boot.go", "\tterm := p/2 + rand.N(p/2+1)\n", "\tterm := p\n")],
    "refusalNotRewritten": [("follow/boot.go", "\t\tif refused {\n\t\t\tif err := b.refuse(); err != nil {", "\t\tif false {\n\t\t\tif err := b.refuse(); err != nil {")],
    "refusalRewrittenWithoutFails": [("follow/boot.go", "\t\tif refused {\n\t\t\tif err := b.refuse(); err != nil {", "\t\tif refused {\n\t\t\tfails := b.fails\n\t\t\tb.fails = 0\n\t\t\terr := b.refuse()\n\t\t\tb.fails = fails\n\t\t\tif err != nil {")],
    "refusalKeptOnSuccess": [("follow/boot.go", "\tos.Remove(b.refusal())\n\treturn h, true, nil\n", "\treturn h, true, nil\n")],
    "refusalOldFormatHeld": [("follow/boot.go", "\tif string(rest) == \"\\n\" {\n\t\treturn true, false, until\n", "\tif string(rest) == \"\\n\" {\n\t\treturn true, true, until\n")],
    "refusalClockNotSet": [("follow/boot.go", "\treturn os.Chtimes(b.refusal(), now, now)\n", "\t_ = now\n\treturn nil\n")],
    "refusedNotStrandable": [("agent/chain/start.go", "before that refusal's term ends, the ledger stays below the trusted block, \"+after, \"ledger\", below, \"trusted\", root.Height, \"err\", err, \"failed\", fails)\n\t\treturn Beside{Stranding: true, Fails: fails}, nil\n", "before that refusal's term ends, the ledger stays below the trusted block, \"+after, \"ledger\", below, \"trusted\", root.Height, \"err\", err, \"failed\", fails)\n\t\treturn Beside{Fails: fails}, nil\n")],
    "agentNoRefusalTerm": [("agent/chain/chain.go", "Term: RefusalTerm(time.Duration(p.Light.StrandedPause), time.Duration(p.Light.StrandedPauseMax)), ", "")],
    "phoneNoRefusalTerm": [("agent/mobile/mobile.go", "Term: chain.RefusalTerm(refusalPause, refusalPauseMax), ", "")],
    "besideWithoutTerm": [("follow/boot.go", "\tif b.Beside && b.Term == nil {\n\t\treturn 0, ErrNoTerm\n\t}\n", "")],
    "snapshotNoTerm": [("agent/chain/start.go", "Beside: beside, Term: s.Term, Before:", "Beside: beside, Before:")],
    "noTermNotFatal": [("agent/chain/start.go", "no term for a refusal; no snapshot is taken\", \"err\", err)\n\t\treturn Beside{}, err\n", "no term for a refusal; no snapshot is taken\", \"err\", err)\n\t\treturn Beside{}, nil\n")],
    "besideRootFinal": [("follow/boot.go", "\tcase errors.Is(err, ErrRoot), errors.Is(err, ErrExpired):\n\t\treturn replyStop\n", "\tcase errors.Is(err, ErrRoot), errors.Is(err, ErrExpired):\n\t\treturn replySettled\n")],
}
MUTANTS.update(REFUSAL_TERM_MUTANTS)
PACKAGES.update({n: "follow:Test(BesideRefusal.*|BesideKilledInTheDownloadAfterARefusalDownloadsOncePerTerm|BootBesideRefusesATrustedBlockOnce)$" for n in REFUSAL_TERM_MUTANTS if not n.startswith(("refusedNot", "agent", "phone", "besideRoot", "besideWithout", "snapshotNo", "noTerm"))})
PACKAGES["refusedNotStrandable"] = "agent/chain:Test(BesideFailedVerdict|BesideAfterARefusalWaitsForItsTerm|BesideRefusedOpenIsStrandable)$"
PACKAGES["agentNoRefusalTerm"] = "agent/chain:TestARefusalHoldsForTheStrandedPause$"
PACKAGES["phoneNoRefusalTerm"] = "agent/mobile:TestPhoneRefusalTerm$"
PACKAGES["besideRootFinal"] = "follow:Test(BesideRoundVerdict|BootVerdict)$"
PACKAGES["besideWithoutTerm"] = "follow:TestBesideWithoutATermTakesNothing$"
PACKAGES["snapshotNoTerm"] = "agent/chain:TestBesideAfterARefusalTermTriesWithTheStrandedPause$"
PACKAGES["noTermNotFatal"] = "agent/chain:TestBesideFailedVerdict$"
PACKAGES["strandedStopNotCleared"] = "agent/chain:TestStrandedStopsAfterAPause"
PACKAGES["statusNoStranding"] = "agent/run:TestPublicShowsTheSnapshotAttempts"
PACKAGES["markWithoutByte"] = "follow:TestBesideAnswerWithoutAByteIsNoMark"
PACKAGES["refusedKeepsStop"] = "agent/chain:TestStrandedClearsItsStopWhenRefused"

RULES2_MUTANTS = {
    "opSizeAnyVersion": [("fold/fold.go", "\tif v >= 2 && (e.Size() == 0 || e.Size() > params.MaxOpBytes) {", "\tif e.Size() == 0 || e.Size() > params.MaxOpBytes {")],
    "opSizeUnchecked": [("fold/fold.go", "\tif v >= 2 && (e.Size() == 0 || e.Size() > params.MaxOpBytes) {", "\tif v >= 2 && e.Size() == 0 {")],
    "opSizeOffByOne": [("fold/fold.go", "e.Size() > params.MaxOpBytes) {", "e.Size() >= params.MaxOpBytes) {")],
    "opSizeUnknownAccepted": [("fold/fold.go", "\tif v >= 2 && (e.Size() == 0 || e.Size() > params.MaxOpBytes) {", "\tif v >= 2 && e.Size() > params.MaxOpBytes {")],
    "sizeNotRecorded": [("op/envelope.go", "\te.size = len(b)\n", "")],
    "sizeBeforeDone": [("op/envelope.go", "\tif err := d.Done(); err != nil {\n\t\treturn err\n\t}\n\te.size = len(b)\n\treturn nil", "\te.size = len(b) - 1\n\treturn d.Done()")],
    "budgetAnyVersion": [("fold/fold.go", "\tif v < 2 {\n\t\treturn uint64(daily)\n\t}", "\tif false {\n\t\treturn uint64(daily)\n\t}")],
    "budgetNoCap": [("fold/fold.go", "min(uint64(nodeLimit), params.MaxDailyBonus)", "uint64(nodeLimit)")],
    "budgetNoEraBonus": [("fold/fold.go", "\t\treturn DailyBudget(v, daily, 0)\n", "\t\treturn DailyBudget(v, daily, params.MaxDailyBonus)\n")],
    "budgetIssuerLimit": [("fold/fold.go", "\treturn DailyBudget(v, daily, f.s.Era(e).NodeLimit)\n", "\tif i := f.s.Era(e).Issuer; i != state.NoEra {\n\t\treturn DailyBudget(v, daily, f.s.Era(i).NodeLimit)\n\t}\n\treturn DailyBudget(v, daily, f.s.Era(e).NodeLimit)\n")],
    "budgetOffByOne": [("fold/fold.go", "\treturn min(uint64(daily)+min(", "\treturn min(uint64(daily)+1+min(")],
    "budgetCapByDaily": [("fold/fold.go", "min(uint64(nodeLimit), params.MaxDailyBonus)", "min(uint64(nodeLimit), uint64(daily))")],
    "budgetUnsaturated": [("fold/fold.go", "params.MaxDailyBonus), math.MaxUint32)", "params.MaxDailyBonus), math.MaxUint64)")],
    "sizeKeptOnError": [("op/envelope.go", "\te.signed, e.nRoot, e.nSigs, e.size = nil, 0, 0, 0\n", "\te.signed, e.nRoot, e.nSigs = nil, 0, 0\n")],
    "sizeSetBeforeDone": [("op/envelope.go", "\tif err := d.Done(); err != nil {\n\t\treturn err\n\t}\n\te.size = len(b)\n\treturn nil", "\te.size = len(b)\n\treturn d.Done()")],
    "queueSizeUnchecked": [("cli/ops.go", "oversized(d.EnvelopeSize(len(keys), int(threshold)), d.Op.Kind)", "oversized(min(d.EnvelopeSize(len(keys), int(threshold)), 0), d.Op.Kind)")],
    "submitSizeUnchecked": [("cli/chain.go", "oversized(len(tx), p.d.Op.Kind)", "oversized(min(len(tx), 0), p.d.Op.Kind)")],
    "draftSizeUnchecked": [("cli/chain.go", "\tif n <= params.MaxOpBytes {\n\t\treturn nil", "\tif true {\n\t\treturn nil")],
    "draftSizeOffByOne": [("cli/chain.go", "\tif n <= params.MaxOpBytes {\n\t\treturn nil", "\tif n <= params.MaxOpBytes+1 {\n\t\treturn nil")],
    "draftSizeNoSigs": [("draft/draft.go", "\tsigs := make([]*sig.Signature, len(d.slots))\n\tfor i := range sigs {\n\t\tsigs[i] = &blank", "\tsigs := make([]*sig.Signature, 0)\n\tfor i := range sigs {\n\t\tsigs[i] = &blank")],
    "draftSizeNoRootSigs": [("draft/draft.go", "i >= 0 && len(root) < threshold; i--", "i >= 0 && len(root) < 0; i--")],
    "draftSizeLowRootIndices": [("draft/draft.go", "for i := min(rootKeys, op.MaxSignatures) - 1; i >= 0 && len(root) < threshold; i-- {", "for i := 0; i < min(rootKeys, op.MaxSignatures) && len(root) < threshold; i++ {")],
    "draftSizeIgnoresSigned": [("draft/draft.go", "\t\troot = slices.Clone(d.root)\n", "\t\troot = nil\n"), ("draft/draft.go", "if !slices.ContainsFunc(d.root, func(r op.RootSig) bool { return int(r.Index) == i }) {", "if true {")],
    "dailyHintAnyVersion": [("cli/chain.go", "\tif v < 2 || !o.HasEra {\n\t\treturn\n\t}", "\tif !o.HasEra {\n\t\treturn\n\t}")],
    "anchorsEmptyLoads": [("state/anchors.go", "\tif len(anchors) == 0 {\n\t\treturn false", "\tif false {\n\t\treturn false")],
    "anchorsDupValidator": [("state/anchors.go", "b.Validator == a.Validator || ", "")],
    "anchorsDupFreshness": [("state/anchors.go", "b.Freshness == a.Freshness || ", "")],
    "anchorsAddressAnyVersion": [("state/anchors.go", " || addressed && version < 1 {", " {")],
    "anchorsAddressUsesAppVersionOnly": [("state/restore.go", "max(s.control.AppVersion, s.control.Next)", "s.control.AppVersion")],
    "anchorsClashIgnored": [("state/anchors.go", " && a.Endpoint.Clashes(&b.Endpoint)", " && false")],
    "anchorsClashWithBare": [("state/anchors.go", "addressed && b.Endpoint.Port != 0 && a.Endpoint.Clashes", "a.Endpoint.Clashes")],
    "anchorsLoaderUnchecked": [("state/restore.go", "\tif !l.refsResolve() || !AnchorsSound(s.control.Anchors, s.freshnessKey, max(s.control.AppVersion, s.control.Next)) {", "\tif !l.refsResolve() {")],
}
MUTANTS.update(RULES2_MUTANTS)
PACKAGES.update({n: "./state/" for n in RULES2_MUTANTS if n.startswith("anchors")})
PACKAGES.update({n: "cli:Test(Oversized|DailyBudgetHint)$" for n in ("draftSizeUnchecked", "draftSizeOffByOne", "dailyHintAnyVersion")})
PACKAGES.update({n: "draft:TestEnvelopeSize$" for n in ("draftSizeNoSigs", "draftSizeNoRootSigs")})
PACKAGES.update({n: "draft:TestEnvelopeSizeHighRootIndices$" for n in ("draftSizeLowRootIndices", "draftSizeIgnoresSigned")})
PACKAGES.update({n: "cli:Test(QueueRefuses|SubmitHolds)AnOversizedDraft$" for n in ("queueSizeUnchecked", "submitSizeUnchecked")})
PACKAGES.update({n: "op:TestSizeAfterAFailedDecode$" for n in ("sizeKeptOnError", "sizeSetBeforeDone")})
PACKAGES["budgetCapByDaily"] = "fold:TestBudgetTraces$"
PACKAGES["budgetUnsaturated"] = "fold:TestDailyBudgetFitsTheDayCount$"

RULES2_STAND_MUTANTS = {
    "opSizeAnyVersionStand": RULES2_MUTANTS["opSizeAnyVersion"],
    "opSizeUncheckedStand": RULES2_MUTANTS["opSizeUnchecked"],
    "budgetAnyVersionStand": RULES2_MUTANTS["budgetAnyVersion"],
    "budgetOffByOneStand": RULES2_MUTANTS["budgetOffByOne"],
    "standChecksEveryOperation": [("anchor/unchecked_stand.go", "const uncheckedTxs = true", "const uncheckedTxs = false")],
    "cliUpgradeOpAtStand": MUTANTS["cliUpgradeOpAt"],
    "cliSubmitNoLeadStand": MUTANTS["cliSubmitNoLead"],
    "cliUpgradeNoLeadStand": MUTANTS["cliUpgradeNoLead"],
    "cliNotAfterPastWindowStand": [("cli/ops.go", "\t\tb.o.NotAfter -= notAfterMargin\n", "\t\tb.o.NotAfter += notAfterMargin\n")],
}
MUTANTS.update(RULES2_STAND_MUTANTS)
PACKAGES.update({n: "agent/chain:TestRulesTwoUpgradeOnAnAnchorNetwork@stand" for n in RULES2_STAND_MUTANTS})
MUTANTS["uncheckedTxsInProduction"] = [("anchor/unchecked.go", "const uncheckedTxs = false", "const uncheckedTxs = true")]
PACKAGES["uncheckedTxsInProduction"] = "anchor:TestThisBuildChecksEveryOperation"

GOOSES = ("linux", "darwin", "windows", "android", "ios")
CGO_ONLY = ("android", "ios")
NOT_TAGS = {"unix", "cgo", "ignore", "go1", "gc", "amd64", "arm64", "386", "arm", "freebsd", "openbsd", "netbsd", "solaris", "aix",
            "illumos", "plan9", "js", "wasip1", "dragonfly"}


def go_target(path, text):
    goos = next((o for o in GOOSES if re.search(rf"_{o}(_test)?\.go$", path)), "")
    tags = []
    m = re.search(r"^//go:build (.+)$", text, re.M)
    for word in re.findall(r"!?[A-Za-z_][A-Za-z0-9_.]*", m.group(1) if m else ""):
        if word.startswith("!") or word in NOT_TAGS:
            continue
        if word in GOOSES:
            goos = goos or word
        elif word not in tags:
            tags.append(word)
    return goos, ",".join(sorted(tags))


def changed_files(ref):
    def git(*args):
        r = subprocess.run(["git", "--no-optional-locks", *args], cwd=ROOT, capture_output=True, text=True)
        if r.returncode != 0:
            sys.exit(f"git {' '.join(args)}: {r.stderr.strip()}")
        return r.stdout.split()
    return set(git("diff", "--name-only", ref, "--")) | set(git("ls-files", "--others", "--exclude-standard"))


def mutants_at(ref):
    path = "model/gomutants.py"
    r = subprocess.run(["git", "--no-optional-locks", "cat-file", "-e", f"{ref}:{path}"], cwd=ROOT, capture_output=True, text=True)
    if r.returncode != 0:
        return {}
    r = subprocess.run(["git", "--no-optional-locks", "show", f"{ref}:{path}"], cwd=ROOT, capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"git show {ref}:{path}: {r.stderr.strip()}")
    ns = {"__name__": "gomutants_at_ref", "__file__": os.path.join(ROOT, path)}
    try:
        exec(compile(r.stdout, f"{ref}:{path}", "exec"), ns)
    except Exception as e:
        sys.exit(f"the mutants of {ref} do not load: {e}")
    if not isinstance(ns.get("MUTANTS"), dict):
        sys.exit(f"no MUTANTS in {ref}:{path}")
    return ns["MUTANTS"]


def build_mutants(names, limit=600):
    work = workdir("writ-mut-")
    built, broken, skipped = [], [], []
    try:
        copy_tree(work)
        for name in names:
            originals, groups, why = {}, {}, ""
            for path, old, new in MUTANTS[name]:
                p = os.path.join(work, path)
                if not os.path.exists(p):
                    why = f"no {path} in the copied tree"
                    break
                text = open(p).read()
                originals.setdefault(path, text)
                if text.count(old) != 1:
                    why = f"patch did not apply: {path}"
                    break
                open(p, "w").write(text.replace(old, new))
                if path.endswith(".go"):
                    groups.setdefault(go_target(path, originals[path]), set()).add("./" + os.path.dirname(path))
            for (goos, tags), pkgs in sorted(groups.items()) if not why else ():
                if goos in CGO_ONLY:
                    skipped.append(f"{name}: {goos} needs cgo and its SDK")
                    continue
                env = {"GOOS": goos} if goos else None
                code, out = run(["go", "vet", "-tags", tags, *sorted(pkgs)], work, limit, env)
                if code == -signal.SIGKILL:
                    why = f"vet did not finish in {limit} s"
                elif code != 0:
                    why = f"GOOS={goos or 'host'} tags=[{tags}]: " + out[-400:]
                if why:
                    break
            for path, text in originals.items():
                open(os.path.join(work, path), "w").write(text)
            if not why and not groups:
                skipped.append(f"{name}: no Go file to build")
                continue
            if why:
                broken.append(f"{name}: {why}")
            elif not any(s.startswith(name + ":") for s in skipped):
                built.append(name)
    finally:
        shutil.rmtree(work)
    return built, broken, skipped


def note(journal, line):
    try:
        print(line, file=journal, flush=True)
    except OSError:
        pass


def open_journal():
    def git(*args):
        try:
            return subprocess.run(["git", "--no-optional-locks", *args], cwd=ROOT, capture_output=True, text=True).stdout.strip()
        except OSError:
            return ""
    commit = git("rev-parse", "--short", "HEAD") or "unknown"
    dirty = "-dirty" if git("status", "--porcelain") else ""
    stamp = time.strftime("%Y%m%d-%H%M%S")
    try:
        folder = os.path.join(ROOT, "model", "verdicts")
        os.makedirs(folder, exist_ok=True)
        f = open(os.path.join(folder, f"{stamp}-{commit}{dirty}-{os.getpid()}.txt"), "x")
    except OSError as e:
        print(f"no verdict journal: {e}", file=sys.stderr, flush=True)
        return open(os.devnull, "w")
    note(f, f"# {stamp} commit {commit}{dirty} args {' '.join(sys.argv[1:])}")
    return f

CLOSED_TCP_MUTANTS = {
    'closedByOneFin': [('filter/filter.go', 'fl.tcp&(sentFIN|receivedFIN) == sentFIN|receivedFIN', 'fl.tcp&(sentFIN|receivedFIN) != 0')],
    'closedNotByRST': [('filter/filter.go', '\treturn fl.tcp&reset != 0 || fl.tcp&(sentFIN|receivedFIN)', '\treturn fl.tcp&(sentFIN|receivedFIN)')],
    'closedKeptBySYN': [('filter/filter.go', '\t\tfl.tcp = 0\n', '')],
    'closedSweptByIdleTCP': [('filter/filter.go', '\t\tif fl.closed() {\n\t\t\treturn int64(f.cfg.IdleTCPClosed)\n\t\t}\n', '')],
    'closedNeverSwept': [('filter/filter.go', '\t\t\treturn int64(f.cfg.IdleTCPClosed)\n', '\t\t\treturn 1 << 62\n')],
    'closedOpenerAny': [('filter/filter.go', 'if flags&tcpSYN != 0 && fl.out == sending {', 'if flags&tcpSYN != 0 {')],
    'closedSynAckClears': [('filter/packet.go', ' | f&^(f>>3)&tcpSYN', ' | f&tcpSYN')],
    'closedClearAfterMarks': [('filter/filter.go', '\tif flags&tcpSYN != 0 && fl.out == sending {\n\t\tfl.tcp = 0\n\t}\n\tfl.tcp |= marks(flags, sending)\n', '\tfl.tcp |= marks(flags, sending)\n\tif flags&tcpSYN != 0 && fl.out == sending {\n\t\tfl.tcp = 0\n\t}\n')],
    'closedNoMarksAtOpenIn': [('filter/filter.go', 'tcp: marks(p.flags, false), ', '')],
    'closedNoMarksAtOpenOut': [('filter/filter.go', 'tcp: marks(p.flags, true), ', '')],
    'closedNoTrackIn': [('filter/filter.go', '\t\tfl.track(p.flags, false)\n', '')],
    'closedNoTrackOut': [('filter/filter.go', '\t\tfl.track(p.flags, true)\n', '')],
    'closedEventsMasked': [('filter/packet.go', 'p.flags = f&(tcpFIN|tcpRST) | f&^(f>>3)&tcpSYN', 'p.flags = f&^(f>>3)&(tcpFIN|tcpRST|tcpSYN)')],
    'closedOpenDirection': [('filter/filter.go', 'tcp: marks(p.flags, false), ', 'tcp: marks(p.flags, true), '), ('filter/filter.go', 'out: true, routed: routed, used: true, tcp: marks(p.flags, true), ', 'out: true, routed: routed, used: true, tcp: marks(p.flags, false), ')],
    'shortTCPPasses': [('filter/packet.go', '\t\t\tif len(l4) < minTCP {', '\t\t\tif len(l4) < 14 {')],
    'filterClosedIdleZero': [('filter/filter.go', ' || cfg.IdleTCPClosed <= 0', '')],
    'filterClosedIdleUnclamped': [('filter/filter.go', '\tcfg.IdleTCPClosed = min(cfg.IdleTCPClosed, cfg.IdleTCP)\n', '')],
    'configClosedIdleZero': [('agent/config/config.go', '!pos(c.Filter.IdleTCP, c.Filter.IdleTCPClosed, ', '!pos(c.Filter.IdleTCP, ')],
    'settingsClosedIdleZero': [('agent/mobile/settings.go', '\t\ts.Filter.IdleTCP, s.Filter.IdleTCPClosed, ', '\t\ts.Filter.IdleTCP, ')],
    'filterConfigClosedFromOpen': [('agent/nodeplan/nodeplan.go', 'IdleTCPClosed: time.Duration(c.IdleTCPClosed)', 'IdleTCPClosed: time.Duration(c.IdleTCP)')],
    'runFilterDefaults': [('agent/run/run.go', 'filter.New(nodeplan.FilterConfig(fc),', 'filter.New(func() filter.Config { d := config.Default().Filter; return nodeplan.FilterConfig(&d) }(),')],
    'mobileFilterDefaults': [('agent/mobile/mobile.go', 'filter.New(nodeplan.FilterConfig(&s.Filter),', 'filter.New(func() filter.Config { d := DefaultSettings(); return nodeplan.FilterConfig(&d.Filter) }(),')],
}
MUTANTS.update(CLOSED_TCP_MUTANTS)
PACKAGES.update({name: "./filter/" for name in CLOSED_TCP_MUTANTS if name.startswith(("closed", "short", "filterClosed"))})
PACKAGES.update({"closedNeverSwept": "filter:FuzzClosedNeverWidens$", "configClosedIdleZero": "agent/config:Test.*", "settingsClosedIdleZero": "agent/mobile:TestSettings$",
                 "filterConfigClosedFromOpen": "agent/nodeplan:TestFilterConfig$", "runFilterDefaults": "agent/run:TestNewFilterTakesTheConfig$",
                 "mobileFilterDefaults": "agent/mobile:TestNewFilterTakesTheSettings$"})

MUTANTS["classifyBelowBaseNoRetry"] = [("agent/clichain/clichain.go", "; if an anchor that keeps every block did not answer, run the command again later first\", err)", "\", err)")]
PACKAGES["classifyBelowBaseNoRetry"] = "agent/clichain:TestClassify$"

MUTANTS["cliBootKeepsTried"] = [("agent/clichain/clichain.go", "\tif errors.Is(err, follow.ErrTried) {\n\t\th, err = b.Run(ctx)\n\t}\n", "")]
PACKAGES["cliBootKeepsTried"] = "agent/clichain:TestBootBusyAnchors$"

MUTANTS["bootSourceUnnamed"] = [("cli/chain.go", "err = fmt.Errorf(\"%w (one of %s): %w\", errBootSource, strings.Join(c.RPC, \", \"), err)", "err = fmt.Errorf(\"%w: %w\", errBootSource, err)")]
PACKAGES["bootSourceUnnamed"] = "cli:TestChainInitFromASnapshot$"

MUTANTS["devOrphansOnlyRecent"] = [("cli/dev.go", "\tif warning := e.adoptWarning(o); warning != \"\" {", "\tif warning := e.adoptWarning(o); e.recent(o) {")]
PACKAGES["devOrphansOnlyRecent"] = "cli:TestAdoptWarning$"

MUTANTS["joinTrustGoneAsAhead"] = [("anchor/joinsnap.go", "\t\tif errors.Is(err, snapstart.ErrBelowBase) {\n\t\t\treturn fmt.Errorf(\"%w: %w\", ErrTrustGone, err)\n\t\t}\n", "")]
PACKAGES["joinTrustGoneAsAhead"] = "anchor:TestTrustedBlockAtInit$"

MUTANTS["joinOthersCountsSource"] = [("anchor/joinsnap.go", "\t\tif !slices.Contains(source, st.Key(a.Freshness).ID) {\n\t\t\tn++", "\t\tif !slices.Contains(source, st.Key(a.Freshness).ID) || st != nil {\n\t\t\tn++")]
MUTANTS["joinOthersFirstOnly"] = [("anchor/joinsnap.go", "\t\tif !slices.Contains(source, st.Key(a.Freshness).ID) {\n\t\t\tn++", "\t\tif len(source) == 0 || st.Key(a.Freshness).ID != source[0] {\n\t\t\tn++")]
PACKAGES.update({n: "anchor:TestJoinedCountsTheAnchorsBesideTheSource$" for n in ("joinOthersCountsSource", "joinOthersFirstOnly")})

MUTANTS["livePublishErrorDropped"] = [("agent/chain/live.go", "\tif err := l.publish(trusted); err != nil {\n\t\treturn fmt.Errorf(\"anchor keys: %w\", err)\n\t}\n", "\t_ = l.publish(trusted)\n")]
MUTANTS["livePublishFailsQuietly"] = [("agent/chain/live.go", "\tk, err := keys(l.Ledger.State())\n\tif err != nil {\n\t\treturn err\n\t}\n", "\tk, err := keys(l.Ledger.State())\n\tif err != nil {\n\t\treturn nil\n\t}\n")]
MUTANTS["livePublishFailureRostered"] = [("agent/chain/live.go", "\tif err := l.publish(trusted); err != nil {\n\t\treturn fmt.Errorf(\"anchor keys: %w\", err)\n\t}\n", "\tif err := l.publish(trusted); err != nil {\n\t\tl.rostered, l.unpinned = h, trusted\n\t\treturn fmt.Errorf(\"anchor keys: %w\", err)\n\t}\n")]
PACKAGES.update({n: "agent/mobile:TestPhoneSettleReportsUnreadableAnchorKeys$" for n in ("livePublishErrorDropped", "livePublishFailsQuietly", "livePublishFailureRostered")})

MUTANTS["phoneDNSUnsentNotCounted"] = [("agent/mobile/resolve.go", "func (r *resolver) unsent() {\n\tr.stats.lateAt.Store(time.Now().Unix())\n\tr.stats.late.Add(1)\n}", "func (r *resolver) unsent() {\n\tr.stats.lateAt.Store(time.Now().Unix())\n}")]
MUTANTS["phoneDNSUnsentAtNotKept"] = [("agent/mobile/resolve.go", "func (r *resolver) unsent() {\n\tr.stats.lateAt.Store(time.Now().Unix())\n", "func (r *resolver) unsent() {\n")]
MUTANTS["phoneDNSNoPortNotLate"] = [("agent/mobile/resolve.go", "\tif port == 0 {\n\t\tr.mu.Unlock()\n\t\tr.unsent()\n", "\tif port == 0 {\n\t\tr.mu.Unlock()\n")]
MUTANTS["phoneDNSTapFullNotLate"] = [("agent/mobile/resolve.go", "\tif !sent {\n\t\tr.unsent()\n", "\tif !sent {\n")]
PACKAGES.update({n: "agent/mobile:TestResolverStatesUnsentIsLate$" for n in ("phoneDNSUnsentNotCounted", "phoneDNSUnsentAtNotKept", "phoneDNSNoPortNotLate", "phoneDNSTapFullNotLate")})

MUTANTS["agentStopsOnAnyCancel"] = [("cmd/writ-agent/serve.go", "\treturn errors.Is(err, context.Canceled) && ctx.Err() != nil\n", "\treturn errors.Is(err, context.Canceled)\n")]
MUTANTS["relayStopsOnAnyCancel"] = [("cmd/writ-relay/main.go", "\treturn errors.Is(err, context.Canceled) && ctx.Err() != nil\n", "\treturn errors.Is(err, context.Canceled)\n")]
PACKAGES.update({"agentStopsOnAnyCancel": "cmd/writ-agent:TestStoppedOnlyWhenTheContextIs$", "relayStopsOnAnyCancel": "cmd/writ-relay:TestStoppedOnlyWhenTheContextIs$"})

MUTANTS["strandedClockWithoutMonotonic"] = [("agent/chain/chain.go", "\t\twall = time.Now\n", "\t\twall = func() time.Time { return time.Now().Round(0) }\n")]
MUTANTS["strandedStopWithoutMonotonic"] = [("agent/chain/chain.go", "\t\tc.stopAt = now.Add(d)\n", "\t\tc.stopAt = now.Round(0).Add(d)\n")]
PACKAGES.update({n: "agent/chain:TestTheStopOfAStrandedNodeFollowsTheMonotonicClock$" for n in ("strandedClockWithoutMonotonic", "strandedStopWithoutMonotonic")})

MUTANTS["statusOpenAfterFailure"] = [("cmd/writ-agent/serve.go", "\tdefer stop()\n\tdefer s.status.Close()\n", "\tdefer stop()\n")]
PACKAGES["statusOpenAfterFailure"] = "cmd/writ-agent:TestStatusClosesWhenTheAgentFails$"

MUTANTS["wireguardWithoutEmptyDatagramFix"] = [("go.mod", "\n\nreplace golang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee => github.com/crn4/wireguard-go v0.0.0-20261222093441-971562f797a1\n", "\n"),
                                              ("go.sum", "github.com/crn4/wireguard-go v0.0.0-20261222093441-971562f797a1 h1:InrOp2tCev88rUdvP0Dl3/v8mvbYrPTvEEnhl8Y5mKQ=\ngithub.com/crn4/wireguard-go v0.0.0-20261222093441-971562f797a1/go.mod h1:rpwXGsirqLqN2L0JDJQlwOboGHmptD5ZD6T2VmcqhTw=\n", ""),
                                              ("go.sum", "golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2/go.mod h1:deeaetjYA+DHMHg+sMSMI58GrEteJUUzzw7en6TJQcI=\n",
                                               "golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2/go.mod h1:deeaetjYA+DHMHg+sMSMI58GrEteJUUzzw7en6TJQcI=\ngolang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee h1:hByBPN/P/BVzJ591rJfvNhdoL94vmBtRbnVw77QJL20=\ngolang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee/go.mod h1:rpwXGsirqLqN2L0JDJQlwOboGHmptD5ZD6T2VmcqhTw=\n")]
PACKAGES["wireguardWithoutEmptyDatagramFix"] = "cmd/writ-agent:TestBindDeliversAfterAnEmptyDatagram@stand"

MUTANTS["controlReadsEmptyEndpoint"] = [("agent/reflex/reflex.go", "func (b *Bind) control(m []byte, ep conn.Endpoint) {\n", "func (b *Bind) control(m []byte, ep conn.Endpoint) {\n\t_ = source(ep)\n")]
PACKAGES["controlReadsEmptyEndpoint"] = "agent/reflex:TestWrapSkipsEmptyRecordsWithoutEndpoint$"

USAGE = """usage: python3 model/gomutants.py [NAME...] [flags]
  --check              every mutant's pattern applies once (no runs)
  --build-changed=REF  go vet the mutants of the files changed since the git commit REF and the mutants new or changed since REF, under their GOOS and build tags
  --procs=N            sets GOMAXPROCS and go -p of the runs (GOMAXPROCS 4 and go's -p when not given); not a cap on the CPUs that the tests' own processes use
  --retries=N          reruns of a failing mutant (caught only when the same tests fail every time) and of a red base (default 1)
  --quint, --quint-only, --no-baseline, --fuzz=SECONDS  the fold mutants against the model"""

if __name__ == "__main__":
    if "--help" in sys.argv or "-h" in sys.argv:
        print(USAGE)
        sys.exit(0)
    if "--check" in sys.argv:
        bad = stale()
        missing = uncopied()
        for d in missing:
            print(f"{d}: a Go directory the mutant runs do not copy (add it to TREE or NOT_COPIED)")
        for name, f, n in bad:
            print(f"{name}: pattern found {n} times in {f}")
        twice = defined_twice()
        for name, lines in sorted(twice.items()):
            print(f"{name}: defined on lines {', '.join(map(str, lines))}; a later definition silently replaces an earlier one")
        shards = diff_shards_in_script()
        if shards != DIFF_SHARDS:
            print(f"model/difftest.sh runs {shards} shards, DIFF_SHARDS is {DIFF_SHARDS}")
        unrouted = [name for name in PACKAGES if name not in MUTANTS]
        for name in unrouted:
            print(f"{name}: a route in PACKAGES without a mutant")
        print(f"{len(MUTANTS) - len({b[0] for b in bad})} of {len(MUTANTS)} mutants apply")
        sys.exit(1 if bad or missing or twice or unrouted or shards != DIFF_SHARDS else 0)
    def flag(name, default):
        v = next((a.split("=", 1)[1] for a in sys.argv if a.startswith(f"--{name}=")), None)
        if v is None:
            return default
        if not v.isdigit():
            sys.exit(f"--{name}: a whole number")
        return int(v)

    PROCS, RETRIES = flag("procs", PROCS), flag("retries", RETRIES)
    if PROCS < 1:
        sys.exit("--procs: at least 1")
    since = next((a.split("=", 1)[1] for a in sys.argv if a.startswith("--build-changed=")), None)
    fuzz = flag("fuzz", 0)
    quint_only = "--quint-only" in sys.argv
    quint = quint_only or "--quint" in sys.argv
    names = [a for a in sys.argv[1:] if not a.startswith("--")]
    if fuzz or quint_only:
        if any(n in PACKAGES for n in names):
            sys.exit("--fuzz and --quint-only judge fold mutants only")
        names = names or [n for n in MUTANTS if n not in PACKAGES]
    names = names or list(MUTANTS)
    unknown = [n for n in names if n not in MUTANTS]
    if unknown:
        sys.exit("unknown mutants: " + " ".join(unknown))
    stops = (signal.SIGTERM, signal.SIGALRM, signal.SIGHUP, signal.SIGINT)

    def stop(code):
        for s in stops:
            signal.signal(s, signal.SIG_IGN)
        sys.exit(code)

    for sig, code in ((signal.SIGTERM, 143), (signal.SIGALRM, 142), (signal.SIGHUP, 129), (signal.SIGINT, 130)):
        if signal.getsignal(sig) != signal.SIG_IGN:
            signal.signal(sig, lambda *_, c=code: stop(c))
    removed, old = sweep(tempfile.gettempdir(), time.time())
    if removed:
        print(f"removed {len(removed)} directories of stopped runs: {' '.join(removed)}", flush=True)
    if old:
        print(f"left {len(old)} directories of an older gomutants in {tempfile.gettempdir()} (no lock tells whether their run is alive): {' '.join(old[:8])}", flush=True)
    lock = None
    try:
        RUN = tempfile.mkdtemp(prefix=RUN_PREFIX)
        lock = lock_run(RUN)
        os.environ["GOCACHE"] = os.path.join(RUN, "gocache")
        gotmp = os.path.join(RUN, "writ-gotmp-run")
        os.makedirs(gotmp)
        os.environ["GOTMPDIR"] = gotmp
        os.environ["GOFLAGS"] = (os.environ.get("GOFLAGS", "") + " -trimpath" + (f" -p={PROCS}" if any(x.startswith("--procs=") for x in sys.argv) else "")).strip()
        snapshot = os.path.join(RUN, "writ-src")
        os.makedirs(snapshot)
        copy_tree(snapshot, ROOT)
        SRC = snapshot
        if since is not None:
            changed = changed_files(since)
            before = mutants_at(since)
            todo = [n for n in (names or MUTANTS) if any(f in changed for f, _, _ in MUTANTS[n]) or before.get(n) != MUTANTS[n]]
            built, broken, skipped = build_mutants(todo)
            for line in broken + skipped:
                print(line, flush=True)
            print(f"{len(built)} of {len(todo)} mutants of the files changed or mutants new or changed since {since} build, {len(broken)} do not, {len(skipped)} skipped", flush=True)
            sys.exit(1 if broken else 0)
        baseline = baseline_module("--no-baseline" not in sys.argv) if quint else None
        missed = skipped = flaky = 0
        journal = open_journal()
        for name in names:
            verdict = caught(MUTANTS[name], quint, quint_only, baseline, fuzz, PACKAGES.get(name, "./fold/"))
            missed += not verdict.startswith("caught")
            skipped += verdict.startswith("not run")
            flaky += verdict.startswith("flaky")
            print(f"{name}: {verdict}", flush=True)
            note(journal, f"{name}: {verdict}")
        total = f"{len(names) - missed} of {len(names)} caught, {skipped} not run, {flaky} flaky"
        print(total, flush=True)
        note(journal, total)
        try:
            journal.close()
        except OSError:
            pass
    finally:
        for sig in stops:
            signal.signal(sig, signal.SIG_IGN)
        kill_child()
        if RUN:
            shutil.rmtree(RUN, ignore_errors=True)
        if lock is not None:
            os.close(lock)
    sys.exit(1 if missed else 0)
