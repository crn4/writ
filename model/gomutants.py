import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MUTANTS = {
    "noCascade": [("state/time.go",
                   "return min(s.ownDeath(e), s.ownDeath(s.eras[e].Issuer))",
                   "return s.ownDeath(e)")],
    "orphanNodeFacts": [("state/time.go",
                         "return s.FactLive(f, t) && s.NodeInForce(s.attached[s.facts[f].Ext].Node, t)",
                         "return s.FactLive(f, t)")],
    "inviteAdoptable": [("state/time.go",
                         "if fact.GoneAt != 0 || fact.Kind == FactInvite ||",
                         "if fact.GoneAt != 0 ||"),
                        ("fold/facts.go",
                         "\t\treturn f.factRight(x, &b, false)\n\t}\n\treturn ErrState",
                         "\t\treturn f.factRight(x, &b, false)\n\t}\n\treturn nil")],
    "adoptRevokedEra": [("fold/facts.go",
                         "era.Subject == x.subject || s.Key(era.Subject).RevokedAt != 0",
                         "era.Subject == x.subject"),
                        ("state/ops.go",
                         "\t\tif s.eras[e].ClosedAt == 0 {\n\t\t\ts.CloseEra(e, t)",
                         "\t\tif s.eras[e].ClosedAt == 0 && s.Alive(e, t) {\n\t\t\ts.CloseEra(e, t)")],
    "extendExpired": [("fold/kinds.go",
                       "if !f.s.Alive(e, x.t) || b.Term <= era.Term {",
                       "if era.ClosedAt != 0 || b.Term <= era.Term {")],
    "enrollOwnRoute": [("fold/facts.go",
                        "b.Kind == op.FactRoute && !f.has(e, op.ActRouteOwn)",
                        "b.Kind == op.FactRoute && !f.has(e, op.ActEnrollOwn)")],
    "inviteNoLimit": [("fold/facts.go",
                       "\tif !f.fits(base.Basis, x.t, n) {\n\t\treturn ErrLimit\n\t}\n\tnode := s.AddNode(base, &spec)",
                       "\tif !b.ByInvite && !f.fits(base.Basis, x.t, n) {\n\t\treturn ErrLimit\n\t}\n\tnode := s.AddNode(base, &spec)")],
    "adoptNoRight": [("fold/facts.go",
                      "\t\tif err := f.adoptRight(x, id); err != nil {\n\t\t\treturn err\n\t\t}",
                      "\t\t_ = f.adoptRight")],
    "adoptPersonalByOther": [("fold/facts.go",
                              "if n.Subject != x.subject || !f.has(x.era, op.ActEnrollOwn) {",
                              "if !f.has(x.era, op.ActEnrollOwn) {")],
    "inviteAsEnroll": [("fold/facts.go",
                        "if !f.coversAll(x.era, op.ActEnroll, b.Owner.Area, tags) {",
                        "if !f.coversAll(x.era, op.ActEnroll, b.Owner.Area, tags) && !f.coversAll(x.era, op.ActInvite, b.Owner.Area, tags) {")],
    "retireKeepsFacts": [("state/ops.go",
                          "\ts.Retract(f, t)\n\ts.retireNodeFacts(f, t)\n",
                          "\ts.Retract(f, t)\n")],
    "adoptEraNoLimit": [("fold/facts.go",
                         "\t\t\tif !f.fits(x.era, x.t, need{nodes: u.Nodes, facts: u.Facts + 1}) {",
                         "\t\t\tif false && !f.fits(x.era, x.t, need{nodes: u.Nodes, facts: u.Facts + 1}) {")],
    "inviteRevives": [("state/ops.go",
                       "\ts.retractInvites(x, t)\n",
                       "\n")],
    "ownerRetireAnyEra": [("fold/facts.go",
                           "\tcase !f.entitled(x, s.Fact(id).Basis):\n",
                           "\tcase !f.entitled(x, s.Fact(id).Basis) && !(n.Personal && n.Subject == x.subject):\n")],
    "foreignEra": [("fold/fold.go",
                    "if f.s.Era(e).Subject != x.subject || !f.s.Alive(e, x.t) {",
                    "if !f.s.Alive(e, x.t) {")],
}


def run(cmd, cwd, timeout, env=None):
    p = subprocess.run(["/usr/bin/perl", "-e", f"alarm {timeout}; exec @ARGV"] + cmd, cwd=cwd,
                       env={**os.environ, "GOMAXPROCS": "4", **(env or {})}, capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def generate(work):
    out = os.path.join(work, "model", "diff_gen.qnt")
    code, log = run(["go", "test", "-count=1", "-run", "TestWriteDifferential", "./fold/"], work, 120,
                    {"WRIT_DIFF_OUT": out})
    if code != 0:
        return None, log[-300:]
    return open(out).read(), ""


def copy_tree(work):
    for d in ("codec", "sig", "op", "merkle", "params", "state", "fold"):
        shutil.copytree(os.path.join(ROOT, d), os.path.join(work, d))
    os.makedirs(os.path.join(work, "model"))
    for f in ("fold.qnt", "difftest.sh", "package.json"):
        shutil.copy(os.path.join(ROOT, "model", f), os.path.join(work, "model", f))
    os.symlink(os.path.join(ROOT, "model", "node_modules"), os.path.join(work, "model", "node_modules"))
    for f in ("go.mod", "go.sum"):
        shutil.copy(os.path.join(ROOT, f), os.path.join(work, f))


def difftest(work):
    code, out = run(["bash", "model/difftest.sh"], work, 2100)
    subprocess.run(["pkill", "-f", work])
    for log in re.findall(r"\(log (\S+)\)$", out, re.M):
        os.remove(log)
    shards = len(re.findall(r"^shard: (clean|failed)", out, re.M))
    failed = set(re.findall(r"^\s+\d+\) (\S+) failed after", out, re.M))
    return shards, failed, out


def caught(edits, quint, quint_only, baseline):
    work = tempfile.mkdtemp(prefix="writ-mut-")
    try:
        copy_tree(work)
        for path, old, new in edits:
            p = os.path.join(work, path)
            text = open(p).read()
            if text.count(old) != 1:
                return f"patch did not apply: {path}"
            open(p, "w").write(text.replace(old, new))
        code, out = run(["go", "vet", "./..."], work, 120)
        if code != 0:
            return "build failed: " + out[-300:]
        if not quint_only:
            code, out = run(["go", "test", "-count=1", "./fold/"], work, 200)
            if code != 0:
                return "caught by Go tests" if re.search(r"^--- FAIL", out, re.M) else "Go tests did not finish: " + out[-300:]
            if not quint:
                return "NOT caught by Go tests"
        module, err = generate(work)
        if module is None:
            return "generation failed: " + err
        if module == baseline:
            return "NOT caught (generated module unchanged)"
        shards, failed, out = difftest(work)
        if shards < 4:
            return "differential test did not finish: " + out[-300:]
        return f"caught by differential test ({len(failed)} failed)" if failed else "NOT caught"
    finally:
        shutil.rmtree(work)


def baseline_module(check):
    work = tempfile.mkdtemp(prefix="writ-base-")
    try:
        copy_tree(work)
        module, err = generate(work)
        if module is None:
            sys.exit("baseline generation failed: " + err)
        if check:
            shards, failed, out = difftest(work)
            if shards < 4 or failed:
                sys.exit("baseline differential test is not clean: " + (", ".join(sorted(failed)) or out[-300:]))
            print("baseline: clean", flush=True)
        return module
    finally:
        shutil.rmtree(work)


if __name__ == "__main__":
    quint_only = "--quint-only" in sys.argv
    quint = quint_only or "--quint" in sys.argv
    names = [a for a in sys.argv[1:] if not a.startswith("--")] or list(MUTANTS)
    baseline = baseline_module("--no-baseline" not in sys.argv) if quint else None
    for name in names:
        print(f"{name}: {caught(MUTANTS[name], quint, quint_only, baseline)}", flush=True)
