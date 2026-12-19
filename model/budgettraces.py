"""Traces of budget.qnt for fold's TestBudgetTraces.

usage: python3 model/budgettraces.py [--check] [--threads=N]

Without flags: runs quint on cleanb (CLEAN traces without a violation) and on every m* module of budget.qnt (the
first trace that violates inv), each under a hard time limit with its process group killed, and writes
fold/testdata/budget_traces.json with the sha256 of budget.qnt and of this script.
--check: no quint; fails when the JSON was made from another budget.qnt or another version of this script, or
lacks a trace of a mutant.
"""

import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
MODEL = os.path.join(HERE, "budget.qnt")
OUT = os.path.join(HERE, "..", "fold", "testdata", "budget_traces.json")
SEED = "0x2"
STEPS = 14
SAMPLES = 20000
CLEAN = 16
LIMIT = 900


def source():
    h = hashlib.sha256()
    for p in (MODEL, os.path.abspath(__file__)):
        h.update(open(p, "rb").read())
    return h.hexdigest()


def mutants():
    return re.findall(r"^module (m[A-Za-z0-9]+) \{", open(MODEL).read(), re.M)


def run(args, limit):
    p = subprocess.Popen(args, cwd=HERE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
    try:
        out, _ = p.communicate(timeout=limit)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.communicate()
        sys.exit(f"quint {' '.join(args[3:5])}: no answer in {limit} s")
    return p.returncode, out


def quint(main, itf, threads, extra):
    return run(["npx", "quint", "run", f"--main={main}", "--invariant=inv", f"--max-steps={STEPS}", f"--max-samples={SAMPLES}",
                f"--n-threads={threads}", "--backend=rust", f"--seed={SEED}", f"--out-itf={itf}", *extra, MODEL], LIMIT)


def val(v):
    if isinstance(v, dict):
        if "#bigint" in v:
            return int(v["#bigint"])
        if "#tup" in v:
            return [val(x) for x in v["#tup"]]
        if "#set" in v:
            return sorted((val(x) for x in v["#set"]), key=json.dumps)
        if "#map" in v:
            return [[val(k), val(x)] for k, x in v["#map"]]
        return {k: val(x) for k, x in v.items() if not k.startswith("#")}
    if isinstance(v, list):
        return [val(x) for x in v]
    return v


def field(state, name):
    for k, v in state.items():
        if k.endswith("::" + name) or k == name:
            return val(v)
    raise KeyError(name)


def step(last):
    if last["era"] in ("tick", "grant", "revoke"):
        return {"kind": last["era"]}
    return {"kind": "act", "key": last["key"], "era": last["era"], "big": last["big"]}


def convert(path, name):
    states = json.load(open(path))["states"]
    out = []
    for i, s in enumerate(states):
        entry = {"now": field(s, "now"), "spec": field(s, "spec")}
        if i + 1 < len(states):
            entry["next"] = step(field(states[i + 1], "last"))
        out.append(entry)
    return {"name": name, "states": out}


def generate(threads):
    work = tempfile.mkdtemp(prefix="writ-budget-")
    try:
        code, out = quint("cleanb", os.path.join(work, "clean_{seq}.itf.json"), threads, [f"--n-traces={CLEAN}"])
        if code != 0 or "[ok]" not in out:
            sys.exit(f"cleanb: exit {code}, no [ok]:\n{out[-2000:]}")
        traces = []
        for i in range(CLEAN):
            p = os.path.join(work, f"clean_{i}.itf.json")
            if not os.path.exists(p):
                sys.exit(f"cleanb: {CLEAN} traces asked, no {os.path.basename(p)}")
            traces.append(convert(p, f"clean_{i}"))
        names = mutants()
        for m in names:
            code, out = quint(m, os.path.join(work, m + "_{seq}.itf.json"), threads, [])
            p = os.path.join(work, f"{m}_0.itf.json")
            if code == 0 or "[violation]" not in out or not os.path.exists(p):
                sys.exit(f"{m}: exit {code}, the model's mutant was not caught:\n{out[-2000:]}")
            traces.append(convert(p, m))
            print(f"{m}: violation in {len(traces[-1]['states']) - 1} steps")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    with open(OUT, "w") as f:
        json.dump({"source": source(), "mutants": names, "traces": traces}, f, separators=(",", ":"))
        f.write("\n")
    print(f"{len(traces)} traces ({CLEAN} clean, {len(names)} mutants), {sum(len(t['states']) - 1 for t in traces)} steps")


def check():
    try:
        data = json.load(open(OUT))
    except (OSError, ValueError) as e:
        sys.exit(f"{OUT}: {e}")
    names = {t["name"] for t in data.get("traces", [])}
    missing = [m for m in mutants() if m not in names] + [f"clean_{i}" for i in range(CLEAN) if f"clean_{i}" not in names]
    if data.get("source") != source() or sorted(data.get("mutants", [])) != sorted(mutants()) or missing:
        sys.exit(f"fold/testdata/budget_traces.json does not match model/budget.qnt (missing: {missing or 'none'}); "
                 "run python3 model/budgettraces.py")
    print(f"budget traces: {len(names)} traces match budget.qnt")


if __name__ == "__main__":
    flags = sys.argv[1:]
    threads = 4
    for f in flags:
        if f.startswith("--threads="):
            threads = int(f.split("=", 1)[1])
            if not 1 <= threads <= 8:
                sys.exit("--threads: 1 to 8")
        elif f != "--check":
            sys.exit(__doc__)
    if "--check" in flags:
        check()
    else:
        generate(threads)
