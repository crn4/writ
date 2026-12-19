#!/bin/sh
# usage: tlcsimb.sh <file.qnt> <module> <depth> <seconds> [workers]
# TLC -simulate of a small model's invariant inv (budget.qnt and the like); tlcsim.sh stays the tool for fold.
# FILE is relative to model/ or absolute. A clean module runs until the time limit (70 to 86400 seconds: TLC prints its
# counters once a minute) and passes only with states and traces counted; a module whose name starts with m (a mutant)
# passes only when TLC reports inv violated. Exit 0 when the verdict is as expected, 1 otherwise, 2 on a usage or setup
# error, 130 when interrupted (INT, TERM, HUP, QUIT, ALRM).
# The script starts its own Apalache server and TLC, each in its own process group with java.io.tmpdir in a temporary
# directory and its own alarm, and stops only those groups; quint compile connects to that server. TLCSIMB_PORT fixes
# the server's port.
exec python3 -I - "$(dirname "$0")" "$@" <<'PY'
import glob, os, re, shutil, signal, socket, subprocess, sys, tempfile, time

model, args = os.path.abspath(sys.argv[1]), sys.argv[2:]


def usage(why):
    print(why, file=sys.stderr)
    sys.exit(2)


if len(args) not in (4, 5) or not all(re.fullmatch(r"[0-9]{1,6}", a) for a in args[2:]):
    usage("usage: tlcsimb.sh <file.qnt> <module> <depth> <seconds> [workers]")
F, M = os.path.join(model, args[0]), args[1]
D, SEC, W = int(args[2]), int(args[3]), int(args[4]) if len(args) == 5 else 4
if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", M) or not 1 <= D <= 1000 or not 1 <= W <= 8 or not 1 <= SEC <= 86400:
    usage("module: a Quint module name; depth 1 to 1000; workers 1 to 8; seconds 1 to 86400")
if not M.startswith("m") and SEC < 70:
    usage("seconds: at least 70 for a clean module")
fixed = os.environ.get("TLCSIMB_PORT", "")
if fixed and not (re.fullmatch(r"[0-9]{4,5}", fixed) and 1024 <= int(fixed) <= 65535):
    usage("TLCSIMB_PORT: 1024 to 65535")
java = os.path.join(os.environ.get("JAVA_HOME") or "/opt/homebrew/opt/openjdk@21", "bin", "java")
quint = os.path.join(model, "node_modules", ".bin", "quint")
tla = os.path.join(model, "tla")
jars = sorted(glob.glob(os.path.expanduser("~/.quint/apalache-dist-*/apalache/lib/apalache.jar")))
for need in (F, java, quint, os.path.join(tla, "tla2tools.jar"), os.path.join(tla, "Apalache.tla"), os.path.join(tla, "Variants.tla")):
    if not os.path.exists(need):
        usage(f"no {need}" + ("" if need == F else " (model/setup.sh installs the tools)"))
if not jars:
    usage("no Apalache in ~/.quint (model/setup.sh installs it)")


class Stop(Exception):
    pass


def interrupted(signum, frame):
    raise Stop()


caught = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT, signal.SIGALRM}
for s in caught:
    signal.signal(s, interrupted)
groups = []
work = None


def start(cmd, alarm=None, **kw):
    if alarm:
        cmd = ["/usr/bin/perl", "-e", "alarm shift; exec @ARGV", str(alarm), *cmd]
    signal.pthread_sigmask(signal.SIG_BLOCK, caught)
    try:
        p = subprocess.Popen(cmd, cwd=work, start_new_session=True,
                             preexec_fn=lambda: signal.pthread_sigmask(signal.SIG_UNBLOCK, caught), **kw)
        groups.append(p)
    finally:
        signal.pthread_sigmask(signal.SIG_UNBLOCK, caught)
    return p


def stop(p):
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except OSError:
        pass
    p.wait()
    if p in groups:
        groups.remove(p)


def listeners(port, *only):
    r = subprocess.run(["lsof", *only, "-nP", f"-iTCP:{port}", "-sTCP:LISTEN", "-t"], capture_output=True, text=True)
    return r.stdout.split()


def run():
    jtmp = os.path.join(work, "jtmp")
    os.mkdir(jtmp)
    if fixed:
        port = int(fixed)
    else:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
    if listeners(port):
        print(f"port {port} is taken; nothing was started", file=sys.stderr)
        return 2
    with open(os.path.join(work, "server.log"), "w") as log:
        server = start([java, "-XX:-UsePerfData", "-Xmx4096m", "-XX:+UseParallelGC", "-XX:ParallelGCThreads=2", f"-Djava.io.tmpdir={jtmp}",
                        "-jar", jars[-1], "server", f"--port={port}"], alarm=120 + 300 + 30, stdout=log, stderr=log)
    deadline = time.monotonic() + 120
    while listeners(port, "-a", "-p", str(server.pid)) != [str(server.pid)]:
        if server.poll() is not None or time.monotonic() > deadline:
            print(f"Apalache server on port {port} did not start (port taken?); log:", open(os.path.join(work, "server.log")).read()[-600:], file=sys.stderr)
            return 2
        time.sleep(0.2)
    tla_file = os.path.join(work, M + ".tla")
    with open(tla_file, "w") as out, open(os.path.join(work, "compile.log"), "w") as log:
        p = start([quint, "compile", "--target=tlaplus", f"--main={M}", "--invariant=inv", f"--server-endpoint=localhost:{port}", F],
                  stdout=out, stderr=log)
        try:
            code = p.wait(timeout=300)
        except subprocess.TimeoutExpired:
            code = "no answer in 300 s"
    stop(p)
    stop(server)
    if code != 0 or not re.search(r"^q_inv ==", open(tla_file).read(), re.M):
        print(f"{M}: quint compile failed ({code})", open(os.path.join(work, "compile.log")).read()[-1500:], sep="\n")
        return 1
    for f in ("Apalache.tla", "Variants.tla"):
        shutil.copy(os.path.join(tla, f), work)
    with open(os.path.join(work, M + ".cfg"), "w") as cfg:
        cfg.write("INIT q_init\nNEXT q_step\nINVARIANT q_inv\n")
    with open(os.path.join(work, "sim.log"), "w") as log:
        t = start([java, "-XX:-UsePerfData", "-XX:+UseParallelGC", f"-XX:ParallelGCThreads={W}", "-Xmx2g", f"-Djava.io.tmpdir={jtmp}",
                   "-cp", os.path.join(tla, "tla2tools.jar"), "tlc2.TLC", "-simulate", "-depth", str(D), "-workers", str(W),
                   "-deadlock", "-metadir", os.path.join(work, "meta"), M + ".tla"], alarm=SEC + 30, stdout=log,
                  stderr=subprocess.STDOUT)
        try:
            code, limit = t.wait(timeout=SEC), False
        except subprocess.TimeoutExpired:
            code, limit = None, True
    stop(t)
    text = open(os.path.join(work, "sim.log")).read()
    progress = re.findall(r"^Progress: ([0-9]+) states checked, ([0-9]+) traces generated", text, re.M)
    states, traces = map(int, progress[-1]) if progress else (0, 0)
    violated = "Invariant q_inv is violated" in text
    errors = len(re.findall(r"^Error:", text, re.M))
    keep = os.path.join(tla, f"simb-{M}-{D}.log")
    if M.startswith("m"):
        if violated:
            print(f"{M}: caught, inv violated (exit {code}; {states} states, {traces} traces counted)")
            return 0
        shutil.copy(os.path.join(work, "sim.log"), keep)
        print(f"{M}: NOT caught (exit {code}, {states} states, {traces} traces); log {keep}")
        return 1
    if limit and not violated and errors == 0 and states > 0 and traces > 0:
        print(f"{M}: clean, {states} states, {traces} traces in {SEC} s, depth {D}, {W} workers")
        return 0
    shutil.copy(os.path.join(work, "sim.log"), keep)
    print(f"{M}: FAILED (exit {code}, violated {violated}, {errors} errors, {states} states, {traces} traces); log {keep}")
    return 1


code = 130
try:
    work = tempfile.mkdtemp(prefix="writ-tlcsimb.")
    code = run()
except Stop:
    pass
finally:
    signal.pthread_sigmask(signal.SIG_BLOCK, caught)
    for p in list(groups):
        stop(p)
    if work:
        shutil.rmtree(work, ignore_errors=True)
sys.exit(code)
PY
