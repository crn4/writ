#!/usr/bin/env python3
import fcntl, glob, os, re, shutil, signal, socket, subprocess, sys, tempfile, time

MODEL = os.path.dirname(os.path.abspath(__file__))
TLA = os.path.join(MODEL, "tla")
QUINT = os.path.join(MODEL, "node_modules", ".bin", "quint")
JAVA = os.path.join(os.environ.get("JAVA_HOME") or "/opt/homebrew/opt/openjdk@21", "bin", "java")
PREFIX = "writ-tlc."
CAUGHT = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT, signal.SIGALRM}
ALARM = "alarm shift; exec @ARGV or die \"cannot run $ARGV[0]: $!\\n\""
QUINT_JAVA_ALARM = 340


class Stop(Exception):
    pass


class Exit(Exception):
    def __init__(self, code):
        self.code = code


def usage(why):
    print(why, file=sys.stderr)
    raise Exit(2)


class Signals:
    armed, pending, stopped = True, False, False


def interrupted(signum, frame):
    if Signals.stopped:
        return
    if not Signals.armed:
        Signals.pending = True
        return
    Signals.stopped = True
    raise Stop()


def hold():
    Signals.armed = False
    signal.pthread_sigmask(signal.SIG_BLOCK, CAUGHT)


def release():
    signal.pthread_sigmask(signal.SIG_UNBLOCK, CAUGHT)
    Signals.armed = True
    if Signals.pending and not Signals.stopped:
        Signals.stopped = True
        raise Stop()


def need(*paths):
    for p in paths:
        if not os.path.exists(p):
            usage(f"no {p} (model/setup.sh installs the tools)")


def apalache_jar():
    jars = sorted(glob.glob(os.path.expanduser("~/.quint/apalache-dist-*/apalache/lib/apalache.jar")))
    if not jars:
        usage("no Apalache in ~/.quint (model/setup.sh installs it)")
    return jars[-1]


def sweep():
    for d in glob.glob(os.path.join(tempfile.gettempdir(), PREFIX + "*")):
        lock = os.path.join(d, "lock")
        try:
            if time.time() - os.lstat(d).st_mtime < 60 or os.path.islink(d):
                continue
            fd = os.open(lock, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            shutil.rmtree(d, ignore_errors=True)
            continue
        except OSError:
            continue
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            continue
        else:
            shutil.rmtree(d, ignore_errors=True)
        finally:
            os.close(fd)


def exited(p):
    if p.returncode is not None:
        return p.returncode
    if not hasattr(os, "waitid"):
        return p.poll()
    r = os.waitid(os.P_PID, p.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    if r is None:
        return None
    return r.si_status if r.si_code == os.CLD_EXITED else -r.si_status


def wait(p, timeout):
    deadline = time.monotonic() + timeout
    while True:
        code = exited(p)
        if code is not None or time.monotonic() > deadline:
            return code
        time.sleep(0.1)


def listeners(port, *only):
    try:
        r = subprocess.run(["lsof", *only, "-nP", f"-iTCP:{port}", "-sTCP:LISTEN", "-t"], capture_output=True,
                           text=True, timeout=10)
    except subprocess.TimeoutExpired:
        print("lsof did not answer in 10 s", file=sys.stderr)
        raise Exit(2)
    return r.stdout.split()


class Run:
    def __init__(self):
        self.groups = []
        self.server_proc = None
        self.work = tempfile.mkdtemp(prefix=PREFIX)
        self.lock = os.open(os.path.join(self.work, "lock"), os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        fcntl.flock(self.lock, fcntl.LOCK_EX)
        self.jtmp = os.path.join(self.work, "jtmp")
        os.mkdir(self.jtmp)
        shims = os.path.join(self.work, "bin")
        os.mkdir(shims)
        for name, body in (("mktemp", 'exec /usr/bin/mktemp -d "$TMPDIR/SANY.XXXXXXXXXX"'),
                           ("java", f"exec /usr/bin/perl -e '{ALARM}' {QUINT_JAVA_ALARM} '{JAVA}' \"$@\"")):
            with open(os.path.join(shims, name), "w") as f:
                f.write(f"#!/bin/sh\n{body}\n")
            os.chmod(os.path.join(shims, name), 0o700)
        self.quint_env = dict(os.environ, TMPDIR=self.jtmp, JVM_ARGS="-XX:-UsePerfData",
                              PATH=os.pathsep.join([shims, os.environ.get("PATH", "")]))

    def path(self, name):
        return os.path.join(self.work, name)

    def start(self, cmd, alarm, **kw):
        cmd = ["/usr/bin/perl", "-e", ALARM, str(alarm), *cmd]
        hold()
        try:
            p = subprocess.Popen(cmd, cwd=self.work, start_new_session=True, pass_fds=(self.lock,),
                                 preexec_fn=lambda: signal.pthread_sigmask(signal.SIG_UNBLOCK, CAUGHT), **kw)
            self.groups.append(p)
        finally:
            release()
        return p

    def stop(self, p):
        if p.returncode is None:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except OSError:
                pass
        p.wait()
        if p in self.groups:
            self.groups.remove(p)

    def close(self):
        hold()
        for p in list(self.groups):
            self.stop(p)
        shutil.rmtree(self.work, ignore_errors=True)
        os.close(self.lock)

    def jvm(self, gc_threads, heap):
        return [JAVA, "-XX:-UsePerfData", "-Duser.language=en", "-Duser.country=US", f"-Xmx{heap}", "-XX:+UseParallelGC",
                f"-XX:ParallelGCThreads={gc_threads}",
                f"-Djava.io.tmpdir={self.jtmp}"]

    def free_port(self):
        fixed = os.environ.get("APALACHE_PORT", "")
        if fixed:
            if not (re.fullmatch(r"[0-9]{4,5}", fixed) and 1024 <= int(fixed) <= 65535):
                usage("APALACHE_PORT: 1024 to 65535")
            port = int(fixed)
        else:
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                port = s.getsockname()[1]
        if listeners(port):
            print(f"port {port} is taken; nothing was started", file=sys.stderr)
            raise Exit(2)
        return port

    def server(self, alarm):
        jar = apalache_jar()
        port = self.free_port()
        with open(self.path("server.log"), "w") as log:
            self.server_proc = self.start([*self.jvm(2, "4096m"), "-jar", jar, "server", f"--port={port}"],
                                          alarm=120 + alarm + 30, stdout=log, stderr=log)
        pid = str(self.server_proc.pid)
        deadline = time.monotonic() + 120
        while listeners(port, "-a", "-p", pid) != [pid]:
            if exited(self.server_proc) is not None or time.monotonic() > deadline:
                print(f"Apalache server on port {port} did not start (port taken?); log:",
                      open(self.path("server.log")).read()[-600:], file=sys.stderr)
                raise Exit(2)
            time.sleep(0.2)
        return port

    def quint(self, args, timeout, **kw):
        p = self.start([QUINT, *args], alarm=timeout + 10, env=self.quint_env, **kw)
        code = wait(p, timeout)
        self.stop(p)
        return code

    def compile(self, args, tla_file, timeout):
        port = self.server(timeout)
        with open(tla_file, "w") as out, open(self.path("compile.log"), "w") as log:
            code = self.quint(["compile", "--target=tlaplus", f"--server-endpoint=localhost:{port}", *args], timeout,
                              stdout=out, stderr=log)
        self.stop(self.server_proc)
        if code != 0 or not re.search(r"^q_inv ==", open(tla_file).read(), re.M):
            print(f"quint compile failed ({f'no answer in {timeout} s' if code is None else code})",
                  open(self.path("compile.log")).read()[-1500:], sep="\n")
            raise Exit(1)
        for f in ("Apalache.tla", "Variants.tla"):
            shutil.copy(os.path.join(TLA, f), self.work)

    def tlc(self, args, workers, heap, sec, log_path):
        with open(log_path, "w") as log:
            t = self.start([*self.jvm(workers, heap), "-cp", os.path.join(TLA, "tla2tools.jar"), "tlc2.TLC",
                            "-workers", str(workers), "-deadlock", "-metadir", self.path("meta"), *args],
                           alarm=sec + 30, stdout=log, stderr=subprocess.STDOUT)
            code = wait(t, sec)
        self.stop(t)
        return code, code is None


def number(a, lo, hi, what):
    if not re.fullmatch(r"[0-9]{1,6}", a) or not lo <= int(a) <= hi:
        usage(f"{what}: {lo} to {hi}")
    return int(a)


def ident(a, what):
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", a):
        usage(f"{what}: a Quint name")
    return a


def workers_env():
    return number(os.environ.get("TLC_WORKERS", "4"), 1, 8, "TLC_WORKERS")


def variables(tla_file, m, prefix):
    lines, names = open(tla_file).read().splitlines(), []
    blocks = [i for i, line in enumerate(lines) if line.startswith("VARIABLE")]
    for i in blocks:
        names += [l.strip() for l in lines[i + 1:i + 7] if re.fullmatch(r"  " + prefix + r"[A-Za-z]+", l)]
    names = list(dict.fromkeys(names))
    if not blocks or len(names) != len(blocks) or prefix + "narrowing" not in names:
        keep = os.path.join(TLA, m + ".tla")
        shutil.copy(tla_file, keep)
        print(f"cannot read the variables of {m}: {len(names)} names for {len(blocks)} blocks"
              f"{'' if prefix + 'narrowing' in names else ', no narrowing'}; module {keep}", file=sys.stderr)
        raise Exit(1)
    return ",".join(names)


def count(text):
    return int(re.sub(r"[^0-9]", "", text))


def verdict(m, log, code, limit, counters, show, n, strip=None):
    text = open(log, errors="replace").read()
    print("exit=" + ("142 (time limit)" if limit else str(code)))
    for l in [l for l in text.splitlines() if re.search(show, l)][:n]:
        print(re.sub(strip, "", l) if strip else l)
    violated = re.search(r"is violated", text) is not None
    if m.startswith("v_"):
        print(f"{m}: caught" if violated else f"{m}: NOT caught; log {log}")
        return 0 if violated else 1
    if violated:
        print(f"{m}: VIOLATED; log {log}")
        return 1
    errors = len(re.findall(r"^Error:", text, re.M))
    if errors:
        print(f"{m}: {errors} errors from TLC; log {log}")
        return 1
    found = re.findall(counters, text, re.M)
    if not found:
        print(f"{m}: no counters from TLC (TLC prints counters once a minute); log {log}")
        return 1
    if not limit and code != 0:
        print(f"{m}: TLC failed (exit {code}); log {log}")
        return 1
    last = [count(x) for x in (found[-1] if isinstance(found[-1], tuple) else (found[-1],))]
    if min(last) == 0:
        print(f"{m}: zero counters from TLC ({', '.join(map(str, last))}); log {log}")
        return 1
    print(f"{m}: clean, counters {', '.join(map(str, last))}")
    return 0


def sim(run, args):
    if not 3 <= len(args) <= 5:
        usage("usage: tlcsim.sh <module> <depth> <seconds> [init] [extra invariants, comma-separated]")
    m = ident(args[0], "module")
    d = number(args[1], 1, 1000, "depth")
    sec = number(args[2], 1, 86400, "seconds")
    if not m.startswith("v_") and sec < 70:
        usage("seconds: at least 70 for a clean module")
    init = ident(args[3] if len(args) > 3 and args[3] else "init", "init")
    extra = [ident(x, "invariant") for x in args[4].split(",")] if len(args) > 4 and args[4] else []
    w = workers_env()
    need(os.path.join(MODEL, m + ".qnt"), QUINT, JAVA, os.path.join(TLA, "tla2tools.jar"),
         os.path.join(TLA, "Apalache.tla"), os.path.join(TLA, "Variants.tla"))
    tla_file = run.path(m + ".tla")
    run.compile([f"--init={init}", "--invariant=" + ",".join(["allInvS", "antitoneStep", *extra]),
                 os.path.join(MODEL, m + ".qnt")], tla_file, 120)
    p = m + "_foldv_"
    v = variables(tla_file, m, p)
    with open(run.path(f"MS_{m}.tla"), "w") as f:
        f.write(f"---- MODULE MS_{m} ----\nEXTENDS {m}\n"
                f"Antitone == [][{p}narrowing' => {p}flows' \\subseteq {p}flows]_<<{v}>>\n====\n")
    invs = ["invRouteDns", "invPools", "invRevoke", "invIrreversible", "invRevokedNoEras", "invPersonal",
            "invAuthority", "invDepth", "invLimits", "invRetired", *extra]
    with open(run.path(f"MS_{m}.cfg"), "w") as f:
        f.write("INIT q_init\nNEXT q_step\nPROPERTY Antitone\nINVARIANT" + "".join(" " + p + i for i in invs) + "\n")
    log = os.path.join(TLA, f"sim-{m}-{d}-{init}.log")
    code, limit = run.tlc(["-simulate", "-depth", str(d), f"MS_{m}.tla"], w, "4g", sec, log)
    return verdict(m, log, code, limit, r"^Progress: ([0-9]+) states checked, ([0-9]+) traces generated",
                   r"is violated|exception|traces generated|Finished in", 4, r"cleanv_foldv_|v_[A-Za-z]+_foldv_")


def mc(run, args):
    if len(args) != 4:
        usage("usage: tlc.sh <module> <K> <TM> <seconds>")
    m = ident(args[0], "module")
    k = number(args[1], 0, 1000, "K")
    tm = number(args[2], 0, 1000, "TM")
    sec = number(args[3], 1, 86400, "seconds")
    w = workers_env()
    need(os.path.join(MODEL, m + ".qnt"), QUINT, JAVA, os.path.join(TLA, "tla2tools.jar"),
         os.path.join(TLA, "Apalache.tla"), os.path.join(TLA, "Variants.tla"))
    tla_file = run.path(m + ".tla")
    run.compile(["--invariant=allInvS,antitoneStep", os.path.join(MODEL, m + ".qnt")], tla_file, 120)
    p = m + "_foldv_"
    v = variables(tla_file, m, p)
    with open(run.path(f"MC_{m}.tla"), "w") as f:
        f.write(f"---- MODULE MC_{m} ----\nEXTENDS {m}\nBound == {p}nextId <= {k} /\\ {p}t <= {tm}\n"
                f"InvS == {p}allInvS\nAntitone == [][{p}narrowing' => {p}flows' \\subseteq {p}flows]_<<{v}>>\n====\n")
    with open(run.path(f"MC_{m}.cfg"), "w") as f:
        f.write("INIT q_init\nNEXT q_step\nINVARIANT InvS\nPROPERTY Antitone\nCONSTRAINT Bound\n")
    log = os.path.join(TLA, f"run-{m}-{k}-{tm}.log")
    code, limit = run.tlc(["-cleanup", f"MC_{m}.tla"], w, "6g", sec, log)
    return verdict(m, log, code, limit, r"([0-9][0-9.,' \u00a0\u202f\u2019]*) distinct states found",
                   r"violated|Error:|exception|distinct states|depth of|Finished|No error", 8)


def simb(run, args):
    if len(args) not in (4, 5) or not all(re.fullmatch(r"[0-9]{1,6}", a) for a in args[2:]):
        usage("usage: tlcsimb.sh <file.qnt> <module> <depth> <seconds> [workers]")
    f, m = os.path.join(MODEL, args[0]), args[1]
    d, sec, w = int(args[2]), int(args[3]), int(args[4]) if len(args) == 5 else 4
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", m) or not 1 <= d <= 1000 or not 1 <= w <= 8 or not 1 <= sec <= 86400:
        usage("module: a Quint module name; depth 1 to 1000; workers 1 to 8; seconds 1 to 86400")
    if not m.startswith("m") and sec < 70:
        usage("seconds: at least 70 for a clean module")
    if not os.path.exists(f):
        usage(f"no {f}")
    need(QUINT, JAVA, os.path.join(TLA, "tla2tools.jar"), os.path.join(TLA, "Apalache.tla"),
         os.path.join(TLA, "Variants.tla"))
    run.compile([f"--main={m}", "--invariant=inv", f], run.path(m + ".tla"), 300)
    with open(run.path(m + ".cfg"), "w") as cfg:
        cfg.write("INIT q_init\nNEXT q_step\nINVARIANT q_inv\n")
    code, limit = run.tlc(["-simulate", "-depth", str(d), m + ".tla"], w, "2g", sec, run.path("sim.log"))
    text = open(run.path("sim.log")).read()
    progress = re.findall(r"^Progress: ([0-9]+) states checked, ([0-9]+) traces generated", text, re.M)
    states, traces = map(int, progress[-1]) if progress else (0, 0)
    violated = "Invariant q_inv is violated" in text
    errors = len(re.findall(r"^Error:", text, re.M))
    keep = os.path.join(TLA, f"simb-{m}-{d}.log")
    if m.startswith("m"):
        if violated:
            print(f"{m}: caught, inv violated (exit {code}; {states} states, {traces} traces counted)")
            return 0
        shutil.copy(run.path("sim.log"), keep)
        print(f"{m}: NOT caught (exit {code}, {states} states, {traces} traces); log {keep}")
        return 1
    if limit and not violated and errors == 0 and states > 0 and traces > 0:
        print(f"{m}: clean, {states} states, {traces} traces in {sec} s, depth {d}, {w} workers")
        return 0
    shutil.copy(run.path("sim.log"), keep)
    print(f"{m}: FAILED (exit {code}, violated {violated}, {errors} errors, {states} states, {traces} traces); log {keep}")
    return 1


def fetch(run, args):
    if args:
        usage("usage: tlcrun.py fetch")
    need(QUINT, JAVA, os.path.join(MODEL, "cleanv.qnt"))
    port = run.free_port()
    run.quint(["compile", "--target=tlaplus", f"--server-endpoint=localhost:{port}", os.path.join(MODEL, "cleanv.qnt")],
              300, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    apalache_jar()
    return 0


def main():
    commands = {"sim": sim, "mc": mc, "simb": simb, "fetch": fetch}
    if len(sys.argv) < 2 or sys.argv[1] not in commands:
        print("usage: tlcrun.py <sim|mc|simb|fetch> ARGS", file=sys.stderr)
        sys.exit(2)
    for s in CAUGHT:
        signal.signal(s, interrupted)
    code, run = 130, None
    try:
        try:
            sweep()
            hold()
            run = Run()
            release()
            code = commands[sys.argv[1]](run, sys.argv[2:])
            hold()
        except Exit as e:
            hold()
            code = e.code
        except BaseException:
            hold()
            raise
    except Stop:
        code = 130
    finally:
        hold()
        if run:
            run.close()
    sys.exit(code)


if __name__ == "__main__":
    main()
