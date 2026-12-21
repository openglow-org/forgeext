#!/usr/bin/env python3
# Copyright 2026 514 LLC d/b/a OpenGlow
# Written by Scott Wiederhold
# SPDX-License-Identifier: MIT

"""Integration test of the author's kit (sdk/) against the real host, as root.

Each of the kit's service clients runs as a package's service under `forgeext
run`, in the sandbox a package gets on the image: sdk/python/ffx.py in a
Python package, sdk/sh/ffx.sh in a shell package (it speaks through the
image's curl), and sdk/c/ffx.h built static into a native package. The
Python client asks the host what a package asks - itself, its hold raised,
read and cleared, a machine route it holds and one it does not, a path there
is none of, its settings and the events poll; the shell and C clients ask
for themselves and raise a hold, their one POST (the C one also asks the
machine's mode). Each writes what it was told into its data directory,
where the test reads it.

The Python and the C package also have a page, so their services answer the
page's calls (ffx.serve(), ffx_serve_one()): the test makes those calls the
way the panel relays them, with `forgeext call`, and holds the command to
its closed form, the refusals to their words, a frozen service to its own
answer until it thaws, a disabled package to the host's refusal until it is
enabled again, and the socket to being the host's and gone with the service.

In network and mount namespaces of its own, with the image's deny rules
loaded and a stand-in for forgectrl's read-only routes on loopback.

Needs root, cgroup v2, nft, ip, unshare, curl, a C compiler (CC, default cc),
fwup (FWUP), the built forgeext (FORGEEXT), and the rule file (FFX_RULES).
Exits 77 without them.
"""
import http.server
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SDK = os.path.join(HERE, "..", "sdk")
FORGEEXT = os.environ.get("FORGEEXT") or os.path.join(HERE, "..", "build", "forgeext")
FWUP = os.environ.get("FWUP") or shutil.which("fwup")
NFT = os.environ.get("NFT") or shutil.which("nft") or "/usr/sbin/nft"
CC = os.environ.get("CC") or "cc"
RULES = os.environ.get("FFX_RULES") or os.path.join(HERE, "..", "..", "forgefirm", "meta-forgefirm", "recipes-forgefirm",
                                                    "forgefirm-sandbox", "files", "ffx.nft")
MKFFX = os.path.join(HERE, "..", "tools", "mkffx.sh")
CG_PARENT = "/sys/fs/cgroup/forgeext-sdk-test"
SKIP = 77

# A package with no page that answers M161 in a job: its service is asked POST /mcode on the same socket a
# page's calls use.
MC_SERVICE = r'''
import os, sys
sys.path.insert(0, os.path.join(os.environ["FFX_PKG"], "lib"))
import ffx
check = {"done": False}
def handle(method, path, body):
    if method == "POST" and path == "/mcode":
        w = body.get("words", {})
        if w.get("P") == 2:
            raise ffx.CallError(409, "the exhaust did not start")
        if "R" in w:
            return {"message": "focused", "z": "low" if w["R"] < 0 else w["R"]}
        return {"message": "M%d done with %s" % (body.get("code"), ",".join("%s=%s" % kv for kv in sorted(w.items())))}
    if method == "GET" and path == "/wizard":
        return dict(check, title="The exhaust check")
    if method == "POST" and path == "/wizard/start":
        return {"log": ["looking for the exhaust"], "phase": "asking", "progress": 50,
                "prompt": {"kind": "confirm", "id": "fan", "text": "Is the exhaust fan running?"}}
    if method == "POST" and path == "/wizard/answer":
        check["done"] = body.get("id") == "fan" and body.get("answer") == "yes"
        return {"result": {"ok": check["done"], "summary": "the exhaust runs" if check["done"] else "no exhaust"}}
    if method == "POST" and path == "/wizard/abort":
        return {}
    raise ffx.CallError(404, "no such call")
ffx.serve(handle)
'''

PY_SERVICE = r'''
import json, os, socket, stat, sys, time
sys.path.insert(0, os.path.join(os.environ["FFX_PKG"], "lib"))
import ffx
out = {}
def handle(method, path, body):
    if path == "/echo":
        return {"method": method, "path": path, "body": body}
    if path == "/refuse":
        raise ffx.CallError(409, "not now")
    if path == "/z":
        return {"z": "x"}
    if path == "/big":
        return "x" * 70000
    if path == "/me":
        return ffx.me()["id"]
    raise ValueError("there is no " + path)
ffx.serve(handle, background=True)
def fds():
    r = {}
    for n in (3, 4, 5):
        try:
            r[str(n)] = "socket" if stat.S_ISSOCK(os.fstat(n).st_mode) else "other"
        except OSError:
            r[str(n)] = "closed"
    return r
def listening():
    s = socket.socket(fileno=os.dup(4))
    try:
        return s.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
    finally:
        s.close()
out["call_env"] = os.environ.get("FFX_CALL_FD")
def note(name, fn):
    try:
        out[name] = ["ok", fn()]
    except ffx.ApiError as e:
        out[name] = ["refused", e.status, e.words]
    except Exception as e:
        out[name] = ["broke", repr(e)]
note("self", ffx.me)
note("mode", ffx.machine.mode)
note("settings", ffx.settings)
note("set", lambda: ffx.set_settings(threshold=7))
note("set_bad", lambda: ffx.set_settings(threshold=700))
note("raise", lambda: ffx.hold(True, "from ffx.py"))
note("hold", ffx.hold_state)
note("clear", lambda: ffx.hold(False))
note("events", ffx.events)
note("camera", lambda: len(ffx.camera("head")))
note("jog", lambda: ffx.jog(x=1))
note("ask", ffx.button_ask)
note("ask_end", ffx.button_ask_end)
note("nowhere", lambda: ffx.call("GET", "/v0/nowhere"))
note("post_empty", lambda: ffx.request("POST", "/v0/self")[0])
note("program", lambda: ffx.write_program("p.gcode", "G21\n"))
note("program_dir", lambda: ffx.write_program("../p.gcode", "G21\n"))
note("fds", fds)
note("listening", listening)
d = os.environ["FFX_DATA"]
with open(os.path.join(d, "report.json.new"), "w") as f:
    json.dump(out, f)
os.rename(os.path.join(d, "report.json.new"), os.path.join(d, "report.json"))
while True:
    time.sleep(60)
'''

SH_SERVICE = r'''#!/bin/sh
. "$FFX_PKG/lib/ffx.sh"
r="$FFX_DATA/report.txt.new"
: > "$r"
ffx_get /v0/self > /dev/null; echo "self $? $FFX_STATUS $FFX_BODY" >> "$r"
ffx_hold 1 "from ffx.sh" > /dev/null; echo "raise $? $FFX_STATUS $FFX_BODY" >> "$r"
ffx_hold 1 'a "quoted" \ reason' > /dev/null; echo "raise_quoted $? $FFX_STATUS $FFX_BODY" >> "$r"
mv "$r" "$FFX_DATA/report.txt"
while true; do sleep 60; done
'''

failures = []
facts = {"armed": False}


def check(ok, what, *args):
    text = what % args if args else what
    print("  %s  %s" % ("ok  " if ok else "FAIL", text), flush=True)
    if not ok:
        failures.append(text)


class Forgectrl(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = {"/cool/status": {"armed": facts["armed"]},
                "/mode": {"mode": "grbl", "controller": "running", "motion": "verified"},
                "/status": {"diag": False, "state": "idle"},
                "/update/status": {"running": False}}.get(self.path)
        if body is None:
            self.send_error(404)
            return
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        """An ask for a press, as forgectrl answers one and its withdrawal."""
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path, _, query = self.path.partition("?")
        if path != "/button/ask":
            self.send_error(404)
            return
        data = json.dumps({"state": "ended" if "end=1" in query.split("&") else "ready"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


def cg_frozen(id_):
    try:
        with open(os.path.join(CG_PARENT, id_, "cgroup.events")) as f:
            return "frozen 1" in f.read()
    except OSError:
        return False


def wait_for(cond, seconds, poll=0.25):
    end = time.time() + seconds
    while time.time() < end:
        v = cond()
        if v:
            return v
        time.sleep(poll)
    return None


def main():
    if os.environ.get("FFX_SDK_NS") != "1":
        missing = [t for t in ("unshare", "ip", "curl", CC) if not shutil.which(t)]
        need = {"forgeext": os.path.isfile(FORGEEXT), "fwup": bool(FWUP), "nft": os.path.isfile(NFT), "rules": os.path.isfile(RULES),
                "cgroup v2": os.path.isfile("/sys/fs/cgroup/cgroup.controllers")}
        if os.geteuid() != 0 or missing or not all(need.values()):
            print("skipped: needs root and %s; tools missing: %s" % ([k for k, v in need.items() if not v], missing))
            return SKIP
        os.execvpe("unshare", ["unshare", "-n", "-m", sys.executable, os.path.abspath(__file__)], dict(os.environ, FFX_SDK_NS="1"))

    top = tempfile.mkdtemp(prefix="forgeext-sdk.")
    os.chmod(top, 0o755)
    root, run_dir, conf, safe = (os.path.join(top, n) for n in ("root", "run", "forgefirm.conf", "ext-safe"))
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    # Shared, as the image's root mount is: the host starts no service where a namespace would keep the mounts.
    subprocess.run(["mount", "--make-rshared", "/"], check=True)
    subprocess.run([NFT, "-f", RULES], check=True)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Forgectrl)
    fport = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    os.makedirs(CG_PARENT, exist_ok=True)
    with open(CG_PARENT + "/cgroup.subtree_control", "w") as f:
        f.write("+cpu +memory +pids")
    with open(CG_PARENT + "/cpu.idle", "w") as f:       # an idle group, as the image's ffx is
        f.write("1")

    def fx(*args):
        p = subprocess.run([FORGEEXT, "--root", root, "--fwup", FWUP, "--nft", NFT, "--no-reserve"] + list(args),
                           capture_output=True, text=True)
        try:
            return json.loads(p.stdout)
        except ValueError:
            return {"ok": None, "error": p.stdout[:200] + p.stderr[:200]}

    def package(id_, runtime, exe, files, caps, grants, settings=None):
        if "ui" in caps:
            files = dict(files, **{"ui/index.html": "<!doctype html><title>%s</title>\n" % id_})
        d = os.path.join(top, "src-" + id_)
        m = {"manifest": 1, "id": id_, "name": id_, "version": "1.0.0", "author": "Test", "license": "MIT", "api": "0.1",
             "runtime": runtime, "service": {"exec": exe}, "capabilities": list(caps)}
        if settings:
            m["settings"] = settings
        os.makedirs(d)
        with open(os.path.join(d, "manifest.json"), "w") as f:
            f.write(json.dumps(m, indent=1) + "\n")
        for rel, src in files.items():
            p = os.path.join(d, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            if isinstance(src, bytes) or os.path.isfile(str(src)):
                shutil.copyfile(src, p) if not isinstance(src, bytes) else open(p, "wb").write(src)
            else:
                with open(p, "w") as f:
                    f.write(src)
            os.chmod(p, 0o755 if rel == exe else 0o644)
        out = os.path.join(top, id_ + ".ffx")
        subprocess.run(["sh", MKFFX, d, out], check=True, capture_output=True, env=dict(os.environ, FWUP=FWUP))
        r = fx("install", out, "--consent-unverified", *[a for g in grants for a in ("--grant", g)])
        check(r.get("ok") is True, "installed %s: %s", id_, r.get("error", ""))

    print("three packages, one for each of the kit's clients")
    native = os.path.join(top, "sdk-native")
    b = subprocess.run([CC, "-static", "-O2", "-Wall", "-Wextra", "-Werror", "-o", native, os.path.join(HERE, "sdk_native.c")],
                       capture_output=True, text=True)
    check(b.returncode == 0, "ffx.h builds static with -Wall -Wextra -Werror: %s", b.stderr[-300:])
    package("org.example.sdkpy", "python", "bin/run.py", {"bin/run.py": PY_SERVICE, "lib/ffx.py": os.path.join(SDK, "python", "ffx.py")},
            caps=["hold", "machine.read", "settings.own", "events", "ui", "button"], grants=["hold", "button"],
            settings={"threshold": {"type": "number", "default": 40, "min": 0, "max": 100}})
    package("org.example.sdksh", "shell", "bin/run.sh", {"bin/run.sh": SH_SERVICE, "lib/ffx.sh": os.path.join(SDK, "sh", "ffx.sh")},
            caps=["hold"], grants=["hold"])
    package("org.example.sdkc", "native", "bin/run", {"bin/run": native}, caps=["hold", "machine.read", "ui"], grants=["hold"])
    mc_files = {"bin/run.py": MC_SERVICE, "lib/ffx.py": os.path.join(SDK, "python", "ffx.py")}
    package("org.example.sdkmc", "python", "bin/run.py", mc_files, caps=["mcode:161", "job_time.run", "wizard"],
            grants=["job_time.run"])
    # The same service with motion.jog, which may move the lens from its answer. It starts disabled: the
    # host runs four services together, and this is the fifth.
    package("org.example.sdkmz", "python", "bin/run.py", mc_files, caps=["mcode:162", "job_time.run", "motion.jog"],
            grants=["job_time.run"])
    check(fx("disable", "org.example.sdkmz").get("ok") is True, "the fifth package starts disabled")

    abi = int(subprocess.run([sys.executable, "-c", "import ctypes;print(ctypes.CDLL(None).syscall(444,None,0,1))"],
                             capture_output=True, text=True).stdout.strip() or 0)
    with open(conf, "w") as f:
        f.write("ext_enabled=1\n")
    log = open(os.path.join(top, "daemon.log"), "w")
    call_dir = os.path.join(top, "call")
    # The host's machine token, a file of the test's: it carries a package's ask for a press with it.
    token_file = os.path.join(top, "host.token")
    with open(token_file, "w") as f:
        f.write("0123456789abcdef0123456789abcdef\n")
    os.chmod(token_file, 0o600)
    daemon = subprocess.Popen([FORGEEXT, "--root", root, "--fwup", FWUP, "--nft", NFT, "run", "--conf", conf, "--safe-file", safe,
                               "--forgectrl", "127.0.0.1:%d" % fport, "--cg-parent", CG_PARENT, "--run-dir", run_dir,
                               "--holds-dir", os.path.join(top, "holds"), "--api-dir", os.path.join(top, "api"),
                               "--call-dir", call_dir]
                              + (["--landlock-fs-only"] if abi < 4 else []),
                              stdout=log, stderr=subprocess.STDOUT,
                              env=dict(os.environ, FORGEEXT_HOST_TOKEN_FILE=token_file))
    try:
        def report(id_, name):
            p = os.path.join(root, "data", id_, name)
            return p if os.path.exists(p) else None

        print("the Python client, ffx.py")
        p = wait_for(lambda: report("org.example.sdkpy", "report.json"), 60)
        check(p is not None, "it wrote its report")
        rep = json.load(open(p)) if p else {}
        me = (rep.get("self") or [None, {}])[1] or {}
        check(rep.get("self", [""])[0] == "ok" and me.get("id") == "org.example.sdkpy" and me.get("api") == "0.1",
              "self: %s", rep.get("self"))
        check(rep.get("mode") == ["ok", {"mode": "grbl", "controller": "running", "motion": "verified"}], "the machine's mode: %s",
              rep.get("mode"))
        check(rep.get("settings", [""])[0] == "ok" and rep["settings"][1]["settings"] == {"threshold": 40.0}, "settings: %s",
              rep.get("settings"))
        check(rep.get("set", [""])[0] == "ok" and rep["set"][1]["settings"] == {"threshold": 7}, "a patch: %s", rep.get("set"))
        check(rep.get("set_bad") == ["refused", 400, '"threshold" is at most 100'], "a value past its bound: %s", rep.get("set_bad"))
        check(rep.get("raise") == ["ok", {"raised": True, "reason": "from ffx.py"}], "a hold raised: %s", rep.get("raise"))
        check(rep.get("hold") == ["ok", {"raised": True, "reason": "from ffx.py"}], "and read: %s", rep.get("hold"))
        check(rep.get("clear", [""])[0] == "ok" and rep["clear"][1].get("raised") is False, "and cleared: %s", rep.get("clear"))
        ev = (rep.get("events") or [None, {}])[1] or {}
        check(rep.get("events", [""])[0] == "ok" and set(ev) >= {"next", "dropped", "connected", "events"}, "the events poll: %s",
              rep.get("events"))
        check(rep.get("camera", [""])[0] == "refused" and rep["camera"][1] == 403, "a camera it does not hold: %s", rep.get("camera"))
        check(rep.get("jog", [""])[0] == "refused" and rep["jog"][1] == 403, "a jog it does not hold: %s", rep.get("jog"))
        check(rep.get("ask") == ["ok", {"state": "ready"}] and rep.get("ask_end") == ["ok", {"state": "ended"}],
              "button_ask asks for a press and button_ask_end withdraws the ask: %s %s", rep.get("ask"), rep.get("ask_end"))
        check(rep.get("nowhere", [""])[0] == "refused" and rep["nowhere"][1] == 404, "a path there is none of: %s", rep.get("nowhere"))
        check(rep.get("post_empty") == ["ok", 405], "a POST with no body says its length and reaches the route (405, "
              "not 411): %s", rep.get("post_empty"))
        check(rep.get("program") == ["ok", "p.gcode"] and os.path.isfile(os.path.join(root, "data", "org.example.sdkpy", "p.gcode")),
              "a program written into its own data: %s", rep.get("program"))
        check(rep.get("program_dir", [""])[0] == "broke" and "ValueError" in rep["program_dir"][1],
              "a program name with a directory in it: %s", rep.get("program_dir"))
        check(rep.get("call_env") == "4" and rep.get("fds") == ["ok", {"3": "closed", "4": "socket", "5": "closed"}]
              and rep.get("listening") == ["ok", 1],
              "its page's calls: FFX_CALL_FD=%s, descriptors %s, listening %s", rep.get("call_env"), rep.get("fds"),
              rep.get("listening"))

        def call(id_, method, path, *body):
            return fx("call", id_, method, path, *body, "--call-dir", call_dir, "--cg-parent", CG_PARENT)

        print("an M-code a package answers (forgeext mcode, ffx.serve)")

        def mcodes_listed():
            try:
                return json.load(open(os.path.join(run_dir, "status.json"))).get("mcodes")
            except (OSError, ValueError):
                return None
        listed = wait_for(lambda: mcodes_listed() == [{"code": 161, "id": "org.example.sdkmc"}] and mcodes_listed(), 60)
        check(listed == [{"code": 161, "id": "org.example.sdkmc"}], "the host's status names who answers what: %s",
              mcodes_listed())
        check(os.path.exists(os.path.join(call_dir, "org.example.sdkmc.sock")), "a package with no page that answers an "
              "M-code has its call socket")

        def mc(*args):
            return fx("mcode", *args, "--call-dir", call_dir, "--cg-parent", CG_PARENT)
        r = mc("161", '{"P": 1, "Q": 2.5}')
        check(r.get("ok") is True and r.get("id") == "org.example.sdkmc" and r.get("status") == 200
              and (r.get("body") or {}).get("message") == "M161 done with P=1,Q=2.5", "M161 P1 Q2.5: %s", r)
        r = mc("161")
        check(r.get("status") == 200 and (r.get("body") or {}).get("message") == "M161 done with ", "M161 with no words: %s", r)
        r = mc("161", '{"P": 2}')
        check(r.get("ok") is True and r.get("status") == 409 and (r.get("body") or {}).get("error") == "the exhaust did not start",
              "the service's refusal is its status and words: %s", r)
        # An answer's "z" asks for a lens move, which a package without motion.jog may not make: the
        # host refuses the answer, and the job is held.
        r = mc("161", '{"R": 3.1}')
        check(r.get("ok") is False and "motion.jog" in (r.get("error") or ""), "a lens move without motion.jog: %s", r)
        for args, words in ((("163",), "no package answers this M-code"),
                            (("159",), "one of M160 to M179"), (("180",), "one of M160 to M179"), (("16x",), "one of M160"),
                            (("0161",), "one of M160"), (("161", '{"X": 1}'), "words are P, Q, and R"),
                            (("161", '{"P": "a"}'), "words are P, Q, and R"), (("161", "[1]"), "words are P, Q, and R"),
                            (("161", '{"P": 1, "P": 2}'), "words are P, Q, and R")):
            r = mc(*args)
            check(r.get("ok") is False and words in (r.get("error") or ""), "mcode %s -> %s", " ".join(args), r.get("error"))

        print("a package's own check on the Setup page (forgeext wizard, ffx.serve)")

        def wz(*args):
            return fx("wizard", *args, "--call-dir", call_dir, "--cg-parent", CG_PARENT)
        mc_id = "org.example.sdkmc"
        r = wz(mc_id, "state")
        check(r.get("ok") is True and r.get("status") == 200 and r.get("body") == {"done": False, "title": "The exhaust check"},
              "state: %s", r)
        r = wz(mc_id, "start")
        check(r.get("status") == 200 and (r.get("body") or {}).get("prompt", {}).get("id") == "fan", "start: %s", r)
        r = wz(mc_id, "answer", '{"id": "fan", "answer": "yes"}')
        check(r.get("status") == 200 and (r.get("body") or {}).get("result") == {"ok": True, "summary": "the exhaust runs"},
              "answer: %s", r)
        r = wz(mc_id, "state")
        check((r.get("body") or {}).get("done") is True, "the package keeps its own result: %s", r)
        r = wz(mc_id, "abort")
        check(r.get("status") == 200, "abort: %s", r)
        for args, words in (((mc_id, "run"), "state, start, answer, or abort"),
                            ((mc_id, "answer"), "carries the operator's answer"),
                            ((mc_id, "start", "{}"), "only an answer carries a body"),
                            ((mc_id, "answer", "[1]"), "carries the operator's answer"),
                            ((mc_id, "answer", '{"a": 1, "a": 2}'), "carries the operator's answer"),
                            (("org.example.sdkpy", "state"), "adds no check to the Setup page"),
                            (("org.example.nothere", "state"), "not installed"),
                            (("../etc", "state"), "not a package id")):
            r = wz(*args)
            check(r.get("ok") is False and words in (r.get("error") or ""), "wizard %s -> %s", " ".join(args), r.get("error"))

        print("a page's calls to its own service (forgeext call, ffx.serve)")
        py = "org.example.sdkpy"
        st = os.lstat(os.path.join(call_dir, py + ".sock"))
        dst = os.lstat(call_dir)
        check(oct(dst.st_mode & 0o777) == "0o700" and dst.st_uid == 0 and st.st_uid == 0 and (st.st_mode & 0o777) == 0o600,
              "the socket is root's, 0600, in root's 0700 directory: %o %d, %o %d", dst.st_mode & 0o777, dst.st_uid,
              st.st_mode & 0o777, st.st_uid)
        r = call(py, "POST", "/echo", '{"a": 1, "b": "two"}')
        check(r.get("ok") is True and r.get("status") == 200
              and r.get("body") == {"method": "POST", "path": "/echo", "body": {"a": 1, "b": "two"}}, "a POST: %s", r)
        r = call(py, "POST", "/echo")
        check(r.get("ok") is True and r.get("body", {}).get("body") == {}, "a POST without a body sends {}: %s", r)
        r = call(py, "GET", "/echo")
        check(r.get("ok") is True and r.get("body") == {"method": "GET", "path": "/echo", "body": {}}, "a GET: %s", r)
        r = call(py, "GET", "/z")
        check(r.get("ok") is True and r.get("body") == {"z": "x"} and "lens_z" not in r,
              "a page's call is no M-code's answer: its z is its own: %s", r)
        r = call(py, "GET", "/refuse")
        check(r.get("ok") is True and r.get("status") == 409 and r.get("body") == {"error": "not now"},
              "the service's own refusal is its status and words: %s", r)
        r = call(py, "GET", "/nothing")
        check(r.get("ok") is True and r.get("status") == 500 and "ValueError" in str(r.get("body")),
              "a handler that raised answers 500: %s", r)
        r = call(py, "GET", "/big")
        check(r.get("ok") is True and r.get("status") == 500 and "more than" in str(r.get("body")),
              "an answer past the limit is the SDK's 500: %s", r)
        r = call(py, "GET", "/me")
        check(r.get("ok") is True and r.get("body") == py, "a service asks the machine while it answers: %s", r)
        for args, words in (((py, "PUT", "/echo"), "a call is GET or POST"),
                            ((py, "GET", "/../etc"), "a call's path starts with"),
                            ((py, "GET", "/a?b"), "a call's path starts with"),
                            ((py, "GET", "echo"), "a call's path starts with"),
                            ((py, "GET", "/echo", "{}"), "a GET call has no body"),
                            ((py, "POST", "/echo", "[1]"), "a call's body is a JSON object"),
                            ((py, "POST", "/echo", '{"a": 1, "a": 2}'), "a call's body is a JSON object"),
                            ((py, "POST", "/echo", '{"a": "%s"}' % ("x" * 4100)), "a call's body is at most 4096 bytes"),
                            (("org.example.sdksh", "GET", "/echo"), "this package has no page that calls a service"),
                            (("org.example.nobody", "GET", "/echo"), "that package is not installed"),
                            (("Not.An.Id", "GET", "/echo"), "that is not a package id")):
            r = call(*args)
            check(r.get("ok") is False and str(r.get("error", "")).startswith(words), "%s %s -> %s", args[1], args[2], r.get("error"))

        def lines(id_):
            p = wait_for(lambda: report(id_, "report.txt"), 60)
            check(p is not None, "%s wrote its report", id_)
            out = {}
            for ln in open(p).read().splitlines() if p else []:
                k, _, rest = ln.partition(" ")
                out[k] = rest
            return out

        print("the shell client, ffx.sh (through the image's curl)")
        sh = lines("org.example.sdksh")
        check(sh.get("self", "").startswith("0 200 ") and '"org.example.sdksh"' in sh.get("self", ""), "self: %s", sh.get("self"))
        check(sh.get("raise", "").startswith("0 200 ") and '"from ffx.sh"' in sh.get("raise", ""), "a hold raised: %s", sh.get("raise"))
        check(sh.get("raise_quoted", "").startswith("0 200 ") and '"a ?quoted? ? reason"' in sh.get("raise_quoted", ""),
              "a reason with a quote and a backslash still raises the hold, those characters made ?: %s", sh.get("raise_quoted"))

        print("the C client, ffx.h (built static)")
        c = lines("org.example.sdkc")
        check(c.get("self", "").startswith("0 200 application/json ") and '"org.example.sdkc"' in c.get("self", ""), "self: %s",
              c.get("self"))
        check(c.get("escape") == r'"a \"b\" \\c\u000a"', "a string escaped for JSON: %s", c.get("escape"))
        check(c.get("escape_small") == "-1", "and one that does not fit refused: %s", c.get("escape_small"))
        check(c.get("raise", "").startswith("0 200 ") and '"from ffx.h"' in c.get("raise", ""), "a hold raised: %s", c.get("raise"))
        check(c.get("mode", "").startswith("0 200 ") and '"grbl"' in c.get("mode", ""), "the machine's mode: %s", c.get("mode"))
        check(c.get("post_empty", "").startswith("0 405 "), "a POST with no body says its length (405, not 411): %s",
              c.get("post_empty"))
        # On the host, against a socket of the test's whose answer is shorter than its head says: no answer.
        short_sock = os.path.join(top, "short.sock")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(short_sock)
        srv.listen(1)

        def cut_short():
            conn, _ = srv.accept()
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 64\r\n\r\n{\"id\":")
            conn.close()
        threading.Thread(target=cut_short, daemon=True).start()
        s_ = subprocess.run([native, "short"], capture_output=True, text=True, timeout=20, env=dict(os.environ, FFX_API=short_sock))
        srv.close()
        check(s_.stdout.strip() == "short -1 0", "an answer cut short is no answer: %s", s_.stdout.strip())
        check(c.get("call_fd") == "4", "its page's calls, at descriptor %s", c.get("call_fd"))
        r = call("org.example.sdkc", "POST", "/echo", '{"x": [1, 2]}')
        check(r.get("ok") is True and r.get("status") == 200
              and r.get("body") == {"method": "POST", "path": "/echo", "body": {"x": [1, 2]}}, "ffx_serve_one answers: %s", r)
        r = call("org.example.sdkc", "GET", "/nothing")
        check(r.get("ok") is True and r.get("status") == 404 and r.get("body") == {"error": "there is no such thing"},
              "and refuses in its own words: %s", r)

        print("a frozen service")
        facts["armed"] = True               # the freeze itself is run_test.py's
        wait_for(lambda: cg_frozen(py), 15)
        r = call(py, "GET", "/echo")
        check(r.get("ok") is False and r.get("error") == "its service is frozen while a job is armed", "a call to it: %s", r)
        facts["armed"] = False
        wait_for(lambda: not cg_frozen(py), 15)
        r = call(py, "GET", "/echo")
        check(r.get("ok") is True and r.get("status") == 200, "thawed, it answers again: %s", r)

        print("a disabled package, and enabled again")
        r = fx("disable", py)
        check(r.get("ok") is True and wait_for(lambda: not os.path.exists(os.path.join(call_dir, py + ".sock")), 15),
              "disabled: its socket's name is gone: %s", r.get("error", ""))
        r = call(py, "GET", "/echo")
        check(r.get("ok") is False and r.get("error") == "this package is disabled: its service is not running", "a call to it: %s", r)
        check(fx("enable", py).get("ok") is True, "enabled again")
        r = wait_for(lambda: (lambda a: a.get("status") == 200 and a)(call(py, "GET", "/echo")), 60) or call(py, "GET", "/echo")
        check(r.get("ok") is True and r.get("status") == 200, "the same call answers again: %s", r)

        print("an M-code's answer with a lens move (a package that holds motion.jog)")
        mz = "org.example.sdkmz"
        check(fx("disable", "org.example.sdkmc").get("ok") is True and fx("enable", mz).get("ok") is True,
              "the package with motion.jog takes the other's place")
        r = wait_for(lambda: (lambda a: a.get("status") == 200 and a)(mc("162", '{"R": 3.1}')), 60) or mc("162", '{"R": 3.1}')
        check(r.get("ok") is True and r.get("id") == mz and r.get("lens_z") == 3.1, "its z is named as the lens move: %s", r)
        r = mc("162", '{"P": 1}')
        check(r.get("ok") is True and r.get("status") == 200 and "lens_z" not in r, "an answer with no z names none: %s", r)
        r = mc("162", '{"R": -1}')
        check(r.get("ok") is False and "not a number" in (r.get("error") or ""), "a z that is no number: %s", r)

        print("a stopped one")
        daemon.send_signal(signal.SIGTERM)
        daemon.wait(20)
        check(not os.path.exists(os.path.join(call_dir, py + ".sock")), "the host stopped: the socket's name is gone")
        r = call(py, "GET", "/echo")
        check(r.get("ok") is False and r.get("error") == "its service is not running", "a call now: %s", r)
    finally:
        if daemon.poll() is None:
            daemon.send_signal(signal.SIGTERM)
        try:
            daemon.wait(20)
        except subprocess.TimeoutExpired:
            daemon.kill()
        log.close()
        server.shutdown()
        if failures:
            print("--- the daemon's log")
            print(open(os.path.join(top, "daemon.log")).read()[-4000:])
        shutil.rmtree(top, ignore_errors=True)
        try:
            os.rmdir(CG_PARENT)
        except OSError:
            pass

    print("%d failure(s)" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
