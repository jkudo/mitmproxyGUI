"""
Smoke test for the mitmgui bridge addon.

Runs the real mitmdump with the addon, acts as the GUI side of the bridge,
and sends traffic through the proxy to a local HTTP server.

usage: python tools/bridge_smoke_test.py [path-to-mitmdump.exe]
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ADDON = os.path.join(ROOT, "src", "MitmproxyGui", "Backend", "mitmgui_bridge.py")
MITMDUMP = sys.argv[1] if len(sys.argv) > 1 else r"C:\Program Files\mitmproxy\bin\mitmdump.exe"


HITS: dict[str, int] = {}


class Origin(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def parse_request(self):
        ok = super().parse_request()
        if ok:
            HITS[self.path] = HITS.get(self.path, 0) + 1
        return ok

    def _reply(self, body: bytes, ctype="application/json"):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._reply(json.dumps({"path": self.path, "x-test": self.headers.get("x-test")}).encode())

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(n)
        self._reply(json.dumps({"echo": data.decode(), "x-test": self.headers.get("x-test")}).encode())


def free_port(kind=socket.SOCK_STREAM) -> int:
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Gui:
    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.file = sock.makefile("rb")
        self.rid = 0
        self.messages: list[dict] = []
        self.replies: dict[int, dict] = {}
        self.cv = threading.Condition()
        threading.Thread(target=self._reader, daemon=True).start()

    def _reader(self):
        for line in self.file:
            msg = json.loads(line)
            with self.cv:
                if msg.get("type") == "reply":
                    self.replies[msg["rid"]] = msg
                else:
                    self.messages.append(msg)
                self.cv.notify_all()

    def call(self, cmd: str, **kw) -> dict:
        self.rid += 1
        rid = self.rid
        self.sock.sendall((json.dumps({"cmd": cmd, "rid": rid, **kw}) + "\n").encode())
        with self.cv:
            ok = self.cv.wait_for(lambda: rid in self.replies, timeout=20)
        assert ok, f"no reply for {cmd}"
        return self.replies.pop(rid)

    def wait(self, pred, timeout=15) -> dict:
        deadline = time.time() + timeout
        with self.cv:
            while True:
                for m in self.messages:
                    if pred(m):
                        self.messages.remove(m)
                        return m
                left = deadline - time.time()
                assert left > 0, "timed out waiting for message"
                self.cv.wait(left)


def launch(extra_args: list[str]):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    token = secrets.token_hex(16)
    env = dict(os.environ)
    env.update(
        MITMGUI_PORT=str(listener.getsockname()[1]),
        MITMGUI_TOKEN=token,
        MITMGUI_BODY_LIMIT="1048576",
        MITMGUI_MAX_FLOWS="1000",
        PYTHONIOENCODING="utf-8",
        PYTHONUTF8="1",
    )
    args = [MITMDUMP, "-s", ADDON, "--set", "flow_detail=0", *extra_args]
    proc = subprocess.Popen(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    log: list[str] = []

    def pump():
        for line in proc.stdout:
            log.append(line.decode("utf-8", "replace").rstrip())

    threading.Thread(target=pump, daemon=True).start()
    listener.settimeout(30)
    try:
        conn, _ = listener.accept()
    except socket.timeout:
        proc.kill()
        print("\n".join(log))
        raise
    listener.close()
    gui = Gui(conn)
    hello = gui.wait(lambda m: m["type"] == "hello")
    assert hello["token"] == token, "token mismatch"
    print(f"  hello: mitmproxy {hello['version']} pid={hello['pid']}")
    return proc, gui, log


def body_json(part: dict) -> dict:
    return json.loads(base64.b64decode(part["body"]["data"]))


def main():
    origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{origin.server_address[1]}"
    pport = free_port()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{pport}"})
    )

    print("[1] proxy mode")
    proc, gui, log = launch(["--listen-host", "127.0.0.1", "--listen-port", str(pport)])
    try:
        time.sleep(1.0)
        r = opener.open(base + "/hello?a=1", timeout=10).read()
        assert json.loads(r)["path"] == "/hello?a=1"
        m_req = gui.wait(lambda m: m["type"] == "flow" and m["event"] == "request")
        fid = m_req["flow"]["id"]
        assert m_req["flow"]["request"]["method"] == "GET"
        assert "body" in m_req["flow"]["request"]
        gui.wait(lambda m: m["type"] == "flow" and m["event"] == "responseheaders" and m["flow"]["id"] == fid)
        m_resp = gui.wait(lambda m: m["type"] == "flow" and m["event"] == "response" and m["flow"]["id"] == fid)
        assert m_resp["flow"]["response"]["status_code"] == 200
        assert "body" not in m_resp["flow"]["request"]
        assert body_json(m_resp["flow"]["response"])["path"] == "/hello?a=1"
        print("  basic flow OK")

        opener.open(urllib.request.Request(base + "/post", data=b"payload", method="POST"), timeout=10).read()
        post = gui.wait(lambda m: m["type"] == "flow" and m["event"] == "response" and m["flow"]["request"]["method"] == "POST")
        post_id = post["flow"]["id"]

        rep = gui.call("set_view_filter", filter="~m POST")
        assert rep["ok"] and rep["data"]["ids"] == [post_id], rep
        bad = gui.call("set_view_filter", filter="~zzz (")
        assert not bad["ok"] and bad["error"], bad
        rep = gui.call("set_view_filter", filter="")
        assert rep["ok"] and rep["data"]["ids"] is None
        print("  view filter OK:", bad["error"][:60])

        # python expression filters
        def ids(expr):
            r = gui.call("set_view_filter", filter=expr)
            assert r["ok"], r
            return r["data"]["ids"]

        assert ids('py: method == "POST" and status == 200') == [post_id]
        assert ids('py: "a=1" in url') == [fid]
        assert ids("py: resp.status_code >= 400") == []
        assert ids('py: "payload" in req_text') == [post_id]
        assert ids('py: json.loads(resp_text)["path"] == "/hello?a=1"') == [fid]
        assert ids('py: any(k.lower() == "content-length" for k in req.headers)') == [post_id]
        assert ids("PYTHON: re.search(r'/h.llo', path) is not None") == [fid]
        for expr, needle in [("py: stauts == 200", "stauts"), ("py: (", "syntax"), ("py:", "empty")]:
            r = gui.call("set_view_filter", filter=expr)
            assert not r["ok"] and needle in r["error"], r
        gui.call("set_view_filter", filter="")
        print("  python filter OK")

        # intercept request + response (python condition), edit both
        rep = gui.call("set_intercept", enabled=True, filter='py: path.startswith("/icpt") and "kill" not in path',
                       requests=True, responses=True)
        assert rep["ok"], rep
        result: dict = {}

        def client():
            result["body"] = opener.open(base + "/icpt", timeout=30).read()

        t = threading.Thread(target=client)
        t.start()
        m = gui.wait(lambda m: m["type"] == "flow" and m["event"] == "request" and m["flow"]["intercepted"])
        iid = m["flow"]["id"]
        headers = m["flow"]["request"]["headers"] + [["x-test", "edited"]]
        rep = gui.call("resume", id=iid, request={"headers": headers})
        assert rep["ok"], rep
        m = gui.wait(lambda m: m["type"] == "flow" and m["event"] == "response" and m["flow"]["id"] == iid)
        assert m["flow"]["intercepted"], "response should be intercepted"
        assert body_json(m["flow"]["response"])["x-test"] == "edited"
        new_body = base64.b64encode(b'{"edited": true}').decode()
        rep = gui.call("resume", id=iid, response={"status_code": 201, "body": new_body})
        assert rep["ok"], rep
        t.join(10)
        assert json.loads(result["body"]) == {"edited": True}, result
        print("  intercept + edit OK")

        # kill
        def client2():
            try:
                opener.open(base + "/icpt-kill", timeout=30).read()
                result["kill"] = "no error"
            except Exception as e:
                result["kill"] = repr(e)

        gui.call("set_intercept", enabled=True, filter="~u /icpt-kill", requests=True, responses=True)
        t = threading.Thread(target=client2)
        t.start()
        m = gui.wait(lambda m: m["type"] == "flow" and m["event"] == "request" and m["flow"]["intercepted"])
        kid = m["flow"]["id"]
        t0 = time.time()
        rep = gui.call("kill", id=kid)
        assert rep["ok"], rep
        m = gui.wait(lambda m: m["type"] == "flow" and m["event"] == "update" and m["flow"]["id"] == kid)
        assert m["flow"]["error"], m["flow"]
        t.join(40)
        print(f"  kill OK: flow error={m['flow']['error']!r}, client={result.get('kill')} after {time.time() - t0:.1f}s")
        gui.call("set_intercept", enabled=False, filter="")

        # replay with edit
        rep = gui.call("replay", id=post_id, request={"body": base64.b64encode(b"replayed!").decode()})
        assert rep["ok"], rep
        rid = rep["data"]["id"]
        m = gui.wait(lambda m: m["type"] == "flow" and m["event"] == "response" and m["flow"]["id"] == rid, timeout=20)
        assert m["flow"]["is_replay"] == "request"
        assert body_json(m["flow"]["response"])["echo"] == "replayed!"
        print("  replay OK")

        # block list
        oport = origin.server_address[1]
        rep = gui.call("set_blocklist", enabled=True, rules=[
            "*/blockme*", "blocked-host.test", "~m DELETE", "# comment", "~zz (",
            f"http://127.0.0.1:{oport}/exact$",
        ])
        assert rep["ok"] and rep["data"]["count"] == 4 and len(rep["data"]["errors"]) == 1, rep

        def status_of(url, method="GET"):
            try:
                return opener.open(urllib.request.Request(url, method=method), timeout=10).status
            except urllib.error.HTTPError as e:
                assert e.code != 403 or b"Blocked by mitmproxy GUI" in e.read()
                return e.code

        assert status_of(base + "/x/BLOCKME?q=1") == 403          # wildcard, case-insensitive
        m = gui.wait(lambda m: m["type"] == "flow" and m["flow"].get("blocked") == "*/blockme*")
        assert m["flow"]["response"]["status_code"] == 403
        assert status_of(base + "/exact") == 403                   # exact match
        assert status_of(base + "/exactly") == 200                 # ... not a prefix
        assert status_of(base + "/del", method="DELETE") == 403    # mitmproxy filter rule
        assert status_of("http://blocked-host.test/") == 403       # host rule, no DNS lookup needed
        assert status_of("http://www.blocked-host.test/a") == 403  # subdomain
        https_opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"https": f"http://127.0.0.1:{pport}"}))
        try:
            https_opener.open("https://blocked-host.test/", timeout=10)
            raise AssertionError("CONNECT was not blocked")
        except urllib.error.URLError as e:
            assert "403" in str(e), e                              # tunnel refused
        for path in ("/x/BLOCKME?q=1", "/exact", "/del"):
            assert path not in HITS, f"blocked request reached the server: {path}"
        rep = gui.call("set_blocklist", enabled=False, rules=["*/blockme*"])
        assert rep["ok"]
        assert status_of(base + "/x/blockme") == 200               # disabled -> passes
        print("  block list OK")

        # save / drop / load silently
        path = os.path.join(tempfile.gettempdir(), f"mitmgui-test-{secrets.token_hex(4)}.mitm")
        rep = gui.call("save", path=path)
        assert rep["ok"] and rep["data"]["count"] >= 4, rep
        rep = gui.call("clear")
        assert rep["ok"], rep
        rep = gui.call("load", path=path, emit=False, keep_ids=[post_id])
        assert rep["ok"] and rep["data"]["count"] == 1, rep
        rep = gui.call("set_view_filter", filter="~m POST")
        assert rep["data"]["ids"] == [post_id], rep
        print("  save/clear/load OK")

        rep = gui.call("shutdown")
        proc.wait(15)
        print("  shutdown OK, exit code", proc.returncode)
    finally:
        if proc.poll() is None:
            proc.kill()
            print("\n".join(log))

    print("[2] offline mode (--no-server)")
    proc, gui, log = launch(["-n"])
    try:
        rep = gui.call("load", path=path, emit=True)
        assert rep["ok"], rep
        m = gui.wait(lambda m: m["type"] == "flow" and m["event"] == "response" and m["flow"]["id"] == post_id)
        assert body_json(m["flow"]["response"])["echo"] == "payload"
        rep = gui.call("replay", id=post_id)
        assert rep["ok"], rep
        rid = rep["data"]["id"]
        m = gui.wait(lambda m: m["type"] == "flow" and m["event"] == "response" and m["flow"]["id"] == rid, timeout=20)
        print("  load + replay without proxy server OK")
        gui.sock.shutdown(socket.SHUT_RDWR)  # GUI disappears -> addon must shut mitmdump down
        gui.sock.close()
        proc.wait(15)
        print("  exit on GUI disconnect OK, exit code", proc.returncode)
    finally:
        if proc.poll() is None:
            proc.kill()
        os.remove(path)
    print("[3] wireguard mode")
    wport = free_port(socket.SOCK_DGRAM)  # UDP: avoid Windows' reserved port ranges
    proc, gui, log = launch(["--mode", f"wireguard@127.0.0.1:{wport}"])
    try:
        rep = gui.call("wireguard_conf")
        assert rep["ok"] and len(rep["data"]["configs"]) == 1, rep
        conf = rep["data"]["configs"][0]["conf"]
        assert "PrivateKey" in conf and "PublicKey" in conf and f":{wport}" in conf, conf
        print("  client config OK:", rep["data"]["configs"][0]["mode"])
        gui.call("shutdown")
        proc.wait(15)
    finally:
        if proc.poll() is None:
            proc.kill()

    print("--- mitmdump log (last run) ---")
    print("\n".join(log[-15:]))
    print("ALL OK")


if __name__ == "__main__":
    main()
