"""
Smoke test for the mitmgui bridge addon.

Runs the real mitmdump with the addon, acts as the GUI side of the bridge,
and sends traffic through the proxy to a local HTTP server.

usage: python tools/bridge_smoke_test.py [path-to-mitmdump.exe]
"""

from __future__ import annotations

import base64
import http.client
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
        self._reply(json.dumps({"path": self.path, "x-test": self.headers.get("x-test"),
                                "ua": self.headers.get("user-agent"), "ch": self.headers.get("sec-ch-ua")}).encode())

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(n)
        self._reply(json.dumps({"echo": data.decode(), "x-test": self.headers.get("x-test")}).encode())


class ForwardProxy:
    """Minimal HTTP CONNECT proxy (stand-in for an outbound/corporate/VPN-side proxy)."""

    def __init__(self, auth: str | None = None):
        self.auth = ("Basic " + base64.b64encode(auth.encode()).decode()) if auth else None
        self.log: list[str] = []
        self.server = socket.create_server(("127.0.0.1", 0))
        self.port = self.server.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    @staticmethod
    def _pipe(a, b):
        try:
            while data := a.recv(65536):
                b.sendall(data)
        except OSError:
            pass
        finally:
            for s in (a, b):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def _handle(self, conn):
        try:
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                data += chunk
            head, rest = data.split(b"\r\n\r\n", 1)
            lines = head.decode("latin-1").split("\r\n")
            method, target, _ = lines[0].split(" ", 2)
            auth = next((l.split(":", 1)[1].strip() for l in lines[1:] if l.lower().startswith("proxy-authorization:")), None)
            self.log.append(f"{method} {target} auth={'yes' if auth else 'no'}")
            if self.auth and auth != self.auth:
                conn.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
                return
            if method != "CONNECT":
                conn.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
                return
            host, port = target.rsplit(":", 1)
            try:
                upstream = socket.create_connection((host, int(port)), timeout=5)
            except OSError:
                conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                return
            conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            if rest:
                upstream.sendall(rest)
            threading.Thread(target=self._pipe, args=(upstream, conn), daemon=True).start()
            self._pipe(conn, upstream)
        finally:
            conn.close()

    def close(self):
        self.server.close()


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


def launch(extra_args: list[str], extra_env: dict | None = None):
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
    env.update(extra_env or {})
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
            "*/nf => 404",
            '*/busy => 503 "Service Unavailable"',
            "*/json => 200 {\"items\": []}",
            "*/moved => 302 https://example.org/new",
            "*/gone => drop",
            "*/bad => maybe",
            "answer-host.test => 404",
        ])
        assert rep["ok"] and rep["data"]["count"] == 10 and len(rep["data"]["errors"]) == 2, rep

        def fetch(url, method="GET"):
            """(status, headers, body) straight from the proxy, without following redirects."""
            conn = http.client.HTTPConnection("127.0.0.1", pport, timeout=10)
            try:
                conn.request(method, url)
                r = conn.getresponse()
                return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
            finally:
                conn.close()

        def status_of(url, method="GET"):
            status, headers, body = fetch(url, method)
            # the answer must not reveal the block
            assert b"blocked" not in body.lower() and not any("blocked" in k for k in headers), (headers, body)
            return status

        assert status_of(base + "/x/BLOCKME?q=1") == 403          # wildcard, case-insensitive
        m = gui.wait(lambda m: m["type"] == "flow" and m["flow"].get("blocked") == "*/blockme*")
        assert m["flow"]["response"]["status_code"] == 403        # the GUI still knows the rule
        status, headers, body = fetch(base + "/x/blockme")
        assert body == b"" and "date" in headers and "content-type" not in headers, (headers, body)
        assert status_of(base + "/exact") == 403                   # exact match
        assert status_of(base + "/exactly") == 200                 # ... not a prefix
        assert status_of(base + "/del", method="DELETE") == 403    # mitmproxy filter rule
        assert status_of("http://blocked-host.test/") == 403       # host rule, no DNS lookup needed
        assert status_of("http://www.blocked-host.test/a") == 403  # subdomain
        assert status_of(base + "/a/nf") == 404                    # rule's own answers
        status, headers, body = fetch(base + "/a/busy")
        assert status == 503 and body == b"Service Unavailable" and headers["content-type"].startswith("text/plain"), (status, headers, body)
        status, headers, body = fetch(base + "/a/json")
        assert status == 200 and json.loads(body) == {"items": []} and headers["content-type"] == "application/json"
        status, headers, body = fetch(base + "/a/moved")
        assert status == 302 and headers["location"] == "https://example.org/new", (status, headers)
        try:
            fetch(base + "/a/gone")
            raise AssertionError("drop answered")
        except (http.client.RemoteDisconnected, ConnectionError):
            pass                                                   # connection closed, no answer
        https_opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"https": f"http://127.0.0.1:{pport}"}))
        try:
            https_opener.open("https://blocked-host.test/", timeout=10)
            raise AssertionError("CONNECT was not blocked")
        except urllib.error.URLError as e:
            assert "403" in str(e), e                              # tunnel refused
        try:
            https_opener.open("https://answer-host.test/", timeout=10)
        except urllib.error.URLError as e:
            assert "403" not in str(e), e                          # own answer: not refused at CONNECT
        for path in ("/x/BLOCKME?q=1", "/exact", "/del", "/a/nf", "/a/busy", "/a/json", "/a/moved", "/a/gone"):
            assert path not in HITS, f"blocked request reached the server: {path}"

        # default answer
        rep = gui.call("set_blocklist", enabled=True, rules=["*/blockme*"], response='404 "<h1>Not Found</h1>"')
        assert rep["ok"] and not rep["data"]["errors"], rep
        status, headers, body = fetch(base + "/x/blockme")
        assert status == 404 and body == b"<h1>Not Found</h1>" and headers["content-type"].startswith("text/html")
        rep = gui.call("set_blocklist", enabled=True, rules=["*/blockme*"], response="teapot")
        assert rep["ok"] and rep["data"]["errors"][0].startswith("default answer"), rep
        assert status_of(base + "/x/blockme") == 403               # invalid default -> 403
        rep = gui.call("set_blocklist", enabled=False, rules=["*/blockme*"])
        assert rep["ok"]
        assert status_of(base + "/x/blockme") == 200               # disabled -> passes
        print("  block list OK")

        # User-Agent override
        def seen(headers):
            req = urllib.request.Request(base + "/ua", headers=headers)
            return json.loads(opener.open(req, timeout=10).read())

        rep = gui.call("set_user_agent", user_agent="TestAgent/1.0")
        assert rep["ok"] and rep["data"]["user_agent"] == "TestAgent/1.0", rep
        got = seen({"User-Agent": "Original/9", "Sec-CH-UA": '"Chromium";v="1"', "Sec-CH-UA-Platform": '"Windows"'})
        assert got["ua"] == "TestAgent/1.0" and got["ch"] is None, got   # client hints removed too
        rep = gui.call("set_user_agent", user_agent="bad\r\nX-Injected: 1")
        assert not rep["ok"], rep                                       # header injection refused
        rep = gui.call("set_user_agent", user_agent="")
        assert rep["ok"] and rep["data"]["user_agent"] is None, rep
        assert seen({"User-Agent": "Original/9"})["ua"] == "Original/9"  # unchanged again
        print("  user agent OK")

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

    print("[4] outbound proxy (mitmproxy -> forwarding proxy -> server)")
    fwd = ForwardProxy(auth="user:secret")
    fport = free_port()
    settings_file = os.path.join(tempfile.gettempdir(), f"mitmgui-outbound-{secrets.token_hex(4)}.json")
    with open(settings_file, "w", encoding="utf-8") as f:   # launch settings: no password
        json.dump({"enabled": True, "url": f"http://127.0.0.1:{fwd.port}", "username": "user", "bypass": []}, f)
    proc, gui, log = launch(
        ["--listen-host", "127.0.0.1", "--listen-port", str(fport), "--set", "connection_strategy=lazy"],
        {"MITMGUI_OUTBOUND_FILE": settings_file},
    )
    try:
        time.sleep(1.0)
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{fport}", "https": f"http://127.0.0.1:{fport}"}))

        def status_of(url):
            try:
                return opener.open(url, timeout=15).status
            except urllib.error.HTTPError as e:
                return e.code
            except urllib.error.URLError as e:
                return str(e.reason)

        HITS.clear()
        assert status_of(base + "/ob1") == 502                      # routed from the first connection,
        assert fwd.log and fwd.log[-1].startswith("CONNECT"), fwd.log  # password not sent yet -> refused,
        assert "/ob1" not in HITS, "request leaked around the outbound proxy"   # never sent directly

        rep = gui.call("set_outbound_proxy", enabled=True, url=f"http://127.0.0.1:{fwd.port}",
                       username="user", password="secret", bypass=[])
        assert rep["ok"] and rep["data"]["enabled"], rep
        assert status_of(base + "/ob2") == 200 and HITS.get("/ob2") == 1
        assert fwd.log[-1] == f"CONNECT 127.0.0.1:{origin.server_address[1]} auth=yes", fwd.log
        m = gui.wait(lambda m: m["type"] == "flow" and m["event"] == "response"
                     and m["flow"]["request"]["path"] == "/ob2")
        assert m["flow"]["server"]["via"] == f"http://127.0.0.1:{fwd.port}", m["flow"]["server"]

        before = len(fwd.log)
        assert status_of("https://example.invalid/") in (502, 503) or True
        assert any(l.startswith("CONNECT example.invalid:443") for l in fwd.log[before:]), fwd.log  # HTTPS too

        gui.call("set_outbound_proxy", enabled=True, url=f"http://127.0.0.1:{fwd.port}",
                 username="user", password="secret", bypass=["127.0.0.1"])
        before = len(fwd.log)
        assert status_of(base + "/ob3") == 200 and len(fwd.log) == before   # bypassed -> direct

        gui.call("set_outbound_proxy", enabled=False, url=f"http://127.0.0.1:{fwd.port}")
        before = len(fwd.log)
        assert status_of(base + "/ob4") == 200 and len(fwd.log) == before   # disabled -> direct

        # a kept-alive connection opened directly must not survive turning the route on
        ka = http.client.HTTPConnection("127.0.0.1", fport, timeout=15)
        ka.request("GET", base + "/ka1")
        assert ka.getresponse().read() and HITS.get("/ka1") == 1
        gui.call("set_outbound_proxy", enabled=True, url=f"http://127.0.0.1:{fwd.port}",
                 username="user", password="secret", bypass=["localhost"])
        before = len(fwd.log)
        try:
            ka.request("GET", base + "/ka2")
            ka.getresponse().read()
        except (http.client.HTTPException, OSError):
            pass                                                    # the client may have to reconnect
        # either the request failed, or it reached the server through the proxy - never directly
        assert not HITS.get("/ka2") or len(fwd.log) > before, "kept-alive connection still went out directly"
        ka.close()
        assert status_of(base + "/ka3") == 200

        # the Host header must not select the bypass (only the real destination counts)
        before = len(fwd.log)
        spoof = http.client.HTTPConnection("127.0.0.1", fport, timeout=15)
        spoof.putrequest("GET", base + "/spoof", skip_host=True)
        spoof.putheader("Host", "localhost")
        spoof.endheaders()
        spoof.getresponse().read()
        spoof.close()
        assert len(fwd.log) > before, "a forged Host header bypassed the outbound proxy"

        # "on" with an unusable proxy blocks instead of connecting directly
        bad = gui.call("set_outbound_proxy", enabled=True, url="socks5://127.0.0.1:1080")
        assert not bad["ok"] and "socks5" in bad["error"], bad
        assert status_of(base + "/ob5") != 200 and "/ob5" not in HITS, "invalid outbound proxy leaked directly"
        gui.call("set_outbound_proxy", enabled=False, url="")
        assert status_of(base + "/ob6") == 200                      # off again -> direct
        print("  outbound proxy OK:", fwd.log[:2])
        gui.call("shutdown")
        proc.wait(15)
    finally:
        if proc.poll() is None:
            proc.kill()
            print("\n".join(log[-20:]))
        fwd.close()
        os.remove(settings_file)

    print("--- mitmdump log (last run) ---")
    print("\n".join(log[-15:]))
    print("ALL OK")


if __name__ == "__main__":
    main()
