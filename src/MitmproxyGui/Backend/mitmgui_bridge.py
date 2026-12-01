"""
mitmproxy GUI bridge addon.

This script is loaded into ``mitmdump`` with ``-s`` by the mitmproxy GUI.
It connects back to the GUI over a localhost TCP socket and exchanges
newline-delimited JSON messages.

  addon -> GUI : {"type": "hello" | "flow" | "ws" | "reply", ...}
  GUI -> addon : {"cmd": "<name>", "rid": <optional request id>, ...}

Configuration is passed through environment variables:

  MITMGUI_PORT        TCP port the GUI listens on (127.0.0.1)
  MITMGUI_TOKEN       shared secret sent back in the hello message
  MITMGUI_BODY_LIMIT  max bytes of each body sent to the GUI
  MITMGUI_MAX_FLOWS   max flows kept in memory by this addon
"""

from __future__ import annotations

import ast
import asyncio
import base64
import builtins
import json
import logging
import os
import re
import sys
from collections import OrderedDict

from mitmproxy import ctx, flowfilter, http
from mitmproxy import io as flowio
from mitmproxy import version as mitmversion

logger = logging.getLogger("mitmgui")

READ_LIMIT = 512 * 1024 * 1024
IGNORED_IDS_LIMIT = 10000
BLOCKED_KEY = "mitmgui_blocked"  # flow.metadata key: the block rule that matched


class CommandError(Exception):
    """An error that is reported back to the GUI without a traceback."""


def _configure_stdio() -> None:
    """stdout/stderr are pipes read by the GUI: use UTF-8 and flush every line
    (otherwise log lines only show up when mitmdump exits)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
        except (AttributeError, ValueError, OSError):
            pass


_configure_stdio()


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, ""))
    except ValueError:
        return default


def _b64(data: bytes | None) -> str | None:
    if data is None:
        return None
    return base64.b64encode(data).decode("ascii")


def _text(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def _addr(addr) -> str | None:
    if not addr:
        return None
    try:
        host, port = addr[0], addr[1]
    except (TypeError, IndexError, KeyError):
        return str(addr)
    host = str(host)
    if ":" in host:
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def _headers(headers) -> list[list[str]]:
    return [
        [k.decode("utf-8", "replace"), v.decode("utf-8", "replace")]
        for k, v in headers.fields
    ]


def _make_headers(items) -> http.Headers:
    fields = []
    for item in items:
        if len(item) != 2:
            raise CommandError("header entries must be [name, value] pairs")
        fields.append((str(item[0]).encode("utf-8"), str(item[1]).encode("utf-8")))
    return http.Headers(fields)


PY_FILTER_PREFIXES = ("py:", "python:")

# names available inside "py:" filter expressions
PY_FILTER_NAMES = frozenset(
    {
        "flow", "req", "request", "resp", "res", "response",
        "method", "host", "path", "url", "status", "ctype", "error",
        "req_text", "resp_text", "re", "json",
    }
)


def _py_namespace(flow: http.HTTPFlow, names: set[str]) -> dict:
    req = flow.request
    resp = flow.response
    ns = {
        "__builtins__": builtins,
        "flow": flow,
        "req": req,
        "request": req,
        "resp": resp,
        "res": resp,
        "response": resp,
        "method": req.method,
        "host": req.pretty_host,
        "path": req.path,
        "url": req.pretty_url,
        "status": resp.status_code if resp is not None else None,
        "ctype": resp.headers.get("content-type", "") if resp is not None else "",
        "error": flow.error.msg if flow.error else None,
        "re": re,
        "json": json,
    }
    # bodies are decoded only when the expression uses them
    if "req_text" in names:
        ns["req_text"] = req.get_text(strict=False) or ""
    if "resp_text" in names:
        ns["resp_text"] = (resp.get_text(strict=False) or "") if resp is not None else ""
    return ns


class PyFilter:
    """A filter written as a Python expression, e.g. ``py: status and status >= 400``."""

    def __init__(self, source: str) -> None:
        source = source.strip()
        if not source:
            raise CommandError("The Python expression is empty (e.g. py: status == 404)")
        try:
            tree = ast.parse(source, mode="eval")
        except SyntaxError as e:
            raise CommandError(f"Python syntax error: {e.msg}") from None
        loaded: set[str] = set()
        bound: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                (loaded if isinstance(node.ctx, ast.Load) else bound).add(node.id)
            elif isinstance(node, ast.arg):
                bound.add(node.arg)
        unknown = sorted(
            n for n in loaded - bound if n not in PY_FILTER_NAMES and not hasattr(builtins, n)
        )
        if unknown:
            raise CommandError(
                "Unknown name: " + ", ".join(unknown)
                + " (available: " + ", ".join(sorted(PY_FILTER_NAMES)) + ")"
            )
        self.names = loaded
        self.code = compile(tree, "<py filter>", "eval")

    def __call__(self, flow) -> bool:
        if not isinstance(flow, http.HTTPFlow):
            return False
        try:
            return bool(eval(self.code, _py_namespace(flow, self.names)))
        except Exception:
            # e.g. resp is None for requests that have no response yet
            return False


def _parse_filter(expr: str | None):
    """Parse a filter: mitmproxy expression, or "py: <python expression>". Empty -> None."""
    if expr is None or not expr.strip():
        return None
    stripped = expr.strip()
    for prefix in PY_FILTER_PREFIXES:
        if stripped.lower().startswith(prefix):
            return PyFilter(stripped[len(prefix):])
    try:
        flt = flowfilter.parse(expr)
    except ValueError as e:
        raise CommandError(str(e)) from None
    if flt is None:  # very old mitmproxy versions returned None on error
        raise CommandError(f"Invalid filter expression: {expr}")
    return flt


class BlockRule:
    """
    One line of the block list.

      https://example.com/path   URLs starting with this text
      example.com/path           the same, without caring about the scheme
      example.com                this host and all of its subdomains
      *                          wildcard, e.g. */robots.txt or https://*.example.com/admin*
      ...$                       exact match instead of prefix match
      ~... / py:...              mitmproxy filter / Python expression

    URL rules are case-insensitive.
    """

    def __init__(self, text: str) -> None:
        self.text = text.strip()
        source = self.text
        self.host: str | None = None
        self.regex: re.Pattern | None = None
        self.with_scheme = False
        self.filter = None

        if source.startswith(("~", "!", "(")) or source.lower().startswith(PY_FILTER_PREFIXES):
            self.filter = _parse_filter(source)
            return

        exact = source.endswith("$")
        pattern = (source[:-1] if exact else source).strip().lower()
        if not pattern:
            raise CommandError("empty rule")
        if "://" not in pattern and "/" not in pattern and "*" not in pattern and ":" not in pattern:
            self.host = pattern.strip(".")
            return
        self.with_scheme = "://" in pattern
        body = ".*".join(re.escape(part) for part in pattern.split("*"))
        self.regex = re.compile("^" + body + ("$" if exact else ""))

    def matches_host(self, host: str) -> bool:
        host = (host or "").lower().rstrip(".")
        return self.host is not None and (host == self.host or host.endswith("." + self.host))

    def matches(self, flow: http.HTTPFlow) -> bool:
        req = flow.request
        if self.filter is not None:
            return bool(self.filter(flow))
        if self.host is not None:
            return self.matches_host(req.pretty_host) or self.matches_host(req.host)
        assert self.regex is not None
        for url in {req.pretty_url, req.url}:
            url = url.lower()
            target = url if self.with_scheme else url.split("://", 1)[-1]
            if self.regex.match(target):
                return True
        return False


def _conn(conn, server: bool) -> dict | None:
    if conn is None:
        return None

    def g(name):
        return getattr(conn, name, None)

    return {
        "address": _addr(g("address") if server else g("peername")),
        "peer": _addr(g("peername")),
        "tls": bool(g("tls_established")),
        "tls_version": _text(g("tls_version")),
        "sni": _text(g("sni")),
        "cipher": _text(g("cipher")),
        "alpn": _text(g("alpn")),
        "timestamp_start": g("timestamp_start"),
        "timestamp_tcp_setup": g("timestamp_tcp_setup"),
        "timestamp_tls_setup": g("timestamp_tls_setup"),
        "timestamp_end": g("timestamp_end"),
    }


class Bridge:
    def __init__(self) -> None:
        self.port = _env_int("MITMGUI_PORT", 0)
        self.token = os.environ.get("MITMGUI_TOKEN", "")
        self.body_limit = _env_int("MITMGUI_BODY_LIMIT", 5 * 1024 * 1024)
        self.max_flows = max(100, _env_int("MITMGUI_MAX_FLOWS", 5000))

        self.flows: OrderedDict[str, http.HTTPFlow] = OrderedDict()
        self.ignored: set[str] = set()

        self.queue: asyncio.Queue[bytes] | None = None
        self.pending: list[bytes] = []
        self.writer: asyncio.StreamWriter | None = None
        self.tasks: set[asyncio.Task] = set()

        self.intercept_enabled = False
        self.intercept_filter = None
        self.intercept_requests = True
        self.intercept_responses = True
        self.view_filter = None

        self.block_enabled = False
        self.block_rules: list[BlockRule] = []
        self._load_initial_blocklist()

    def _load_initial_blocklist(self) -> None:
        """The GUI passes the block list as a file so that it is active before the
        proxy accepts its first connection (not only after the bridge connected)."""
        path = os.environ.get("MITMGUI_BLOCKLIST_FILE")
        if not path or not os.path.isfile(path):
            return
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            result = self._cmd_set_blocklist(data)
            for err in result["errors"]:
                logger.warning("block list %s", err)
        except Exception as e:
            logger.warning("cannot load the block list: %s", e)

    # ------------------------------------------------------------------
    # connection to the GUI
    # ------------------------------------------------------------------

    async def running(self) -> None:
        if self.port <= 0:
            logger.warning("MITMGUI_PORT is not set; GUI bridge disabled")
            return
        try:
            reader, writer = await asyncio.open_connection(
                "127.0.0.1", self.port, limit=READ_LIMIT
            )
        except OSError as e:
            logger.error("cannot connect to the GUI on port %s: %s", self.port, e)
            ctx.master.shutdown()
            return

        self.writer = writer
        self.queue = asyncio.Queue()
        self.queue.put_nowait(
            self._encode(
                {
                    "type": "hello",
                    "token": self.token,
                    "version": mitmversion.VERSION,
                    "pid": os.getpid(),
                }
            )
        )
        for data in self.pending:
            self.queue.put_nowait(data)
        self.pending.clear()

        self._spawn(self._send_loop(writer))
        self._spawn(self._read_loop(reader))

    def done(self) -> None:
        for task in list(self.tasks):
            task.cancel()
        if self.writer is not None:
            try:
                self.writer.close()
            except Exception:
                pass
            self.writer = None

    def _spawn(self, coro) -> None:
        task = asyncio.create_task(coro)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    @staticmethod
    def _encode(obj) -> bytes:
        text = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
        # lone surrogates (from surrogateescape-decoded data) are replaced
        return (text + "\n").encode("utf-8", "replace")

    def _send(self, obj) -> None:
        data = self._encode(obj)
        if self.queue is None:
            self.pending.append(data)
        else:
            self.queue.put_nowait(data)

    async def _send_loop(self, writer: asyncio.StreamWriter) -> None:
        assert self.queue is not None
        try:
            while True:
                data = await self.queue.get()
                writer.write(data)
                await writer.drain()
        except (ConnectionError, OSError):
            pass

    async def _read_loop(self, reader: asyncio.StreamReader) -> None:
        try:
            while True:
                line = await reader.readline()
                if not line:
                    break
                try:
                    cmd = json.loads(line)
                except ValueError:
                    logger.warning("invalid command from GUI ignored")
                    continue
                if isinstance(cmd, dict):
                    # sequential on purpose: keeps command ordering intact
                    await self._handle_command(cmd)
        except (ConnectionError, OSError, asyncio.IncompleteReadError):
            pass
        except asyncio.CancelledError:
            return
        logger.info("GUI disconnected, shutting down")
        ctx.master.shutdown()

    async def _handle_command(self, cmd: dict) -> None:
        name = cmd.get("cmd")
        rid = cmd.get("rid")
        handler = getattr(self, f"_cmd_{name}", None) if isinstance(name, str) else None
        ok, data, err = True, None, None
        try:
            if handler is None:
                raise CommandError(f"unknown command: {name}")
            data = handler(cmd)
            if asyncio.iscoroutine(data):
                data = await data
        except CommandError as e:
            ok, err = False, str(e)
        except Exception as e:  # report unexpected errors instead of dying
            logger.exception("command %s failed", name)
            ok, err = False, f"{type(e).__name__}: {e}"
        if rid is not None:
            self._send({"type": "reply", "rid": rid, "ok": ok, "data": data, "error": err})
        elif not ok:
            logger.warning("command %s failed: %s", name, err)

    # ------------------------------------------------------------------
    # serialization
    # ------------------------------------------------------------------

    def _body(self, message) -> dict:
        raw = message.raw_content
        if raw is None:
            return {"raw_size": None, "size": None, "data": None, "truncated": False}
        try:
            content = message.get_content(strict=False)
        except Exception:
            content = raw
        if content is None:
            content = raw
        truncated = 0 <= self.body_limit < len(content)
        part = content[: self.body_limit] if truncated else content
        return {
            "raw_size": len(raw),
            "size": len(content),
            "data": _b64(part),
            "truncated": truncated,
        }

    def _request(self, req: http.Request, with_body: bool) -> dict:
        try:
            url = req.url
        except Exception:
            url = req.path
        try:
            pretty_url = req.pretty_url
        except Exception:
            pretty_url = url
        d = {
            "method": req.method,
            "scheme": req.scheme,
            "host": req.host,
            "port": req.port,
            "path": req.path,
            "http_version": req.http_version,
            "url": url,
            "pretty_url": pretty_url,
            "headers": _headers(req.headers),
            "timestamp_start": req.timestamp_start,
            "timestamp_end": req.timestamp_end,
        }
        if with_body:
            d["body"] = self._body(req)
        return d

    def _response(self, resp: http.Response, with_body: bool) -> dict:
        d = {
            "status_code": resp.status_code,
            "reason": resp.reason,
            "http_version": resp.http_version,
            "headers": _headers(resp.headers),
            "timestamp_start": resp.timestamp_start,
            "timestamp_end": resp.timestamp_end,
        }
        if with_body:
            d["body"] = self._body(resp)
        return d

    def _flow(self, flow: http.HTTPFlow, req_body: bool, resp_body: bool) -> dict:
        ws = None
        if flow.websocket is not None:
            w = flow.websocket
            ws = {
                "closed": w.timestamp_end is not None,
                "close_code": getattr(w, "close_code", None),
                "close_reason": _text(getattr(w, "close_reason", None)),
                "closed_by_client": getattr(w, "closed_by_client", None),
                "message_count": len(w.messages),
            }
        d = {
            "id": flow.id,
            "intercepted": bool(flow.intercepted),
            "is_replay": flow.is_replay,
            "live": bool(flow.live),
            "error": flow.error.msg if flow.error else None,
            "timestamp_created": flow.timestamp_created,
            "client": _conn(flow.client_conn, server=False),
            "server": _conn(flow.server_conn, server=True),
            "request": self._request(flow.request, req_body) if flow.request else None,
            "response": self._response(flow.response, resp_body) if flow.response else None,
            "websocket": ws,
            "blocked": flow.metadata.get(BLOCKED_KEY),
        }
        if self.view_filter is not None:
            d["view_match"] = self._matches(self.view_filter, flow)
        return d

    @staticmethod
    def _matches(flt, flow) -> bool:
        try:
            return bool(flt(flow))
        except Exception:
            return False

    def _emit(self, flow: http.HTTPFlow, event: str, req_body=False, resp_body=False) -> None:
        self._send(
            {"type": "flow", "event": event, "flow": self._flow(flow, req_body, resp_body)}
        )

    # ------------------------------------------------------------------
    # flow bookkeeping
    # ------------------------------------------------------------------

    def _remember(self, flow: http.HTTPFlow) -> None:
        if flow.id in self.flows:
            return
        self.flows[flow.id] = flow
        if len(self.flows) > self.max_flows:
            for fid in list(self.flows.keys()):
                if len(self.flows) <= self.max_flows:
                    break
                if not self.flows[fid].intercepted:
                    del self.flows[fid]

    def _get(self, fid) -> http.HTTPFlow:
        flow = self.flows.get(fid)
        if flow is None:
            raise CommandError("This flow is no longer available in the backend")
        return flow

    def _ignore(self, flow: http.HTTPFlow) -> None:
        """Stop reporting a flow that is still in progress (after drop/clear)."""
        if flow.live and flow.response is None and flow.error is None:
            if len(self.ignored) > IGNORED_IDS_LIMIT:
                self.ignored.clear()
            self.ignored.add(flow.id)

    def _should_intercept(self, flow: http.HTTPFlow, phase_enabled: bool) -> bool:
        if not (self.intercept_enabled and phase_enabled):
            return False
        if not flow.live or flow.is_replay or BLOCKED_KEY in flow.metadata:
            return False
        if self.intercept_filter is None:
            return True
        return self._matches(self.intercept_filter, flow)

    def _blocking_rule(self, flow: http.HTTPFlow) -> BlockRule | None:
        if not self.block_enabled or not flow.live:
            return None
        for rule in self.block_rules:
            try:
                if rule.matches(flow):
                    return rule
            except Exception:
                continue
        return None

    @staticmethod
    def _block(flow: http.HTTPFlow, rule: BlockRule) -> None:
        """Answer locally with 403 - the request never reaches the server."""
        flow.metadata[BLOCKED_KEY] = rule.text
        flow.response = http.Response.make(
            403,
            f"Blocked by mitmproxy GUI\nrule: {rule.text}\n".encode("utf-8"),
            {"Content-Type": "text/plain; charset=utf-8", "X-Blocked-By": "mitmproxy GUI"},
        )

    # ------------------------------------------------------------------
    # mitmproxy event hooks
    # ------------------------------------------------------------------

    def http_connect(self, flow: http.HTTPFlow) -> None:
        """Regular proxy mode: refuse the tunnel itself for blocked hosts."""
        if not self.block_enabled or not flow.live:
            return
        for rule in self.block_rules:
            if rule.matches_host(flow.request.host):
                self._block(flow, rule)
                self._remember(flow)
                self._emit(flow, "request", req_body=True, resp_body=True)
                return

    def request(self, flow: http.HTTPFlow) -> None:
        if flow.id in self.ignored:
            return
        self._remember(flow)
        rule = self._blocking_rule(flow)
        if rule is not None:
            self._block(flow, rule)
            self._emit(flow, "request", req_body=True, resp_body=True)
            return
        if self._should_intercept(flow, self.intercept_requests):
            flow.intercept()
        self._emit(flow, "request", req_body=True)

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        if flow.id in self.ignored:
            return
        self._remember(flow)
        self._emit(flow, "responseheaders")

    def response(self, flow: http.HTTPFlow) -> None:
        if flow.id in self.ignored:
            self.ignored.discard(flow.id)
            return
        self._remember(flow)
        if self._should_intercept(flow, self.intercept_responses):
            flow.intercept()
        self._emit(flow, "response", resp_body=True)

    def error(self, flow: http.HTTPFlow) -> None:
        if flow.id in self.ignored:
            self.ignored.discard(flow.id)
            return
        self._remember(flow)
        self._emit(flow, "error")

    def websocket_start(self, flow: http.HTTPFlow) -> None:
        if flow.id in self.ignored:
            return
        self._remember(flow)
        self._emit(flow, "websocket_start")

    def websocket_message(self, flow: http.HTTPFlow) -> None:
        if flow.id in self.ignored or flow.websocket is None or not flow.websocket.messages:
            return
        msg = flow.websocket.messages[-1]
        content = msg.content or b""
        truncated = 0 <= self.body_limit < len(content)
        part = content[: self.body_limit] if truncated else content
        self._send(
            {
                "type": "ws",
                "id": flow.id,
                "message": {
                    "from_client": bool(msg.from_client),
                    "is_text": bool(msg.is_text),
                    "timestamp": msg.timestamp,
                    "size": len(content),
                    "data": _b64(part),
                    "truncated": truncated,
                    "dropped": bool(getattr(msg, "dropped", False)),
                },
            }
        )

    def websocket_end(self, flow: http.HTTPFlow) -> None:
        if flow.id in self.ignored:
            return
        self._emit(flow, "websocket_end")

    # ------------------------------------------------------------------
    # edits
    # ------------------------------------------------------------------

    @staticmethod
    def _apply_request_edit(req: http.Request, edit: dict | None) -> None:
        if not edit:
            return
        try:
            if "method" in edit:
                req.method = str(edit["method"]).strip().upper()
            if "headers" in edit:
                req.headers = _make_headers(edit["headers"])
            if "url" in edit:
                # setting the URL also updates the Host header
                req.url = str(edit["url"]).strip()
            if "body" in edit:
                req.content = base64.b64decode(edit["body"] or "")
        except (ValueError, TypeError) as e:
            raise CommandError(f"invalid request edit: {e}") from None

    @staticmethod
    def _apply_response_edit(resp: http.Response, edit: dict | None) -> None:
        if not edit:
            return
        try:
            if "status_code" in edit:
                resp.status_code = int(edit["status_code"])
            if "reason" in edit:
                resp.reason = str(edit["reason"])
            if "headers" in edit:
                resp.headers = _make_headers(edit["headers"])
            if "body" in edit:
                resp.content = base64.b64decode(edit["body"] or "")
        except (ValueError, TypeError) as e:
            raise CommandError(f"invalid response edit: {e}") from None

    def _resume(self, flow: http.HTTPFlow) -> None:
        if flow.intercepted:
            flow.resume()
            self._emit(flow, "update")

    def _resume_all(self) -> int:
        count = 0
        for flow in list(self.flows.values()):
            if flow.intercepted:
                self._resume(flow)
                count += 1
        return count

    # ------------------------------------------------------------------
    # commands
    # ------------------------------------------------------------------

    def _cmd_ping(self, cmd: dict):
        return {"pong": True}

    def _cmd_set_intercept(self, cmd: dict):
        flt = _parse_filter(cmd.get("filter"))
        self.intercept_filter = flt
        self.intercept_requests = bool(cmd.get("requests", True))
        self.intercept_responses = bool(cmd.get("responses", True))
        self.intercept_enabled = bool(cmd.get("enabled", False))
        resumed = 0
        if not self.intercept_enabled:
            resumed = self._resume_all()
        return {"resumed": resumed}

    def _cmd_set_blocklist(self, cmd: dict):
        """Valid rules are applied even if some lines are invalid (reported back)."""
        rules: list[BlockRule] = []
        errors: list[str] = []
        for number, line in enumerate(cmd.get("rules") or [], start=1):
            text = str(line).strip()
            if not text or text.startswith("#"):
                continue
            try:
                rules.append(BlockRule(text))
            except CommandError as e:
                errors.append(f"line {number}: {e}")
        self.block_rules = rules
        self.block_enabled = bool(cmd.get("enabled", True))
        return {"count": len(rules), "errors": errors}

    def _cmd_set_view_filter(self, cmd: dict):
        flt = _parse_filter(cmd.get("filter"))
        self.view_filter = flt
        if flt is None:
            return {"ids": None}
        return {"ids": [fid for fid, f in self.flows.items() if self._matches(flt, f)]}

    def _cmd_resume(self, cmd: dict):
        flow = self._get(cmd.get("id"))
        if not flow.intercepted:
            raise CommandError("This flow is not intercepted")
        req_edit = cmd.get("request")
        resp_edit = cmd.get("response")
        self._apply_request_edit(flow.request, req_edit)
        if resp_edit:
            if flow.response is None:
                raise CommandError("There is no response yet")
            self._apply_response_edit(flow.response, resp_edit)
        flow.resume()
        self._emit(flow, "update", req_body=bool(req_edit), resp_body=bool(resp_edit))
        return None

    def _cmd_resume_all(self, cmd: dict):
        return {"resumed": self._resume_all()}

    def _cmd_kill(self, cmd: dict):
        flow = self._get(cmd.get("id"))
        if not flow.killable:
            raise CommandError("This flow cannot be killed")
        if flow.intercepted:
            # kill() clears the intercepted flag without waking the waiting
            # connection. Resume first (the connection task only runs after this
            # handler returns, so it already sees the killed state).
            flow.resume()
        flow.kill()
        self._emit(flow, "update")
        return None

    def _cmd_replay(self, cmd: dict):
        source = self._get(cmd.get("id"))
        flow = source.copy()
        flow.intercepted = False
        self._apply_request_edit(flow.request, cmd.get("request"))
        if flow.request.raw_content is None:
            raise CommandError("Cannot replay: the request body is not available")
        if flow.websocket is not None:
            raise CommandError("WebSocket flows cannot be replayed")
        ctx.master.commands.call("replay.client", [flow])
        return {"id": flow.id}

    def _cmd_drop(self, cmd: dict):
        count = 0
        for fid in cmd.get("ids") or []:
            flow = self.flows.pop(fid, None)
            if flow is None:
                continue
            if flow.intercepted:
                flow.resume()
            self._ignore(flow)
            count += 1
        return {"dropped": count}

    def _cmd_clear(self, cmd: dict):
        for flow in self.flows.values():
            if flow.intercepted:
                flow.resume()
            self._ignore(flow)
        count = len(self.flows)
        self.flows.clear()
        return {"dropped": count}

    def _cmd_save(self, cmd: dict):
        path = cmd.get("path")
        if not path:
            raise CommandError("path is required")
        ids = cmd.get("ids")
        if ids is None:
            flows = list(self.flows.values())
        else:
            flows = [self.flows[i] for i in ids if i in self.flows]
        tmp = path + ".tmp"
        with open(tmp, "wb") as fp:
            writer = flowio.FlowWriter(fp)
            for flow in flows:
                writer.add(flow)
        os.replace(tmp, path)
        return {"count": len(flows)}

    async def _cmd_load(self, cmd: dict):
        path = cmd.get("path")
        if not path or not os.path.isfile(path):
            raise CommandError(f"file not found: {path}")
        emit = bool(cmd.get("emit", True))
        keep = cmd.get("keep_ids")
        keep_set = set(keep) if keep is not None else None
        count = 0
        skipped = 0
        with open(path, "rb") as fp:
            reader = flowio.FlowReader(fp)
            try:
                for flow in reader.stream():
                    if not isinstance(flow, http.HTTPFlow):
                        skipped += 1
                        continue
                    if keep_set is not None and flow.id not in keep_set:
                        continue
                    flow.intercepted = False
                    if emit:
                        await ctx.master.load_flow(flow)
                        self._remember(flow)
                    else:
                        self._remember(flow)
                    count += 1
            except Exception as e:
                if count == 0:
                    raise CommandError(f"Cannot read the flow file: {e}") from None
                logger.warning("flow file partially loaded: %s", e)
        return {"count": count, "skipped": skipped}

    def _cmd_wireguard_conf(self, cmd: dict):
        """Client configurations of the running WireGuard mode servers."""
        configs = []
        proxyserver = ctx.master.addons.get("proxyserver")
        for instance in getattr(proxyserver, "servers", None) or []:
            client_conf = getattr(instance, "client_conf", None)
            if not callable(client_conf):
                continue
            try:
                conf = client_conf()
            except Exception as e:
                logger.warning("cannot read WireGuard client configuration: %s", e)
                continue
            if conf:
                mode = getattr(instance, "mode", None)
                configs.append(
                    {
                        "mode": getattr(mode, "full_spec", None) or str(mode or "wireguard"),
                        "conf": conf,
                        "running": bool(getattr(instance, "is_running", True)),
                    }
                )
        return {"configs": configs}

    def _cmd_shutdown(self, cmd: dict):
        ctx.master.shutdown()
        return None


addons = [Bridge()]
