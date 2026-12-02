# mitmproxy GUI

A native Windows GUI for [mitmproxy](https://mitmproxy.org/), built with WPF on .NET 10.

It drives the `mitmdump.exe` that is already installed on your PC through a small bridge addon,
so you get mitmproxy's engine with a desktop UI: a live flow list, request/response inspection,
interception and editing, replay, URL blocking and more.

## Features

- **Live flow list** with method, host, path, status, type, size and duration
- **Details pane**: headers, body viewer (auto / text / pretty JSON / hex / image, charset aware),
  WebSocket messages, connection, TLS and timing details
- **Filtering**
  - plain text (matches URL, method, status, content type)
  - mitmproxy filter expressions, e.g. `~d example.com & ~m POST`
  - Python expressions, e.g. `py: status and status >= 400`
- **Intercept**: pause matching requests/responses, edit them (method, URL, headers, body, status) and resume, or kill them
- **Replay** and **edit & replay**
- **Block list**: block URLs, hosts or patterns without writing a script — matching requests are answered
  locally with an ordinary-looking response of your choice (`403`, `404`, `503 …`, a redirect, or a dropped
  connection) and never reach the server
- **Proxy modes in the toolbar**: regular, upstream, reverse, socks5, local, wireguard, transparent
- **User-Agent selector** in the toolbar: send every request with a browser preset (Chrome, Edge, Firefox, Safari,
  iPhone, Android, Googlebot, curl) or a custom User-Agent; the client hints `Sec-CH-UA*` are removed so they do not
  contradict it
- **Outbound route**: send mitmproxy's outgoing connections through another HTTP(S) proxy (with authentication
  and a bypass list) or through the **built-in OpenVPN client**, in any mode
- **System proxy** toggle — Windows proxy settings point to the app while the proxy runs and are restored
  on stop, exit and after a crash
- **CA certificate** install / uninstall for the current user
- **Python addon scripts** (`-s`): register mitmproxy addons, create a sample, scripts reload on save and their
  output appears in the log pane
- **WireGuard client configuration** dialog, including ready-to-paste commands for WSL
- Save / open `.mitm` flow files, export **HAR**, copy as **cURL** or raw HTTP

## Requirements

- Windows 10 / 11 (x64)
- [mitmproxy](https://mitmproxy.org/) 12 (`mitmdump.exe`, tested with 12.3.1).
  The standard installer location (`C:\Program Files\mitmproxy\bin`) and `PATH` are detected automatically;
  another location can be set in **Settings → mitmdump**.
- [.NET 10 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/10.0) for the framework-dependent build
  (the self-contained build needs no runtime)

## Getting started

1. Start `mitmproxyGUI.exe`.
2. Choose the mode in the **Proxy** group of the toolbar (regular = normal HTTP(S) proxy on `127.0.0.1:8080`) and
   press **Start** (F5).

   The toolbar is grouped: **Proxy** (how clients reach mitmproxy) · **Outbound** (how mitmproxy's own connections
   leave the PC) · **Block** · **Intercept** · **Flows** (open / save / clear) · **Settings**.
   The Settings window has one tab per area: Proxy · Outbound · System Proxy · Scripts · mitmdump · GUI.
3. Send traffic through the proxy:
   - turn on **System Proxy** to route Windows apps that use the system proxy settings (shown in the regular and
     upstream modes only — the other modes do not use proxy settings), or
   - configure `127.0.0.1:8080` as the proxy in your browser / tool, e.g. `curl -x http://127.0.0.1:8080 http://example.com`
4. To decrypt HTTPS, run **Tools → Install CA Certificate** once (Windows asks for confirmation).
   Firefox, Node.js, Java and Python (requests) use their own certificate stores and need extra setup.

### Block list

Open **Block → Edit List…** in the toolbar (or **Tools → Block List…**, or right-click a flow →
*Block This URL / Block This Host*).
One rule per line:

| Rule | Blocks |
| --- | --- |
| `https://example.com/admin` | URLs starting with this text (any query string) |
| `example.com/path` | the same for http and https |
| `example.com` | the host and all of its subdomains |
| `*/robots.txt` | `*` matches any text |
| `https://example.com/$` | `$` at the end = exactly this URL |
| `~d example.com`, `py: …` | mitmproxy filter / Python expression |
| `# …` | comment |

Changes apply immediately; the **Block** toggle in the toolbar (shows **On** / **Off**) turns blocking on and off.

#### Answers

Blocked requests get the **default answer** of the dialog (`403` with an empty body unless changed) or the rule's
own answer after `=>`. The answer looks like a normal server response: it carries no "blocked" text or header —
only the flow list of the app shows which rule matched.

| Answer | Response |
| --- | --- |
| `404` | status only, standard reason phrase, empty body |
| `503 "Service Unavailable"` | status and body (`\n` allowed); HTML / JSON / text is detected from the first character |
| `200 {"items": []}` | unquoted body text works too |
| `302 https://example.org/` | redirect (301 / 302 / 303 / 307 / 308) |
| `drop` | the connection is closed without an answer |

```text
example.com/api/*   => 404
tracker.example     => 503 "Service Unavailable"
*/telemetry         => drop
```

HTTPS: by default, tunnels (`CONNECT`) to hosts blocked by a plain host rule are refused — this works without the
mitmproxy CA, but clients only show a connection error. Rules with their own `=> answer` (and all host rules when
**HTTPS: refuse connections to blocked hosts** is off) answer inside the decrypted HTTPS connection instead, which
requires clients to trust the mitmproxy CA.

### User-Agent

Choose the User-Agent in the **User-Agent** group of the toolbar. **Don't change** leaves requests as they are; a
preset or **Custom** (the string set in **Settings → User-Agent**) replaces the `User-Agent` header of every request
and removes the `Sec-CH-UA*` client hints. The change applies immediately. The flow list shows the request as it was
sent, i.e. with the replaced User-Agent.

### Filter expressions

Input containing `~` is evaluated as a mitmproxy filter expression, input starting with `py:` as a Python
expression with these names: `flow req resp method host path url status ctype error req_text resp_text re json`.
See **Help → Filter Syntax** in the app for examples.

### WSL

- **mirrored networking**: WSL can use `127.0.0.1:8080` directly
  (`export http_proxy=http://127.0.0.1:8080 https_proxy=http://127.0.0.1:8080`).
- To force *all* traffic of a WSL distribution through mitmproxy, select the **wireguard** mode, press Start,
  open **WireGuard Config** → **Copy WSL Commands** and paste them into bash in WSL (the commands drop the DNS line,
  adapt the configuration for wg-quick in WSL and trust the mitmproxy CA).

### Local mode

Local mode intercepts the traffic of Windows processes without any proxy configuration (administrator rights required).
Enter process names next to the mode (e.g. `chrome,msedge`). Without process names **all** processes are
intercepted and HTTPS fails for apps that do not trust the mitmproxy CA — the app asks for confirmation first.

### Outbound proxy

Route mitmproxy's own outgoing connections through another proxy — for example a corporate proxy or an HTTP
proxy reachable through a VPN (`client → mitmproxy → outbound proxy → internet`). Unlike the *upstream* mode,
this works with every mode (regular, local, wireguard, …).

1. **Settings → Outbound** tab (or **Outbound → Outbound Settings…**): choose **HTTP(S) proxy**, enter the proxy URL
   (`http://host:port`), optionally a user name / password and a bypass list (hosts that connect directly, e.g.
   `localhost;127.*;.corp.example.com`).
2. Turn it on with **Outbound: HTTP Proxy** in the toolbar (or the **Outbound** menu). Changes apply immediately; the status bar shows
   `via http://host:port`, and the *Details* tab of a flow shows the proxy it went through.

Notes:

- Only HTTP(S) proxies can be chained (mitmproxy cannot use a SOCKS proxy upstream).
- While it is on nothing is sent directly except bypassed hosts: if the proxy refuses or is unreachable the
  request fails with `502` instead of falling back to a direct connection.
- HTTP(S) traffic is routed; other TCP/UDP traffic and DNS lookups are not.
- The password is stored encrypted for your Windows account (DPAPI) and is never put on the command line.

### OpenVPN (built-in client)

`client → mitmproxy → OpenVPN tunnel → internet`, without installing OpenVPN, without administrator rights and
without changing the routes of the PC — only mitmproxy's outgoing connections use the tunnel.

1. **Settings → Outbound** tab: choose **OpenVPN (built-in client)**, select the `.ovpn` file and enter the user name and
   password (for commercial VPNs usually the "manual configuration" credentials).
2. Turn it on with **Outbound: OpenVPN** in the toolbar (or the **Outbound** menu). The status bar shows the
   address assigned by the VPN server.

Not to be confused with the **wireguard** mode: there clients connect *to* mitmproxy over WireGuard (inbound,
**Proxy → WireGuard Client Configuration…**), while OpenVPN is the way mitmproxy's own connections *leave* the PC.
In **local** mode the app never captures its own traffic, so the tunnel keeps working even when all processes are
intercepted.

The client is written in C# (`src/MitmproxyGui.OpenVpn`): the OpenVPN protocol, a small TCP/IP stack and DNS run in
user space inside the app, and mitmproxy reaches them through a local HTTP proxy on `127.0.0.1`.

- Supported: UDP, `tls-auth`, TLS 1.2/1.3 with client certificates, `auth-user-pass`, AES-128/256-GCM data channel,
  `comp-lzo no` / `compress stub(-v2)`, `fragment`, `verify-x509-name`, `ns-cert-type` / `remote-cert-tls`.
- Not supported (yet): TCP servers, `tls-crypt`, CBC ciphers, real compression, IPv6 destinations, key renegotiation.
- DNS lookups for routed requests are made inside the tunnel. If the tunnel drops it reconnects automatically;
  meanwhile requests fail with `502` — nothing is sent directly. Rejected credentials are not retried.

`tools/OpenVpnProbe` checks a configuration without the GUI (it never prints credentials or keys):

```powershell
dotnet run --project tools/OpenVpnProbe -- client.ovpn auth.txt            # connect, DNS + ping through the tunnel
dotnet run --project tools/OpenVpnProbe -- client.ovpn auth.txt --proxy    # local proxy + curl tests
```

## Data locations

| What | Where |
| --- | --- |
| Settings, block list | `%LOCALAPPDATA%\mitmproxyGUI` (override with the `MITMPROXYGUI_DATA_DIR` environment variable) |
| CA certificate, WireGuard keys | `%USERPROFILE%\.mitmproxy` (managed by mitmproxy) |

## Building from source

```powershell
dotnet build MitmproxyGui.slnx -c Release
# single-file, framework-dependent
dotnet publish src/MitmproxyGui/MitmproxyGui.csproj -c Release -r win-x64 --self-contained false -p:PublishSingleFile=true
```

Tests for the bridge addon (runs the real mitmdump against a local HTTP server):

```powershell
python tools/bridge_smoke_test.py "C:\Program Files\mitmproxy\bin\mitmdump.exe"
```

## How it works

```text
mitmproxyGUI.exe (WPF)  <-- JSON lines over 127.0.0.1 TCP -->  mitmdump.exe + Backend/mitmgui_bridge.py (addon)
```

The GUI starts `mitmdump` with the bridge addon, which reports flows and executes commands
(intercept, resume, kill, replay, filter, block list, save/load). `mitmdump` runs inside a Windows job object,
so it never outlives the GUI.

## Security notes

- Installing the mitmproxy CA lets mitmproxy on this PC decrypt HTTPS. Keep `%USERPROFILE%\.mitmproxy` private
  and uninstall the certificate when you no longer need it.
- Only intercept traffic you are authorized to inspect.
