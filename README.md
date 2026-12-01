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
  locally with `403` and never reach the server (HTTPS hosts are refused at `CONNECT`)
- **Proxy modes in the toolbar**: regular, upstream, reverse, socks5, local, wireguard, transparent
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
  another location can be set in **Settings**.
- [.NET 10 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/10.0) for the framework-dependent build
  (the self-contained build needs no runtime)

## Getting started

1. Start `mitmproxyGUI.exe`.
2. Choose a **Mode** in the toolbar (regular = normal HTTP(S) proxy on `127.0.0.1:8080`) and press **Start** (F5).
3. Send traffic through the proxy:
   - turn on **System Proxy** to route Windows apps that use the system proxy settings, or
   - configure `127.0.0.1:8080` as the proxy in your browser / tool, e.g. `curl -x http://127.0.0.1:8080 http://example.com`
4. To decrypt HTTPS, run **Tools → Install CA Certificate** once (Windows asks for confirmation).
   Firefox, Node.js, Java and Python (requests) use their own certificate stores and need extra setup.

### Block list

Open **Block List…** in the toolbar (or right-click a flow → *Block This URL / Block This Host*).
One rule per line:

| Rule | Blocks |
|---|---|
| `https://example.com/admin` | URLs starting with this text (any query string) |
| `example.com/path` | the same for http and https |
| `example.com` | the host and all of its subdomains |
| `*/robots.txt` | `*` matches any text |
| `https://example.com/$` | `$` at the end = exactly this URL |
| `~d example.com`, `py: …` | mitmproxy filter / Python expression |
| `# …` | comment |

Changes apply immediately; the **Block** toggle turns blocking on and off.

### Filter expressions

Input containing `~` is evaluated as a mitmproxy filter expression, input starting with `py:` as a Python
expression with these names: `flow req resp method host path url status ctype error req_text resp_text re json`.
See **Help → Filter Syntax** in the app for examples.

### WSL

- **mirrored networking**: WSL can use `127.0.0.1:8080` directly
  (`export http_proxy=http://127.0.0.1:8080 https_proxy=http://127.0.0.1:8080`).
- To force *all* traffic of a WSL distribution through mitmproxy, select the **wireguard** mode, press Start,
  open **WireGuard Config** → **For WSL** → **Copy WSL Commands** and paste them into bash in WSL.

### Local mode

Local mode intercepts the traffic of Windows processes without any proxy configuration (administrator rights required).
Enter process names next to the mode (e.g. `chrome,msedge`). Without process names **all** processes are
intercepted and HTTPS fails for apps that do not trust the mitmproxy CA — the app asks for confirmation first.

## Data locations

| What | Where |
|---|---|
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

```
mitmproxyGUI.exe (WPF)  <-- JSON lines over 127.0.0.1 TCP -->  mitmdump.exe + Backend/mitmgui_bridge.py (addon)
```

The GUI starts `mitmdump` with the bridge addon, which reports flows and executes commands
(intercept, resume, kill, replay, filter, block list, save/load). `mitmdump` runs inside a Windows job object,
so it never outlives the GUI.

## Security notes

- Installing the mitmproxy CA lets mitmproxy on this PC decrypt HTTPS. Keep `%USERPROFILE%\.mitmproxy` private
  and uninstall the certificate when you no longer need it.
- Only intercept traffic you are authorized to inspect.
