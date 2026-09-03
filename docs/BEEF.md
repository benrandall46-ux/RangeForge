# BeEF (browser hooking) — usage

> **Authorized lab use only.** Only hook browsers on systems you own or are explicitly
> authorized to test. The hook server binds to **loopback by default**; LAN binding is an
> opt-in that shows a warning and may require an admin URL ACL. Starting the server shows
> a consent prompt. Keep this inside an isolated lab network.

## What it does
RangeForge serves a small `hook.js`. A browser that loads it (in your lab) registers a
session and polls the server for JavaScript commands; you queue "modules" from the **BeEF**
tab and their results come back and are stored in SQL.

## Workflow
1. **BeEF tab → Start** (confirm the authorized-use prompt). Server listens on
   `http://localhost:<port>` (or your LAN IP if you opted in).
2. Copy the **hook snippet** (`<script src="…/hook.js"></script>`) and embed it in a lab
   page — e.g. a DVWA XSS sink, a test page you host, or a page you control.
3. When a lab browser loads that page it appears in the **hooked browsers** grid.
4. Select it to see **Browser details** and its **command log**.
5. Run modules: **Alert**, **Get cookies**, **Get URL**, **Redirect**, or **custom JS**.
6. **Autorun** (optional): auto-run one JS payload on every newly hooked browser.
7. **Report**: consolidate hooked browsers + results into an HTML report.

## Keep-alive
The hook polls continuously and **re-registers** if its session is lost (server restart or
expiry), so a session survives transient drops. This is transparent reconnection within the
page that loaded the hook — not a hidden/pop-under technique.

## Data
Sessions and command results persist to `dbo.BeefSessions` / `dbo.BeefResults`.

## Notes on AV/EDR
A hook server is offensive tooling; endpoint protection may flag it. Run it only in your
lab, add a Defender exclusion for your dev folder if needed, and don't expose it to the
internet.
