# OpenVAS / GVM — how to run it

RangeForge talks to GVM directly over **GMP (XML over TLS, port 9390)** — the *client* is
built in. But **GVM itself is a Linux vulnerability-management appliance** (scanner + a
multi-GB feed database); it must run as a service on a Linux box (your Kali or a dedicated
GVM VM). RangeForge cannot host it — nothing can put GVM inside a Windows .exe. Set it up
once, then RangeForge drives it on its own.

## 1. Install + initialize GVM (on Kali)
```bash
sudo apt update && sudo apt install -y gvm
sudo gvm-setup            # creates the admin user and SYNCS THE FEEDS — this is slow
                          # (gigabytes; first run can take 30+ minutes). Let it finish.
sudo gvm-check-setup      # should end with "It seems like your GVM-XX installation is OK"
```
`gvm-setup` prints the generated **admin password** at the end — save it. To set your own:
```bash
sudo runuser -u _gvm -- gvmd --user=admin --new-password='YourStrongPassword'
```

## 2. Start the services
```bash
sudo gvm-start            # starts gvmd, ospd-openvas, gsad
```
Wait until the feeds finish loading (`sudo greenbone-feed-sync` if needed). Scans return
nothing useful until the NVT/SCAP feeds are in.

## 3. Expose GMP over TLS on 9390 (for RangeForge)
Modern gvmd listens on a **local unix socket** by default, so remote GMP isn't reachable
out of the box. The simplest, version-independent way to expose it as TLS on 9390 is a
`socat` bridge with a self-signed cert (RangeForge accepts self-signed):
```bash
# one-time: make a cert
openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/gvm.key -out /tmp/gvm.crt \
  -days 3650 -subj "/CN=gvm"
cat /tmp/gvm.crt /tmp/gvm.key > /tmp/gvm.pem

# bridge TLS:9390  ->  gvmd unix socket  (run while you want remote access)
sudo socat -d openssl-listen:9390,reuseaddr,fork,cert=/tmp/gvm.pem,verify=0 \
  unix-connect:/run/gvmd/gvmd.sock
```
(Install socat if needed: `sudo apt install -y socat`. The gvmd socket path is usually
`/run/gvmd/gvmd.sock`.)

## 4. Firewall
Allow the RangeForge host to reach TCP **9390** on the GVM box (lab network only).

## 5. Run it from RangeForge
Run tab → **OpenVAS / GVM Scan**:
- **Target** — host/IP/CIDR to scan (scope-checked)
- **GVM host** — the appliance IP (e.g. `192.168.50.93`), **GMP port** `9390`
- **GVM user / password** — the admin creds from step 1
- **Max wait** — minutes to poll before pulling the (possibly partial) report

RangeForge creates the target + task ("Full and fast" config), starts the scan, polls to
completion, and imports the results as CVSS-scored findings — usable in the report/History.

## Notes
- First feed sync + a full scan both take a while; that's GVM, not RangeForge.
- The `socat` bridge only runs while that command is up — script it or use a systemd unit
  if you want it persistent. Keep it on the lab network, never internet-facing.
- If RangeForge says **"GVM not reachable"**, check gvmd is running, the socat bridge is up,
  and port 9390 is open.
