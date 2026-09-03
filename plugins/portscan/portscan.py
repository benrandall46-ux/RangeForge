#!/usr/bin/env python3
"""RangeForge port scanner — parameterized version of the original THM script.
Adds argparse so the shell can pass --target / -p / --timeout / --threads.
Supports nmap-style port specs: 80,443  |  1-1024  |  -  (all ports)."""
import argparse
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed


def parse_ports(spec: str):
    if spec.strip() == "-":
        return range(1, 65536)
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            ports.update(range(int(lo), int(hi) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)


def probe(ip: str, port: int, timeout: float):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                return port
    except Exception:
        pass
    return None


def main():
    ap = argparse.ArgumentParser(description="Simple TCP connect scanner")
    ap.add_argument("--target", required=True, help="Target IP/host")
    ap.add_argument("-p", "--ports", default="1-1024", help="80,443 | 1-1024 | - (all)")
    ap.add_argument("--timeout", type=float, default=0.5)
    ap.add_argument("--threads", type=int, default=100)
    args = ap.parse_args()

    try:
        ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        print(f"Could not resolve {args.target}", file=sys.stderr)
        sys.exit(2)

    ports = parse_ports(args.ports)
    print(f"Scanning {args.target} ({ip}) — {len(ports)} ports, {args.threads} threads")
    open_ports = []
    with ThreadPoolExecutor(max_workers=args.threads) as ex:
        futures = {ex.submit(probe, ip, p, args.timeout): p for p in ports}
        for f in as_completed(futures):
            r = f.result()
            if r is not None:
                open_ports.append(r)
                print(f"OPEN {r}/tcp")

    open_ports.sort()
    if open_ports:
        print("Open Ports are: [" + ", ".join(map(str, open_ports)) + "]")
    else:
        print("Looks like no ports are open :(")


if __name__ == "__main__":
    main()
