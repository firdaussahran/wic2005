#!/usr/bin/env python3
"""Week 9 lab: add VLAN 30 (cameras) to a switch, and put port eth3 in it — over RESTCONF.

    python3 rc_vlan.py                  # sw1: POST the VLAN, PATCH the port, GET them back
    python3 rc_vlan.py --name Cameras   # a name the model rejects
    python3 rc_vlan.py --delete         # undo: remove eth3's access VLAN, then VLAN 30

Uses requests. Prints every request and response, so you can see the URLs, status codes and JSON.
"""
import argparse
import json
import os
import sys

import requests
import urllib3

# The lab switches use self-signed certificates, so this script skips certificate checks.
# On a real network you'd give requests the CA that signed the device's certificate instead.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
AUTH = (os.environ.get("LAB_USER", "admin"), os.environ.get("LAB_PASSWORD", "admin"))
JSON = "application/yang-data+json"


def call(method, url, body=None):
    data = None if body is None else json.dumps(body, indent=2)
    print(f"\n--- {method} {url} ---")
    if data:
        print(data)
    r = requests.request(method, url, data=data, auth=AUTH, verify=False, timeout=10,
                         headers={"Accept": JSON, **({"Content-Type": JSON} if data else {})})
    print(f"→ {r.status_code} {r.reason}   ({len(data or '')} bytes sent, {len(r.content)} bytes received)")
    if "Location" in r.headers:
        print(f"Location: {r.headers['Location']}")
    if r.content:
        print(r.text.strip())
    return r


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="sw1")
    ap.add_argument("--vlan", type=int, default=30)
    ap.add_argument("--name", default="cameras")
    ap.add_argument("--port", default="eth3")
    ap.add_argument("--delete", action="store_true", help="undo the change")
    a = ap.parse_args()
    data = f"https://{a.host}/restconf/data/example-vlans:"

    if a.delete:
        call("DELETE", f"{data}ports/port={a.port}/access-vlan")
        call("DELETE", f"{data}vlans/vlan={a.vlan}")
        return

    r = call("POST", f"{data}vlans", {"example-vlans:vlan": [{"id": a.vlan, "name": a.name}]})
    if not r.ok:
        sys.exit(1)
    r = call("PATCH", f"{data}ports/port={a.port}", {"example-vlans:port": [{"name": a.port, "access-vlan": a.vlan}]})
    if not r.ok:
        print(f"\nThe port change failed — but VLAN {a.vlan} is already live: each request applied on its own.")
        sys.exit(1)
    call("GET", f"{data}vlans/vlan={a.vlan}")
    call("GET", f"{data}ports/port={a.port}")


if __name__ == "__main__":
    main()
