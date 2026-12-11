#!/usr/bin/env python3
"""Week 9 lab: add VLAN 30 (cameras) to a switch, and put port eth3 in it — over gNMI.

    python3 gn_vlan.py                           # sw1: Capabilities, one Set with two updates, Get
    python3 gn_vlan.py --name Cameras            # a name the model rejects
    python3 gn_vlan.py --also-bad                # the same Set plus one bad update: is anything applied?
    python3 gn_vlan.py --subscribe "/ports/port[name=eth3]/oper-status"   # stream changes (Ctrl-C to stop)
    python3 gn_vlan.py --delete                  # undo: one Set with two deletes

Uses pygnmi. Prints what it sends and what comes back. The lab switches serve gNMI without TLS
(insecure=True): fine on your own laptop, never on a real network.
"""
import argparse
import json
import logging
import os
import sys

from pygnmi.client import gNMIclient, gNMIException

USER = os.environ.get("LAB_USER", "admin")
PASSWORD = os.environ.get("LAB_PASSWORD", "admin")


def show(label, obj):
    text = json.dumps(obj, indent=2, default=str)
    print(f"\n--- {label} ---\n{text}")


def main():
    logging.getLogger("pygnmi").setLevel(logging.CRITICAL)  # this script prints its own errors
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="sw1")
    ap.add_argument("--vlan", type=int, default=30)
    ap.add_argument("--name", default="cameras")
    ap.add_argument("--port", default="eth3")
    ap.add_argument("--also-bad", action="store_true", help="add a third update the model rejects")
    ap.add_argument("--subscribe", metavar="PATH", help="stream ON_CHANGE updates for PATH")
    ap.add_argument("--delete", action="store_true", help="undo the change")
    a = ap.parse_args()

    with gNMIclient(target=(a.host, 9339), username=USER, password=PASSWORD, insecure=True) as gc:
        if a.subscribe:
            sub = {"subscription": [{"path": a.subscribe, "mode": "on_change"}], "mode": "stream", "encoding": "json_ietf"}
            show("Subscribe (STREAM, ON_CHANGE)", sub)
            print("\nWaiting for updates — change something from another terminal. Ctrl-C to stop.")
            try:
                for msg in gc.subscribe2(subscribe=sub):
                    show("update", msg)
            except KeyboardInterrupt:
                print("\nSubscription stopped.")
                sys.stdout.flush()
                os._exit(0)  # leave at once, without pygnmi's noise about the cancelled stream
            return

        caps = gc.capabilities()
        show("Capabilities", caps)

        vlan = f"/vlans/vlan[id={a.vlan}]"
        port = f"/ports/port[name={a.port}]"
        if a.delete:
            req = {"delete": [f"{port}/access-vlan", vlan]}
        else:
            req = {"update": [(vlan, {"name": a.name}), (port, {"access-vlan": a.vlan})]}
            if a.also_bad:
                req["update"].append(("/vlans/vlan[id=5000]", {"name": "too-big"}))
        show("Set", req)
        try:
            show("Set response", gc.set(encoding="json_ietf", **req))
        except gNMIException as e:
            cause = getattr(e, "orig_exc", None) or e.__cause__
            if cause is not None and hasattr(cause, "details"):
                print(f"\nSet FAILED — gRPC status {cause.code().name}: {cause.details()}")
            else:
                print(f"\nSet FAILED: {e}")
            print("A gNMI Set is one transaction: if any part fails, none of it is applied. Check:")
            show("Get after the failed Set", gc.get(path=["/vlans", port], datatype="config", encoding="json_ietf"))
            sys.exit(1)
        show("Get", gc.get(path=[vlan, port], datatype="all", encoding="json_ietf") if not a.delete else gc.get(path=[port], encoding="json_ietf"))


if __name__ == "__main__":
    main()
