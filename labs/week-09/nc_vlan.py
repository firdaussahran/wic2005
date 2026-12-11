#!/usr/bin/env python3
"""Week 9 lab: add VLAN 30 (cameras) to a switch, and put port eth3 in it — over NETCONF.

    python3 nc_vlan.py                       # sw1: lock, edit the candidate, validate, commit, unlock
    python3 nc_vlan.py --op create           # 'create' instead of 'merge': fails if VLAN 30 exists
    python3 nc_vlan.py --name Cameras        # a name the model rejects
    python3 nc_vlan.py --target running      # try to skip the candidate
    python3 nc_vlan.py --confirmed 60        # confirmed commit — and don't confirm it
    python3 nc_vlan.py --hold-lock 120       # just lock the candidate and wait
    python3 nc_vlan.py --delete              # undo: remove eth3's access VLAN and VLAN 30

Uses ncclient. Prints every RPC it sends and every reply, so you can see the XML.
"""
import argparse
import os
import sys
import time

from lxml import etree
from ncclient import manager
from ncclient.operations import RPCError

USER = os.environ.get("LAB_USER", "admin")
PASSWORD = os.environ.get("LAB_PASSWORD", "admin")

ADD = """<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
  <vlans xmlns="urn:example:vlans">
    <vlan xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0" nc:operation="{op}">
      <id>{vlan}</id>
      <name>{name}</name>
    </vlan>
  </vlans>
  <ports xmlns="urn:example:vlans">
    <port>
      <name>{port}</name>
      <access-vlan>{vlan}</access-vlan>
    </port>
  </ports>
</config>"""

DELETE = """<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
  <ports xmlns="urn:example:vlans">
    <port>
      <name>{port}</name>
      <access-vlan xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0" nc:operation="remove"/>
    </port>
  </ports>
  <vlans xmlns="urn:example:vlans">
    <vlan xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0" nc:operation="remove">
      <id>{vlan}</id>
    </vlan>
  </vlans>
</config>"""

SHOW = """<filter type="subtree">
  <vlans xmlns="urn:example:vlans"/>
  <ports xmlns="urn:example:vlans"><port><name>{port}</name></port></ports>
</filter>"""


def show(label, text):
    text = str(text).strip()
    print(f"\n--- {label} ({len(text.encode())} bytes) ---\n{text}")


def rpc(label, sent, call):
    """Run one RPC, printing what went out and what came back."""
    if sent:
        show(f"{label}: sent", sent)
    try:
        reply = call()
    except RPCError as e:
        show(f"{label}: rpc-error", etree.tostring(e.xml, pretty_print=True).decode() if getattr(e, "xml", None) is not None else e)
        print(f"\n{label} FAILED: {e.tag} — {e.message}")
        raise
    show(f"{label}: reply", reply.xml)
    return reply


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="sw1")
    ap.add_argument("--vlan", type=int, default=30)
    ap.add_argument("--name", default="cameras")
    ap.add_argument("--port", default="eth3")
    ap.add_argument("--op", default="merge", choices=["merge", "create", "replace"])
    ap.add_argument("--target", default="candidate", choices=["candidate", "running"])
    ap.add_argument("--confirmed", type=int, metavar="SECONDS", help="confirmed commit, then wait without confirming")
    ap.add_argument("--hold-lock", type=int, metavar="SECONDS", help="lock the candidate and hold it")
    ap.add_argument("--delete", action="store_true", help="undo the change")
    a = ap.parse_args()

    with manager.connect(host=a.host, port=830, username=USER, password=PASSWORD, hostkey_verify=False,
                         look_for_keys=False, allow_agent=False, timeout=30) as m:
        print(f"Connected to {a.host}: NETCONF session {m.session_id}")
        print(f":candidate supported? {':candidate' in m.server_capabilities}")

        if a.hold_lock:
            rpc("lock", "<lock><target><candidate/></target></lock>", lambda: m.lock("candidate"))
            print(f"\nHolding the candidate lock for {a.hold_lock} s (Ctrl-C to let go)…")
            try:
                time.sleep(a.hold_lock)
            except KeyboardInterrupt:
                pass
            return

        config = (DELETE if a.delete else ADD).format(op=a.op, vlan=a.vlan, name=a.name, port=a.port)
        try:
            rpc("lock", "<lock><target><candidate/></target></lock>", lambda: m.lock("candidate"))
        except RPCError:
            sys.exit(1)
        try:
            rpc("edit-config", config, lambda: m.edit_config(target=a.target, config=config))
            rpc("validate", "<validate><source><candidate/></source></validate>", lambda: m.validate(source="candidate"))
            if a.confirmed:
                rpc("commit (confirmed)", f"<commit><confirmed/><confirm-timeout>{a.confirmed}</confirm-timeout></commit>",
                    lambda: m.commit(confirmed=True, timeout=str(a.confirmed)))
            else:
                rpc("commit", "<commit/>", lambda: m.commit())
        except RPCError:
            m.discard_changes()
            print("\nDiscarded the candidate's changes: nothing was committed.")
            sys.exit(1)
        finally:
            m.unlock("candidate")

        rpc("get-config", f"<get-config><source><running/></source>{SHOW.format(port=a.port)}</get-config>",
            lambda: m.get_config(source="running", filter=SHOW.format(port=a.port)))

        if a.confirmed:
            print(f"\nThe change is live, but only for {a.confirmed} s unless confirmed. Not confirming it.")
            print(f"Keeping this session open for {a.confirmed + 5} s — watch the switch's log, or read the VLANs from another terminal.")
            try:
                time.sleep(a.confirmed + 5)
            except KeyboardInterrupt:
                print("\nCtrl-C: closing the session before the timeout — the switch rolls back at once.")
                return
            rpc("get-config after the timeout", None, lambda: m.get_config(source="running", filter=SHOW.format(port=a.port)))


if __name__ == "__main__":
    main()
