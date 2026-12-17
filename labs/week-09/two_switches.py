#!/usr/bin/env python3
"""Week 9 lab: add VLAN 30 (cameras) across two switches — the obvious way.

sw1 is an access switch: VLAN 30 goes on it, and port eth3 joins it.
sw2 is the core switch: VLAN 30 goes on it, and its uplink trunk carries it.

The cameras only work if both switches have the change. This script edits and commits each
switch in turn, over NETCONF — one transaction per switch.

    python3 two_switches.py
"""
import argparse
import os
import sys

from ncclient import manager
from ncclient.operations import RPCError

USER = os.environ.get("LAB_USER", "admin")
PASSWORD = os.environ.get("LAB_PASSWORD", "admin")
NCOP = 'xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0" nc:operation="create"'

CHANGES = {
    "sw1": f"""<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
  <vlans xmlns="urn:example:vlans"><vlan {NCOP}><id>30</id><name>cameras</name></vlan></vlans>
  <ports xmlns="urn:example:vlans"><port><name>eth3</name><access-vlan>30</access-vlan></port></ports>
</config>""",
    "sw2": f"""<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
  <vlans xmlns="urn:example:vlans"><vlan {NCOP}><id>30</id><name>cameras</name></vlan></vlans>
  <ports xmlns="urn:example:vlans"><port><name>uplink</name><trunk-vlans>30</trunk-vlans></port></ports>
</config>""",
}
SHOW = '<filter type="subtree"><vlans xmlns="urn:example:vlans"><vlan><id>30</id></vlan></vlans></filter>'


def connect(host):
    return manager.connect(host=host, port=830, username=USER, password=PASSWORD, hostkey_verify=False,
                           look_for_keys=False, allow_agent=False, timeout=30)


def vlan30(host):
    with connect(host) as m:
        xml = m.get_config(source="running", filter=SHOW).data_xml
    if "<name>" not in xml:
        return "no VLAN 30"
    return "VLAN 30 is " + xml.split("<name>")[1].split("</name>")[0]


def main():
    argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter).parse_args()
    failed = False
    for host, config in CHANGES.items():
        print(f"{host}: editing the candidate and committing…")
        try:
            with connect(host) as m:
                m.edit_config(target="candidate", config=config)
                m.commit()
            print(f"{host}: committed")
        except RPCError as e:
            print(f"{host}: FAILED — {e.tag}: {e.message}")
            failed = True
            break

    print("\nWhat the network looks like now:")
    for host in CHANGES:
        print(f"  {host}: {vlan30(host)}")
    if failed:
        print("\nEach commit was all-or-nothing — on its own switch. The change as a whole wasn't.")
        sys.exit(1)


if __name__ == "__main__":
    main()
