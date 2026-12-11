#!/usr/bin/env python3
"""Week 9 lab: add VLAN 30 (cameras) across two switches — all or nothing.

The same change as two_switches.py, made safely, in the four phases from the lecture:

  1. Prepare  on every switch: lock the candidate, edit it, validate it
  2. Decide   if any switch failed: discard the changes everywhere, unlock, and stop
  3. Commit   a confirmed commit on every switch
  4. Confirm  check the network, then confirm every commit — or don't, and let them all roll back

    python3 two_switches_safe.py                 # the real thing
    python3 two_switches_safe.py --no-confirm    # commit, then don't confirm: watch both roll back

Finish the functions marked TODO. Each one is a few lines of ncclient: look at nc_vlan.py for the
calls (m.lock, m.edit_config, m.validate, m.commit, m.discard_changes, m.unlock).
"""
import argparse
import os
import sys
import time

from ncclient import manager
from ncclient.operations import RPCError

from two_switches import CHANGES, vlan30

USER = os.environ.get("LAB_USER", "admin")
PASSWORD = os.environ.get("LAB_PASSWORD", "admin")
TIMEOUT = 30  # seconds each switch waits for the confirming commit


def connect(host):
    return manager.connect(host=host, port=830, username=USER, password=PASSWORD, hostkey_verify=False,
                           look_for_keys=False, allow_agent=False, timeout=30)


def prepare(m, host):
    """Lock sw's candidate, load the change into it, and validate it. Raise RPCError if anything fails."""
    # TODO: three RPCs: lock the candidate, edit_config with CHANGES[host], validate the candidate.
    raise NotImplementedError("prepare")


def discard(m, host):
    """Throw away this switch's candidate changes and release its lock. Must not fail if there's nothing to discard."""
    # TODO: discard_changes, then unlock the candidate. Catch RPCError for the unlock: maybe it was never locked.
    raise NotImplementedError("discard")


def commit_confirmed(m, host):
    """A confirmed commit that rolls back by itself unless confirmed within TIMEOUT seconds."""
    # TODO: one commit RPC. ncclient wants the timeout as a string.
    raise NotImplementedError("commit_confirmed")


def confirm(m, host):
    """Confirm the pending commit, and release the lock."""
    # TODO: a plain commit confirms a pending confirmed commit (same session). Then unlock.
    raise NotImplementedError("confirm")


def check():
    """Is the change working on the whole network? Here: both switches report VLAN 30 as cameras."""
    return all(vlan30(host) == "VLAN 30 is cameras" for host in CHANGES)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--no-confirm", action="store_true", help="commit, but never confirm")
    a = ap.parse_args()
    sys.stdout.reconfigure(line_buffering=True)  # show each line at once, even through | tee

    sessions = {host: connect(host) for host in CHANGES}  # stay connected until the end

    print("1. Prepare")
    failed = None
    for host, m in sessions.items():
        try:
            prepare(m, host)
            print(f"   {host}: locked, edited, validated")
        except RPCError as e:
            print(f"   {host}: FAILED — {e.tag}: {e.message}")
            failed = host
            break

    print("2. Decide")
    if failed:
        for host, m in sessions.items():
            discard(m, host)
            print(f"   {host}: changes discarded, unlocked")
        print("\nNothing was committed anywhere.")
    else:
        print("   every switch prepared: go ahead")
        print(f"3. Commit (confirmed, {TIMEOUT} s)")
        for host, m in sessions.items():
            commit_confirmed(m, host)
            print(f"   {host}: committed — rolls back in {TIMEOUT} s unless confirmed")

        print("4. Confirm")
        if check() and not a.no_confirm:
            for host, m in sessions.items():
                confirm(m, host)
                print(f"   {host}: confirmed")
        else:
            print(f"   not confirming — waiting {TIMEOUT + 3} s for every switch to roll back by itself…")
            time.sleep(TIMEOUT + 3)

    print("\nWhat the network looks like now:")
    for host in CHANGES:
        print(f"  {host}: {vlan30(host)}")
    for m in sessions.values():
        m.close_session()
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
