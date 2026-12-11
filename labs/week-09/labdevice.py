#!/usr/bin/env python3
"""Week 9 lab: a small switch that speaks NETCONF, RESTCONF and gNMI.

Run one copy per switch, each on its own loopback address (see the lab):
    python3 labdevice.py --name sw1 --addr 127.0.0.11 > sw1.log 2>&1 &

Every copy holds Week 8's example-vlans data and serves it three ways, on the standard ports:

  NETCONF   SSH, port 830, subsystem "netconf"   candidate, validate, commit, confirmed commit, locks
  RESTCONF  HTTPS, port 443, /restconf           application/yang-data+json; each request applies on its own
  gNMI      gRPC, port 9339 (no TLS, lab only)   Capabilities, Get, Set (atomic), Subscribe

All three read and change the same data, checked against the model's rules (range, length,
pattern, enumeration, mandatory, must and leafref). Login: admin / admin. That's a lab password, so it
protects nothing: real devices get real credentials, kept out of code.

The log shows every request, how many bytes it took each way, and every commit and rollback.
Everything is kept in memory: restart the switch and it's back to its starting state.

Needs: pip install ncclient requests pygnmi   (for paramiko, grpcio and the gNMI definitions)
"""
import argparse
import base64
import copy
import json
import os
import re
import socket
import ssl
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from concurrent import futures
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import parse_qs, unquote, urlparse

import grpc
import logging
import paramiko
from pygnmi.spec.v080 import gnmi_pb2, gnmi_pb2_grpc

USER, PASSWORD = "admin", "admin"
MODULE, NS, PREFIX, REVISION = "example-vlans", "urn:example:vlans", "vl", "2026-11-27"
NC = "urn:ietf:params:xml:ns:netconf:base:1.0"
EOM = b"]]>]]>"

# ---------------------------------------------------------------- the model (example-vlans) ---

LISTS = {"vlans": ("vlan", "id"), "ports": ("port", "name")}
LEAVES = {
    "vlans": {"id": "uint16", "name": "string", "purpose": "enum", "qos-priority": "uint8"},
    "ports": {"name": "string", "enabled": "boolean", "access-vlan": "uint16", "trunk-vlans": "leaf-list"},
}
STATE_LEAVES = {"vlans": ("member-count",), "ports": ("oper-status",)}
NAME_RE = re.compile(r"[a-z][a-z0-9-]*")
PURPOSES = ("data", "voice", "management")


class YangError(Exception):
    """One error, in NETCONF's terms. RESTCONF and gNMI translate it."""

    def __init__(self, tag, message, path=None, etype="application", app_tag=None, info=None, http=None):
        super().__init__(message)
        self.tag, self.message, self.path, self.etype, self.app_tag, self.info = tag, message, path, etype, app_tag, info
        self.http = http  # a RESTCONF status, where it differs from the usual one for the tag


def xpath(cont, key=None, leaf=None):
    lst, k = LISTS[cont]
    p = f"/{MODULE}:{cont}"
    if key is not None:
        p += f"/{lst}[{k}='{key}']"
    if leaf:
        p += f"/{leaf}"
    return p


def parse_leaf(cont, key, leaf, raw, from_text):
    """Turn a value from XML (text) or JSON into Python, checking its type and restrictions."""
    path = xpath(cont, key, leaf)
    kind = LEAVES[cont].get(leaf)
    if kind is None:
        raise YangError("unknown-element", f'Node "{leaf}" not found in the "{MODULE}" module.', path, "application")
    if kind in ("uint16", "uint8") or (kind == "leaf-list"):
        if from_text:
            if not re.fullmatch(r"\s*\d+\s*", str(raw)):
                t = "uint8" if kind == "uint8" else "uint16"
                raise YangError("invalid-value", f'Invalid {t} value "{raw}".', path)
            v = int(raw)
        else:
            if isinstance(raw, bool) or not isinstance(raw, int):
                t = "uint8" if kind == "uint8" else "uint16"
                raise YangError("invalid-value", f'Invalid non-number-encoded {t} value "{raw}".', path)
            v = raw
        lo, hi = (0, 7) if kind == "uint8" else (1, 4094)
        if leaf == "access-vlan":
            lo, hi = 0, 65535
        if not lo <= v <= hi:
            raise YangError("invalid-value", f'Unsatisfied range - value "{v}" is out of the allowed range.', path)
        return v
    if kind == "boolean":
        if from_text:
            if raw not in ("true", "false"):
                raise YangError("invalid-value", f'Invalid boolean value "{raw}".', path)
            return raw == "true"
        if not isinstance(raw, bool):
            raise YangError("invalid-value", f'Invalid non-boolean-encoded boolean value "{raw}".', path)
        return raw
    if not isinstance(raw, str):
        raise YangError("invalid-value", f'Invalid non-string-encoded string value "{raw}".', path)
    if kind == "enum":
        if raw not in PURPOSES:
            raise YangError("invalid-value", f'Invalid enumeration value "{raw}".', path)
        return raw
    if cont == "vlans" and leaf == "name":
        if not 1 <= len(raw) <= 32:
            raise YangError("invalid-value", f'Unsatisfied length - string "{raw}" length is not allowed.', path)
        if not NAME_RE.fullmatch(raw):
            raise YangError("invalid-value", f'Unsatisfied pattern - "{raw}" does not conform to "[a-z][a-z0-9-]*".', path)
    return raw


def parse_key(cont, raw, from_text):
    if cont == "vlans":
        return parse_leaf("vlans", raw, "id", raw, from_text)
    if not isinstance(raw, str) or not raw:
        raise YangError("invalid-value", f'Invalid port name "{raw}".', xpath(cont))
    return raw


def validate(cfg):
    """Whole-datastore rules: mandatory, must and leafref. Raises the first problem found."""
    for vid in sorted(cfg["vlans"]):
        v = cfg["vlans"][vid]
        if "name" not in v:
            raise YangError("invalid-value", 'Mandatory node "name" instance does not exist.', xpath("vlans", vid, "name"), app_tag="missing-element")
        if v.get("purpose") == "voice" and "qos-priority" not in v:
            raise YangError("operation-failed", "A voice VLAN needs a qos-priority.", xpath("vlans", vid), app_tag="must-violation")
    for name in sorted(cfg["ports"]):
        p = cfg["ports"][name]
        if "access-vlan" in p and p["access-vlan"] not in cfg["vlans"]:
            raise YangError(
                "data-missing",
                f'Invalid leafref value "{p["access-vlan"]}" - no target instance "/vl:vlans/vl:vlan/vl:id" with the same value.',
                xpath("ports", name, "access-vlan"),
                app_tag="instance-required",
            )


def with_state(cfg):
    """Configuration plus the config-false leaves a real switch would report."""
    data = copy.deepcopy(cfg)
    for vid, v in data["vlans"].items():
        v["member-count"] = sum(
            1 for p in cfg["ports"].values() if p.get("access-vlan") == vid or vid in p.get("trunk-vlans", [])
        )
    for p in data["ports"].values():
        p["oper-status"] = "up" if p.get("enabled", True) else "down"
    return data


def strip(data, content):
    """content = config | nonconfig | all, as RESTCONF and gNMI ask for it."""
    if content == "all":
        return data
    out = {"vlans": {}, "ports": {}}
    for cont in out:
        st = STATE_LEAVES[cont]
        key = LISTS[cont][1]
        for k, e in data[cont].items():
            if content == "config":
                out[cont][k] = {n: x for n, x in e.items() if n not in st}
            else:
                out[cont][k] = {key: k, **{n: x for n, x in e.items() if n in st}}
    return out


# ---------------------------------------------------------------- edits, shared by all three ---
#
# An edit is a dict: {"cont": "vlans", "key": 30 or None, "op": "merge", "leaves": [(leaf, value, op)],
# "entries": [...]} — None key means the whole container (its "entries" are entry edits).

def apply_edits(cfg, edits):
    for e in edits:
        if e["key"] is None:
            apply_container(cfg, e)
        else:
            apply_entry(cfg, e["cont"], e)


def apply_container(cfg, e):
    cont, op = e["cont"], e["op"]
    if op in ("delete", "remove"):
        if op == "delete" and not cfg[cont]:
            raise YangError("data-missing", f'Data model node "{cont}" to be deleted does not exist.', xpath(cont))
        cfg[cont] = {}
        return
    if op == "replace":
        cfg[cont] = {}
    for sub in e["entries"]:
        if sub["op"] is None:
            sub = {**sub, "op": "replace" if op == "replace" else op}
        apply_entry(cfg, cont, sub)


def apply_entry(cfg, cont, e):
    lst, kname = LISTS[cont]
    key, op = e["key"], e["op"] or "merge"
    table = cfg[cont]
    exists = key in table
    if e.get("skip_if_missing") and not exists:
        return
    if op == "create" and exists:
        raise YangError("data-exists", f'Node "{lst}" to be created already exists.', xpath(cont, key))
    if op == "delete" and not exists:
        raise YangError("data-missing", f'Node "{lst}" to be deleted does not exist.', xpath(cont, key))
    if op in ("delete", "remove"):
        table.pop(key, None)
        return
    if op == "none" and not exists:
        raise YangError("data-missing", f'Node "{lst}" does not exist.', xpath(cont, key))
    if op in ("create", "replace") or not exists:
        table[key] = {kname: key}
    entry = table[key]
    replaced_lists = set()
    for leaf, value, lop in e["leaves"]:
        lop = lop or ("merge" if op in ("none", "create", "replace") else op)
        if leaf == kname:
            if value is not None and value != key:
                raise YangError("invalid-value", f'The key "{kname}" doesn\'t match the entry being edited.', xpath(cont, key, kname))
            if lop in ("delete", "remove"):
                raise YangError("operation-failed", f'Can\'t delete the list key "{kname}".', xpath(cont, key, kname))
            continue
        if LEAVES[cont][leaf] == "leaf-list":
            items = entry.setdefault(leaf, [])
            if op == "replace" and leaf not in replaced_lists:
                items.clear()
                replaced_lists.add(leaf)
            if value is None:  # the whole leaf-list
                if lop == "delete" and not items:
                    raise YangError("data-missing", f'Node "{leaf}" to be deleted does not exist.', xpath(cont, key, leaf))
                if lop in ("delete", "remove"):
                    entry.pop(leaf, None)
                continue
            for v in value if isinstance(value, list) else [value]:
                if lop == "create" and v in items:
                    raise YangError("data-exists", f'Node "{leaf}" to be created already exists.', xpath(cont, key, leaf))
                if lop == "delete" and v not in items:
                    raise YangError("data-missing", f'Node "{leaf}" to be deleted does not exist.', xpath(cont, key, leaf))
                if lop in ("delete", "remove"):
                    if v in items:
                        items.remove(v)
                elif v not in items:
                    items.append(v)
            if not items:
                entry.pop(leaf, None)
            continue
        if lop == "create" and leaf in entry:
            raise YangError("data-exists", f'Node "{leaf}" to be created already exists.', xpath(cont, key, leaf))
        if lop == "delete" and leaf not in entry:
            raise YangError("data-missing", f'Node "{leaf}" to be deleted does not exist.', xpath(cont, key, leaf))
        if lop in ("delete", "remove"):
            entry.pop(leaf, None)
        else:
            entry[leaf] = value


def entry_from_json(cont, obj, key=None):
    """An RFC 7951 list entry (a JSON object) -> an entry edit."""
    lst, kname = LISTS[cont]
    if not isinstance(obj, dict):
        raise YangError("malformed-message", f'A "{lst}" entry must be a JSON object.', xpath(cont), "protocol")
    obj = {k.split(":", 1)[-1]: v for k, v in obj.items()}
    if key is None:
        if kname not in obj:
            raise YangError("missing-element", f'List instance is missing its key "{kname}".', xpath(cont), "application")
        key = parse_key(cont, obj[kname], False)
    leaves = []
    for leaf, raw in obj.items():
        if leaf in STATE_LEAVES[cont]:
            raise YangError("invalid-value", f'Node "{leaf}" is config false: it can\'t be set.', xpath(cont, key, leaf))
        if LEAVES[cont].get(leaf) == "leaf-list":
            if not isinstance(raw, list):
                raise YangError("invalid-value", f'"{leaf}" must be a JSON array.', xpath(cont, key, leaf))
            leaves.append((leaf, [parse_leaf(cont, key, leaf, x, False) for x in raw], None))
        else:
            leaves.append((leaf, parse_leaf(cont, key, leaf, raw, False), None))
    return {"cont": cont, "key": key, "op": None, "leaves": leaves}


def container_from_json(cont, obj):
    lst = LISTS[cont][0]
    if not isinstance(obj, dict):
        raise YangError("malformed-message", f'"{cont}" must be a JSON object.', xpath(cont), "protocol")
    obj = {k.split(":", 1)[-1]: v for k, v in obj.items()}
    unknown = set(obj) - {lst}
    if unknown:
        raise YangError("unknown-element", f'Node "{unknown.pop()}" not found in "{cont}".', xpath(cont))
    entries = obj.get(lst, [])
    if not isinstance(entries, list):
        raise YangError("malformed-message", f'"{lst}" must be a JSON array.', xpath(cont), "protocol")
    return [entry_from_json(cont, x) for x in entries]


def entry_json(cont, e):
    return {k: e[k] for k in e}


def container_json(cont, table):
    lst, kname = LISTS[cont]
    return {lst: [entry_json(cont, table[k]) for k in sorted(table)]}


# ---------------------------------------------------------------- the device -------------------

class Device:
    def __init__(self, name, addr):
        self.name, self.addr = name, addr
        self.lock = threading.RLock()
        self.changed = threading.Condition(self.lock)
        self.version = 0
        self.running = self.starting_config()
        self.candidate = copy.deepcopy(self.running)
        self.locks = {"running": None, "candidate": None}  # datastore -> NETCONF session id
        self.pending = None  # a confirmed commit waiting to be confirmed
        self.next_sid = 1

    def starting_config(self):
        vlans = {1: {"id": 1, "name": "default"}, 10: {"id": 10, "name": "users"}}
        if self.name == "sw2":  # the core switch: someone created VLAN 30 years ago
            vlans[30] = {"id": 30, "name": "legacy-printers"}
            ports = {
                "eth1": {"name": "eth1", "access-vlan": 10},
                "eth2": {"name": "eth2", "access-vlan": 10},
                "uplink": {"name": "uplink", "trunk-vlans": [10]},
            }
        else:  # an access switch
            ports = {f"eth{i}": {"name": f"eth{i}", "access-vlan": 10} for i in (1, 2)}
            ports["eth3"] = {"name": "eth3"}
            ports["eth4"] = {"name": "eth4", "enabled": False}
            ports["uplink"] = {"name": "uplink", "trunk-vlans": [10]}
        return {"vlans": vlans, "ports": ports}

    def log(self, msg):
        print(f"{time.strftime('%H:%M:%S')} {self.name} {msg}", flush=True)

    def candidate_dirty(self):
        return self.candidate != self.running

    def set_running(self, cfg, why):
        self.running = cfg
        self.version += 1
        self.changed.notify_all()
        self.log(why)

    # Writes from RESTCONF and gNMI go straight to running — unless NETCONF is in the middle of something.
    def check_not_in_use(self):
        for ds, sid in self.locks.items():
            if sid is not None:
                raise YangError("in-use", f"The {ds} datastore is locked by NETCONF session {sid}.", etype="protocol", info=sid)
        if self.pending:
            raise YangError("in-use", "A NETCONF confirmed commit is waiting to be confirmed.", etype="protocol")
        if self.candidate_dirty():
            raise YangError("in-use", "The candidate has uncommitted NETCONF changes: commit or discard them first.", etype="protocol")

    def write_running(self, edits, who):
        with self.lock:
            self.check_not_in_use()
            new = copy.deepcopy(self.running)
            apply_edits(new, edits)
            validate(new)
            if new != self.running:
                self.candidate = copy.deepcopy(new)
                self.set_running(new, f"{who}: running changed")

    # ---- confirmed commit (RFC 6241 section 8.4) ----
    def rollback(self, reason):
        with self.lock:
            if not self.pending:
                return
            if self.pending["timer"]:
                self.pending["timer"].cancel()
            backup = self.pending["backup"]
            self.pending = None
            self.candidate = copy.deepcopy(backup)
            self.set_running(backup, f"ROLLBACK: {reason} — running restored to what it was before the confirmed commit")

    def session_ended(self, sid):
        with self.lock:
            for ds in self.locks:
                if self.locks[ds] == sid:
                    self.locks[ds] = None
                    if ds == "candidate" and self.candidate_dirty():
                        self.candidate = copy.deepcopy(self.running)
                        self.log(f"NETCONF session {sid} ended holding the candidate lock: its uncommitted changes are discarded")
            if self.pending and self.pending["sid"] == sid and not self.pending["persist"]:
                self.rollback(f"session {sid} ended before confirming its commit")


# ---------------------------------------------------------------- NETCONF ----------------------

CAPABILITIES = [
    "urn:ietf:params:netconf:base:1.0",
    "urn:ietf:params:netconf:base:1.1",
    "urn:ietf:params:netconf:capability:candidate:1.0",
    "urn:ietf:params:netconf:capability:confirmed-commit:1.1",
    "urn:ietf:params:netconf:capability:validate:1.1",
    "urn:ietf:params:netconf:capability:rollback-on-error:1.0",
    f"{NS}?module={MODULE}&amp;revision={REVISION}",
]


def q(tag, ns=NC):
    return f"{{{ns}}}{tag}"


def local(el):
    return el.tag.split("}", 1)[-1]


def data_xml(data, root_tag="data", only=None):
    """Canonical data -> the XML a NETCONF reply carries."""
    root = ET.Element(root_tag)
    for cont in ("vlans", "ports"):
        if only is not None and cont not in only:
            continue
        lst, kname = LISTS[cont]
        keys = only[cont] if only is not None and only[cont] else None
        c = ET.SubElement(root, cont, {"xmlns": NS})
        for k in sorted(data[cont]):
            if keys is not None and k not in keys:
                continue
            e = data[cont][k]
            item = ET.SubElement(c, lst)
            ET.SubElement(item, kname).text = str(k)
            for leaf, v in e.items():
                if leaf == kname:
                    continue
                for x in v if isinstance(v, list) else [v]:
                    ET.SubElement(item, leaf).text = str(x).lower() if isinstance(x, bool) else str(x)
    return root


def parse_filter(rpc):
    """Subtree filter, the useful part: which containers, and which list entries by key."""
    f = rpc.find(q("filter"))
    if f is None:
        f = rpc.find("filter")  # some clients send it without a namespace
    if f is None:
        return None
    only = {}
    for c in f:
        cont = local(c)
        if cont not in LISTS:
            continue
        lst, kname = LISTS[cont]
        keys = set()
        for item in c.findall(f"{{{NS}}}{lst}"):
            k = item.find(f"{{{NS}}}{kname}")
            if k is not None and k.text:
                keys.add(parse_key(cont, k.text.strip(), True))
        only[cont] = keys
    return only


def edits_from_xml(config, default_op):
    edits = []
    op_attr = q("operation")
    for c in config:
        if c.tag.split("}")[0].strip("{") != NS or local(c) not in LISTS:
            raise YangError("unknown-element", f'Element "{local(c)}" is not in the "{MODULE}" module.', etype="application")
        cont = local(c)
        lst, kname = LISTS[cont]
        cop = c.get(op_attr)
        entries = []
        for item in c:
            if local(item) != lst:
                raise YangError("unknown-element", f'Node "{local(item)}" not found in "{cont}".', xpath(cont))
            k = item.find(f"{{{NS}}}{kname}")
            if k is None or not (k.text or "").strip():
                raise YangError("missing-element", f'List instance is missing its key "{kname}".', xpath(cont))
            key = parse_key(cont, k.text.strip(), True)
            leaves = []
            for leaf in item:
                name = local(leaf)
                if name in STATE_LEAVES[cont]:
                    raise YangError("invalid-value", f'Node "{name}" is config false: it can\'t be set.', xpath(cont, key, name))
                if name not in LEAVES[cont]:
                    raise YangError("unknown-element", f'Node "{name}" not found in the "{MODULE}" module.', xpath(cont, key, name))
                lop = leaf.get(op_attr)
                text = (leaf.text or "").strip()
                if lop in ("delete", "remove") and not text and LEAVES[cont][name] == "leaf-list":
                    value = None
                elif lop in ("delete", "remove") and name != kname and LEAVES[cont][name] != "leaf-list":
                    value = None
                else:
                    value = parse_leaf(cont, key, name, text, True)
                leaves.append((name, value, lop))
            entries.append({"cont": cont, "key": key, "op": item.get(op_attr), "leaves": leaves})
        if cop:
            edits.append({"cont": cont, "key": None, "op": cop, "entries": entries})
        else:
            for e in entries:
                e["op"] = e["op"] or default_op
                edits.append(e)
    return edits


def rpc_error(err):
    e = ET.Element("rpc-error")
    ET.SubElement(e, "error-type").text = err.etype
    ET.SubElement(e, "error-tag").text = err.tag
    ET.SubElement(e, "error-severity").text = "error"
    if err.app_tag:
        ET.SubElement(e, "error-app-tag").text = err.app_tag
    if err.path:
        ET.SubElement(e, "error-path").text = err.path
    ET.SubElement(e, "error-message", {"xml:lang": "en"}).text = err.message
    if err.info is not None:
        info = ET.SubElement(e, "error-info")
        ET.SubElement(info, "session-id").text = str(err.info)
    return e


class NetconfSession:
    def __init__(self, dev, chan, peer):
        self.dev, self.chan, self.peer = dev, chan, peer
        self.buf = b""
        self.chunked = False
        with dev.lock:
            self.sid = dev.next_sid
            dev.next_sid += 1

    def send(self, xml_bytes):
        if self.chunked:
            self.chan.sendall(b"\n#%d\n" % len(xml_bytes) + xml_bytes + b"\n##\n")
        else:
            self.chan.sendall(xml_bytes + b"\n" + EOM + b"\n")

    def recv_more(self):
        data = self.chan.recv(65536)
        if not data:
            raise EOFError
        self.buf += data

    def read_message(self):
        if not self.chunked:
            while EOM not in self.buf:
                self.recv_more()
            msg, self.buf = self.buf.split(EOM, 1)
            return msg
        msg = b""
        while True:
            while True:
                while self.buf.startswith(b"\n\n"):
                    self.buf = self.buf[1:]
                m = re.match(rb"\n#(\d+)\n", self.buf) or re.match(rb"\n##\n", self.buf)
                if m:
                    break
                if len(self.buf) > 20:
                    raise EOFError  # not NETCONF 1.1 framing: give up on this session
                self.recv_more()
            if m.group(0) == b"\n##\n":
                self.buf = self.buf[m.end():]
                return msg
            size = int(m.group(1))
            self.buf = self.buf[m.end():]
            while len(self.buf) < size:
                self.recv_more()
            msg += self.buf[:size]
            self.buf = self.buf[size:]

    def run(self):
        dev = self.dev
        try:
            hello = ET.Element("hello", {"xmlns": NC})
            caps = ET.SubElement(hello, "capabilities")
            for c in CAPABILITIES:
                ET.SubElement(caps, "capability").text = c.replace("&amp;", "&")
            ET.SubElement(hello, "session-id").text = str(self.sid)
            ET.indent(hello)
            self.send(ET.tostring(hello))
            theirs = self.read_message()
            try:
                h = ET.fromstring(theirs.strip())
                their_caps = [(c.text or "").strip() for c in h.iter(q("capability"))]
            except ET.ParseError:
                dev.log(f"NETCONF session {self.sid}: the client's hello isn't valid XML — closing")
                return
            if "urn:ietf:params:netconf:base:1.1" in their_caps:
                self.chunked = True
            elif "urn:ietf:params:netconf:base:1.0" not in their_caps:
                dev.log(f"NETCONF session {self.sid}: no common base version — closing")
                return
            dev.log(f"NETCONF session {self.sid} opened by {self.peer} (base:{'1.1, chunked framing' if self.chunked else '1.0, ]]>]]> framing'})")
            while True:
                raw = self.read_message()
                if not raw.strip():
                    continue
                reply, close = self.handle(raw)
                self.send(reply)
                if close:
                    break
        except (EOFError, OSError, paramiko.SSHException):
            pass
        finally:
            dev.log(f"NETCONF session {self.sid} closed")
            dev.session_ended(self.sid)
            try:
                self.chan.close()
            except Exception:
                pass

    def handle(self, raw):
        dev = self.dev
        try:
            rpc = ET.fromstring(raw.strip())
        except ET.ParseError as e:
            err = YangError("malformed-message", f"Not well-formed XML: {e}.", etype="rpc")
            reply = ET.Element("rpc-reply", {"xmlns": NC})
            reply.append(rpc_error(err))
            return ET.tostring(reply), False
        attrs = {k: v for k, v in rpc.attrib.items() if "}" not in k}
        reply = ET.Element("rpc-reply", {"xmlns": NC, **attrs})
        op = rpc[0] if len(rpc) else None
        name = local(op) if op is not None else "(empty)"
        close = False
        try:
            if local(rpc) != "rpc" or op is None:
                raise YangError("malformed-message", "Expected <rpc> with one operation inside.", etype="rpc")
            result = getattr(self, "op_" + name.replace("-", "_"), None)
            if result is None:
                raise YangError("operation-not-supported", f'This device doesn\'t support <{name}>.', etype="protocol")
            body = result(op)
            if body is None:
                ET.SubElement(reply, "ok")
            else:
                reply.append(body)
            close = name == "close-session"
            status = "ok"
        except YangError as err:
            reply.append(rpc_error(err))
            status = f"{err.tag}: {err.message}"
        ET.indent(reply)
        out = ET.tostring(reply)
        dev.log(f"NETCONF session {self.sid}: <{name}> → {status}   [{len(raw)} bytes in, {len(out)} bytes out]")
        return out, close

    def target(self, op, tag):
        t = op.find(q(tag))
        if t is None or not len(t):
            raise YangError("missing-element", f"<{tag}> is required.", etype="protocol")
        ds = local(t[0])
        if ds not in ("running", "candidate"):
            raise YangError("invalid-value", f"This device has no <{ds}> datastore.", etype="protocol")
        return ds

    def op_get(self, op):
        with self.dev.lock:
            return data_xml(with_state(self.dev.running), only=parse_filter(op))

    def op_get_config(self, op):
        ds = self.target(op, "source")
        with self.dev.lock:
            return data_xml(getattr(self.dev, ds), only=parse_filter(op))

    def op_edit_config(self, op):
        dev = self.dev
        ds = self.target(op, "target")
        if ds == "running":
            raise YangError(
                "operation-not-supported",
                "This device has no :writable-running capability: edit the candidate, then commit.",
                etype="protocol",
            )
        default_op = (op.findtext(q("default-operation")) or "merge").strip()
        config = op.find(q("config"))
        if config is None:
            raise YangError("missing-element", "<config> is required.", etype="protocol")
        edits = edits_from_xml(config, default_op)
        with dev.lock:
            holder = dev.locks["candidate"]
            if holder not in (None, self.sid):
                raise YangError("in-use", f"The candidate is locked by session {holder}.", etype="protocol", info=holder)
            new = copy.deepcopy(dev.candidate)
            apply_edits(new, edits)  # all or nothing: rollback-on-error
            dev.candidate = new

    def op_validate(self, op):
        ds = self.target(op, "source")
        with self.dev.lock:
            validate(getattr(self.dev, ds))

    def op_lock(self, op):
        dev = self.dev
        ds = self.target(op, "target")
        with dev.lock:
            holder = dev.locks[ds]
            if holder is not None:
                raise YangError("lock-denied", f"Lock failed: the {ds} is already locked by session {holder}.", etype="protocol", info=holder)
            if ds == "candidate" and dev.candidate_dirty():
                raise YangError("lock-denied", "Lock failed: the candidate has uncommitted changes. Discard or commit them first.", etype="protocol", info=0)
            dev.locks[ds] = self.sid

    def op_unlock(self, op):
        dev = self.dev
        ds = self.target(op, "target")
        with dev.lock:
            if dev.locks[ds] != self.sid:
                raise YangError("operation-failed", f"Unlock failed: this session doesn't hold the {ds} lock.", etype="protocol")
            dev.locks[ds] = None
            if ds == "candidate" and dev.candidate_dirty():
                dev.candidate = copy.deepcopy(dev.running)
                dev.log(f"NETCONF session {self.sid} unlocked the candidate: its uncommitted changes are discarded")

    def op_discard_changes(self, op):
        with self.dev.lock:
            self.dev.candidate = copy.deepcopy(self.dev.running)

    def op_commit(self, op):
        dev = self.dev
        confirmed = op.find(q("confirmed")) is not None
        timeout = int((op.findtext(q("confirm-timeout")) or "600").strip())
        persist = op.findtext(q("persist"))
        persist_id = op.findtext(q("persist-id"))
        with dev.lock:
            holder = dev.locks["running"]
            if holder not in (None, self.sid):
                raise YangError("in-use", f"The running datastore is locked by session {holder}.", etype="protocol", info=holder)
            if dev.pending:
                p = dev.pending
                if p["persist"] and persist_id != p["persist"]:
                    raise YangError("invalid-value", "A persistent confirmed commit is pending: give its <persist-id>.", etype="protocol")
                if not p["persist"] and p["sid"] != self.sid:
                    raise YangError("in-use", f"A confirmed commit from session {p['sid']} is pending.", etype="protocol", info=p["sid"])
            validate(dev.candidate)
            new = copy.deepcopy(dev.candidate)
            if confirmed:
                if dev.pending:  # extend the pending commit
                    dev.pending["timer"].cancel()
                    backup = dev.pending["backup"]
                else:
                    backup = copy.deepcopy(dev.running)
                timer = threading.Timer(timeout, dev.rollback, args=(f"no confirming commit within {timeout} s",))
                timer.daemon = True
                dev.pending = {"backup": backup, "timer": timer, "sid": self.sid, "persist": persist}
                timer.start()
                dev.set_running(new, f"NETCONF session {self.sid}: CONFIRMED COMMIT — rolls back in {timeout} s unless confirmed")
            else:
                was_pending = dev.pending is not None
                if dev.pending:
                    dev.pending["timer"].cancel()
                    dev.pending = None
                dev.set_running(new, f"NETCONF session {self.sid}: COMMIT" + (" (confirms the pending commit)" if was_pending else ""))

    def op_cancel_commit(self, op):
        dev = self.dev
        persist_id = op.findtext(q("persist-id"))
        with dev.lock:
            if not dev.pending:
                raise YangError("operation-failed", "No confirmed commit is pending.", etype="protocol")
            if dev.pending["persist"] and persist_id != dev.pending["persist"]:
                raise YangError("invalid-value", "Give the pending commit's <persist-id>.", etype="protocol")
            dev.rollback(f"session {self.sid} cancelled the confirmed commit")

    def op_close_session(self, op):
        return None


class SSHServer(paramiko.ServerInterface):
    def __init__(self, dev, peer):
        self.dev, self.peer = dev, peer

    def check_auth_password(self, username, password):
        if (username, password) == (USER, PASSWORD):
            return paramiko.AUTH_SUCCESSFUL
        self.dev.log(f"NETCONF: wrong password for {username!r} from {self.peer}")
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_subsystem_request(self, channel, name):
        if name != "netconf":
            return False
        threading.Thread(target=NetconfSession(self.dev, channel, self.peer).run, daemon=True).start()
        return True


def host_key(dev):
    os.makedirs(os.path.expanduser("~/.labdevice"), exist_ok=True)
    path = os.path.expanduser(f"~/.labdevice/{dev.name}-ssh.key")
    if os.path.exists(path):
        return paramiko.RSAKey(filename=path)
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(path)
    return key


def serve_netconf(dev, port):
    key = host_key(dev)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((dev.addr, port))
    sock.listen(16)

    def one(client, peer):
        try:
            t = paramiko.Transport(client)
            t.add_server_key(key)
            t.start_server(server=SSHServer(dev, f"{peer[0]}:{peer[1]}"))
            while t.is_active():
                ch = t.accept(1)  # subsystem requests start their own threads
                if ch is None:
                    continue
        except Exception:
            pass

    def loop():
        while True:
            client, peer = sock.accept()
            threading.Thread(target=one, args=(client, peer), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()


# ---------------------------------------------------------------- RESTCONF ---------------------

STATUS = {
    "invalid-value": 400, "malformed-message": 400, "unknown-element": 400, "missing-element": 400,
    "bad-element": 400, "data-exists": 409, "data-missing": 409, "in-use": 409, "lock-denied": 409,
    "operation-not-supported": 405, "operation-failed": 400, "access-denied": 403,
}
JSON_TYPE = "application/yang-data+json"


def parse_target(path):
    """'/restconf/data/example-vlans:vlans/vlan=30/name' -> (cont, key, leaf)."""
    rest = path[len("/restconf/data"):].strip("/")
    if not rest:
        return None, None, None
    parts = [unquote(p) for p in rest.split("/")]
    top = parts[0]
    if ":" not in top or top.split(":", 1)[0] != MODULE or top.split(":", 1)[1] not in LISTS:
        raise YangError("invalid-value", f'Unknown resource "{top}". Try {MODULE}:vlans or {MODULE}:ports.', etype="protocol")
    cont = top.split(":", 1)[1]
    lst, _ = LISTS[cont]
    key = leaf = None
    if len(parts) >= 2:
        if not parts[1].startswith(lst + "="):
            raise YangError("invalid-value", f'Expected "{lst}=KEY" after {cont}, got "{parts[1]}".', etype="protocol")
        key = parse_key(cont, parts[1].split("=", 1)[1], True)
    if len(parts) >= 3:
        leaf = parts[2].split(":", 1)[-1]
        if leaf not in LEAVES[cont] and leaf not in STATE_LEAVES[cont]:
            raise YangError("invalid-value", f'Node "{leaf}" not found in "{lst}".', etype="protocol")
    if len(parts) > 3:
        raise YangError("invalid-value", "The path goes deeper than the model.", etype="protocol")
    return cont, key, leaf


def make_restconf_handler(dev):
    class Handler(BaseHTTPRequestHandler):
        server_version = "labdevice-restconf"
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def reply(self, code, body=None, ctype=JSON_TYPE, extra=None):
            raw = b"" if body is None else (body if isinstance(body, bytes) else (json.dumps(body, indent=2) + "\n").encode())
            self.send_response(code)
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            if raw:
                self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            head = sum(len(h) for h in getattr(self, "_headers_buffer", []))
            self.end_headers()
            if raw and self.command != "HEAD":
                self.wfile.write(raw)
            n_in = len(self.requestline) + sum(len(k) + len(v) + 4 for k, v in self.headers.items()) + self.body_len
            dev.log(f"RESTCONF {self.command} {self.path} → {code}   [{n_in} bytes in, {head + len(raw)} bytes out]")

        def error(self, err):
            e = {"error-type": err.etype, "error-tag": err.tag}
            if err.app_tag:
                e["error-app-tag"] = err.app_tag
            if err.path:
                e["error-path"] = err.path
            e["error-message"] = err.message
            self.reply(err.http or STATUS.get(err.tag, 400), {"ietf-restconf:errors": {"error": [e]}})

        def authorised(self):
            h = self.headers.get("Authorization", "")
            if h.startswith("Basic "):
                try:
                    if base64.b64decode(h[6:]).decode() == f"{USER}:{PASSWORD}":
                        return True
                except Exception:
                    pass
            err = {"ietf-restconf:errors": {"error": [{"error-type": "protocol", "error-tag": "access-denied", "error-message": "Log in with HTTP Basic authentication."}]}}
            self.reply(401, err, extra={"WWW-Authenticate": 'Basic realm="restconf"'})
            return False

        def body(self):
            if not self.body_raw:
                raise YangError("malformed-message", "This request needs a JSON body.", etype="protocol")
            ctype = self.headers.get("Content-Type", "")
            if "yang-data+json" not in ctype and "application/json" not in ctype:
                raise YangError("malformed-message", f"Send the body as {JSON_TYPE}, not {ctype or 'no Content-Type'}.", etype="protocol")
            try:
                return json.loads(self.body_raw)
            except json.JSONDecodeError as e:
                raise YangError("malformed-message", f"The body isn't valid JSON: {e}.", etype="protocol")

        def handle_any(self):
            self.body_len = int(self.headers.get("Content-Length") or 0)
            self.body_raw = self.rfile.read(self.body_len) if self.body_len else b""
            url = urlparse(self.path)
            if url.path == "/.well-known/host-meta" and self.command == "GET":
                xrd = b"<XRD xmlns='http://docs.oasis-open.org/ns/xri/xrd-1.0'>\n  <Link rel='restconf' href='/restconf'/>\n</XRD>\n"
                return self.reply(200, xrd, "application/xrd+xml")
            if not url.path.startswith("/restconf"):
                return self.reply(404, {"ietf-restconf:errors": {"error": [{"error-type": "protocol", "error-tag": "invalid-value", "error-message": "Not a RESTCONF resource. Start at /.well-known/host-meta."}]}})
            if not self.authorised():
                return
            try:
                if url.path.rstrip("/") == "/restconf":
                    return self.reply(200, {"ietf-restconf:restconf": {"data": {}, "operations": {}, "yang-library-version": "2019-01-04"}})
                if url.path == "/restconf/yang-library-version":
                    return self.reply(200, {"ietf-restconf:yang-library-version": "2019-01-04"})
                if not url.path.startswith("/restconf/data"):
                    raise YangError("invalid-value", "Unknown RESTCONF resource.", etype="protocol")
                cont, key, leaf = parse_target(url.path)
                getattr(self, "do_" + self.command.lower() + "_data")(cont, key, leaf, parse_qs(url.query))
            except YangError as err:
                self.error(err)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = handle_any

        def do_head_data(self, *a):
            return self.do_get_data(*a)

        def do_get_data(self, cont, key, leaf, qs):
            content = (qs.get("content") or ["all"])[0]
            if content not in ("all", "config", "nonconfig"):
                raise YangError("invalid-value", "content must be all, config or nonconfig.", etype="protocol")
            with dev.lock:
                data = strip(with_state(dev.running), content)
            if cont is None:
                return self.reply(200, {f"{MODULE}:{c}": container_json(c, data[c]) for c in LISTS})
            lst = LISTS[cont][0]
            if key is None:
                return self.reply(200, {f"{MODULE}:{cont}": container_json(cont, data[cont])})
            if key not in data[cont]:
                raise YangError("invalid-value", f'No {lst} with key "{key}".', xpath(cont, key), etype="protocol", http=404)
            entry = data[cont][key]
            if leaf is None:
                return self.reply(200, {f"{MODULE}:{lst}": [entry_json(cont, entry)]})
            if leaf not in entry:
                raise YangError("invalid-value", f'"{leaf}" has no value here.', xpath(cont, key, leaf), etype="protocol", http=404)
            return self.reply(200, {f"{MODULE}:{leaf}": entry[leaf]})

        def write(self, edits, code, extra=None):
            dev.write_running(edits, f"RESTCONF {self.command} {urlparse(self.path).path}")
            self.reply(code, extra=extra)

        def leaf_edit(self, cont, key, leaf, value, op):
            if leaf in STATE_LEAVES[cont]:
                raise YangError("invalid-value", f'Node "{leaf}" is config false: it can\'t be set.', xpath(cont, key, leaf))
            v = None if value is None else (
                [parse_leaf(cont, key, leaf, x, False) for x in value] if LEAVES[cont][leaf] == "leaf-list" else parse_leaf(cont, key, leaf, value, False)
            )
            return {"cont": cont, "key": key, "op": "none", "leaves": [(leaf, v, op)]}

        def one_member(self, body, want):
            if not isinstance(body, dict) or len(body) != 1:
                raise YangError("malformed-message", f'The body must have exactly one member, "{MODULE}:{want}".', etype="protocol")
            (name, val), = body.items()
            if name.split(":", 1)[-1] != want:
                raise YangError("malformed-message", f'Expected "{MODULE}:{want}" in the body, got "{name}".', etype="protocol")
            return val

        def do_post_data(self, cont, key, leaf, qs):
            body = self.body()
            if cont is None:
                raise YangError("data-exists", "The vlans and ports containers always exist: POST to them to add entries.", etype="application")
            lst = LISTS[cont][0]
            if key is None:  # create a list entry
                val = self.one_member(body, lst)
                if isinstance(val, list):
                    if len(val) != 1:
                        raise YangError("malformed-message", "POST creates one entry at a time.", etype="protocol")
                    val = val[0]
                e = entry_from_json(cont, val)
                e["op"] = "create"
                loc = f"/restconf/data/{MODULE}:{cont}/{lst}={e['key']}"
                return self.write([e], 201, {"Location": loc})
            if leaf is not None:
                raise YangError("invalid-value", "POST creates a child: send it to the parent resource.", etype="protocol")
            (name, val), = body.items() if isinstance(body, dict) and len(body) == 1 else (("", None),)
            leaf = name.split(":", 1)[-1]
            if leaf not in LEAVES[cont]:
                raise YangError("malformed-message", "POST to a list entry creates one of its leaves.", etype="protocol")
            return self.write([self.leaf_edit(cont, key, leaf, val, "create")], 201)

        def do_put_data(self, cont, key, leaf, qs):
            body = self.body()
            if cont is None:
                raise YangError("operation-not-supported", "PUT on the whole datastore isn't supported here: PUT a container.", etype="protocol")
            lst = LISTS[cont][0]
            with dev.lock:
                existed = key is None or (key in dev.running[cont] and (leaf is None or leaf in dev.running[cont][key]))
            if key is None:
                entries = container_from_json(cont, self.one_member(body, cont))
                return self.write([{"cont": cont, "key": None, "op": "replace", "entries": entries}], 204)
            if leaf is None:
                val = self.one_member(body, lst)
                val = val[0] if isinstance(val, list) and len(val) == 1 else val
                e = entry_from_json(cont, val)
                if e["key"] != key:
                    raise YangError("invalid-value", "The key in the body doesn't match the key in the URL.", xpath(cont, key))
                e["op"] = "replace"
                return self.write([e], 204 if existed else 201)
            val = self.one_member(body, leaf)
            return self.write([self.leaf_edit(cont, key, leaf, val, "replace")], 204 if existed else 201)

        def do_patch_data(self, cont, key, leaf, qs):
            body = self.body()
            if cont is None:
                edits = []
                for name, val in body.items():
                    c = name.split(":", 1)[-1]
                    if c not in LISTS:
                        raise YangError("unknown-element", f'Unknown container "{name}".', etype="application")
                    edits += [{**e, "op": "merge"} for e in container_from_json(c, val)]
                return self.write(edits, 204)
            lst = LISTS[cont][0]
            if key is None:
                entries = container_from_json(cont, self.one_member(body, cont))
                return self.write([{**e, "op": "merge"} for e in entries], 204)
            with dev.lock:
                if key not in dev.running[cont]:
                    raise YangError("data-missing", f'No {lst} with key "{key}": PATCH changes existing data. Use POST or PUT to create it.', xpath(cont, key), http=404)
            if leaf is None:
                val = self.one_member(body, lst)
                val = val[0] if isinstance(val, list) and len(val) == 1 else val
                e = entry_from_json(cont, val, key=key)
                e["op"] = "merge"
                return self.write([e], 204)
            val = self.one_member(body, leaf)
            return self.write([self.leaf_edit(cont, key, leaf, val, "merge")], 204)

        def do_delete_data(self, cont, key, leaf, qs):
            if cont is None:
                raise YangError("operation-not-supported", "DELETE the whole datastore? Not on this device.", etype="protocol")
            if key is None:
                return self.write([{"cont": cont, "key": None, "op": "delete", "entries": []}], 204)
            with dev.lock:
                if key not in dev.running[cont] or (leaf is not None and leaf not in dev.running[cont][key]):
                    raise YangError("data-missing", f"Nothing at {xpath(cont, key, leaf)} to delete.", xpath(cont, key, leaf), http=404)
            if leaf is None:
                return self.write([{"cont": cont, "key": key, "op": "delete", "leaves": []}], 204)
            return self.write([self.leaf_edit(cont, key, leaf, None, "delete")], 204)

    return Handler


def tls_files(dev):
    d = os.path.expanduser("~/.labdevice")
    os.makedirs(d, exist_ok=True)
    crt, key = f"{d}/{dev.name}.crt", f"{d}/{dev.name}.key"
    if not os.path.exists(crt):
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365", "-subj", f"/CN={dev.name}",
             "-addext", f"subjectAltName=DNS:{dev.name},IP:{dev.addr}", "-keyout", key, "-out", crt],
            check=True, capture_output=True,
        )
    return crt, key


def serve_restconf(dev, port):
    crt, key = tls_files(dev)
    srv = ThreadingHTTPServer((dev.addr, port), make_restconf_handler(dev))
    srv.daemon_threads = True
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()


# ---------------------------------------------------------------- gNMI -------------------------

def gnmi_target(path, prefix=None):
    """A gNMI Path (with optional prefix) -> (cont, key, leaf)."""
    elems = list(prefix.elem) if prefix is not None else []
    elems += list(path.elem)
    if not elems:
        return None, None, None
    top = elems[0].name.split(":", 1)[-1]
    if top not in LISTS:
        raise YangError("invalid-value", f'Unknown path element "{elems[0].name}". Try /vlans or /ports.')
    cont = top
    lst, kname = LISTS[cont]
    key = leaf = None
    if len(elems) >= 2:
        e = elems[1]
        if e.name.split(":", 1)[-1] != lst:
            raise YangError("invalid-value", f'Expected "{lst}" after "{cont}", got "{e.name}".')
        if kname not in e.key:
            raise YangError("invalid-value", f'Give the key: /{cont}/{lst}[{kname}=…].')
        key = parse_key(cont, e.key[kname], True)
    if len(elems) >= 3:
        leaf = elems[2].name.split(":", 1)[-1]
        if leaf not in LEAVES[cont] and leaf not in STATE_LEAVES[cont]:
            raise YangError("invalid-value", f'Node "{leaf}" not found in "{lst}".')
    if len(elems) > 3:
        raise YangError("invalid-value", "The path goes deeper than the model.")
    return cont, key, leaf


def gpath(cont, key=None, leaf=None):
    lst, kname = LISTS[cont]
    elems = [gnmi_pb2.PathElem(name=cont)]
    if key is not None:
        elems.append(gnmi_pb2.PathElem(name=lst, key={kname: str(key)}))
    if leaf:
        elems.append(gnmi_pb2.PathElem(name=leaf))
    return gnmi_pb2.Path(elem=elems)


def path_text(cont, key=None, leaf=None):
    if cont is None:
        return "/"
    lst, kname = LISTS[cont]
    s = f"/{cont}"
    if key is not None:
        s += f"/{lst}[{kname}={key}]"
    if leaf:
        s += f"/{leaf}"
    return s


def typed(value, encoding):
    raw = json.dumps(value).encode()
    if encoding == gnmi_pb2.Encoding.JSON:
        return gnmi_pb2.TypedValue(json_val=raw)
    return gnmi_pb2.TypedValue(json_ietf_val=raw)


def decode(val):
    which = val.WhichOneof("value")
    if which in ("json_ietf_val", "json_val"):
        try:
            return json.loads(getattr(val, which))
        except json.JSONDecodeError as e:
            raise YangError("invalid-value", f"The value isn't valid JSON: {e}.")
    if which == "string_val":
        return val.string_val
    if which in ("uint_val", "int_val"):
        return getattr(val, which)
    if which == "bool_val":
        return val.bool_val
    raise YangError("invalid-value", f"Unsupported value encoding {which}: use JSON_IETF.")


def gnmi_edit(cont, key, leaf, value, op):
    """One gNMI update/replace/delete -> edits."""
    if cont is None:
        if op == "delete":
            raise YangError("invalid-value", "Deleting everything isn't allowed here.")
        if not isinstance(value, dict):
            raise YangError("invalid-value", "At the root, send an object with vlans and/or ports.")
        edits = []
        for name, val in value.items():
            c = name.split(":", 1)[-1]
            if c not in LISTS:
                raise YangError("invalid-value", f'Unknown container "{name}".')
            if op == "replace":
                edits.append({"cont": c, "key": None, "op": "replace", "entries": container_from_json(c, val)})
            else:
                edits += [{**e, "op": "merge"} for e in container_from_json(c, val)]
        return edits
    lst, kname = LISTS[cont]
    if key is None:
        if op == "delete":
            return [{"cont": cont, "key": None, "op": "remove", "entries": []}]
        if isinstance(value, dict) and len(value) == 1 and next(iter(value)).split(":", 1)[-1] == cont:
            value = next(iter(value.values()))
        entries = container_from_json(cont, value)
        if op == "replace":
            return [{"cont": cont, "key": None, "op": "replace", "entries": entries}]
        return [{**e, "op": "merge"} for e in entries]
    if leaf is None:
        if op == "delete":
            return [{"cont": cont, "key": key, "op": "remove", "leaves": []}]
        if isinstance(value, dict) and len(value) == 1 and next(iter(value)).split(":", 1)[-1] == lst:
            value = next(iter(value.values()))
            value = value[0] if isinstance(value, list) and len(value) == 1 else value
        e = entry_from_json(cont, value, key=key)
        body_key = next((v for k, v in (value or {}).items() if k.split(":", 1)[-1] == kname), None)
        if body_key is not None and parse_key(cont, body_key, False) != key:
            raise YangError("invalid-value", "The key in the value doesn't match the key in the path.", xpath(cont, key))
        e["op"] = "replace" if op == "replace" else "merge"
        return [e]
    if leaf in STATE_LEAVES[cont]:
        raise YangError("invalid-value", f'Node "{leaf}" is config false: it can\'t be set.', xpath(cont, key, leaf))
    if op == "delete":
        return [{"cont": cont, "key": key, "op": "merge", "leaves": [(leaf, None, "remove")], "skip_if_missing": True}]
    if isinstance(value, dict) and len(value) == 1:
        value = next(iter(value.values()))
    if LEAVES[cont][leaf] == "leaf-list":
        v = [parse_leaf(cont, key, leaf, x, False) for x in (value if isinstance(value, list) else [value])]
        lops = "replace" if op == "replace" else "merge"
        e = {"cont": cont, "key": key, "op": "merge", "leaves": [(leaf, v, lops)]}
        if op == "replace":
            e = {"cont": cont, "key": key, "op": "merge", "leaves": [(leaf, None, "remove"), (leaf, v, "merge")]}
        return [e]
    return [{"cont": cont, "key": key, "op": "merge", "leaves": [(leaf, parse_leaf(cont, key, leaf, value, False), "merge")]}]


def flatten(data, cont, key, leaf):
    """Every leaf under a path, as (cont, key, leaf, value) — what a subscription reports."""
    out = []
    conts = [cont] if cont else list(LISTS)
    for c in conts:
        for k in sorted(data[c]):
            if key is not None and (c != cont or k != key):
                continue
            for name, v in data[c][k].items():
                if leaf is not None and name != leaf:
                    continue
                out.append((c, k, name, v))
    return out


GRPC_CODE = {
    "invalid-value": grpc.StatusCode.INVALID_ARGUMENT, "malformed-message": grpc.StatusCode.INVALID_ARGUMENT,
    "unknown-element": grpc.StatusCode.INVALID_ARGUMENT, "missing-element": grpc.StatusCode.INVALID_ARGUMENT,
    "data-exists": grpc.StatusCode.ALREADY_EXISTS, "data-missing": grpc.StatusCode.NOT_FOUND,
    "in-use": grpc.StatusCode.FAILED_PRECONDITION, "operation-failed": grpc.StatusCode.INVALID_ARGUMENT,
}


class GnmiService(gnmi_pb2_grpc.gNMIServicer):
    def __init__(self, dev):
        self.dev = dev

    def auth(self, context):
        md = dict(context.invocation_metadata())
        if md.get("username") != USER or md.get("password") != PASSWORD:
            self.dev.log("gNMI: refused — wrong or missing username/password")
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "Send username and password as gRPC metadata.")

    def fail(self, context, err, what):
        msg = err.message + (f" (path {err.path})" if err.path else "")
        self.dev.log(f"gNMI {what} → {GRPC_CODE.get(err.tag, grpc.StatusCode.INVALID_ARGUMENT).name}: {msg}")
        context.abort(GRPC_CODE.get(err.tag, grpc.StatusCode.INVALID_ARGUMENT), msg)

    def Capabilities(self, request, context):
        self.auth(context)
        resp = gnmi_pb2.CapabilityResponse(
            supported_models=[gnmi_pb2.ModelData(name=MODULE, organization="WIC2005 course", version=REVISION)],
            supported_encodings=[gnmi_pb2.Encoding.JSON, gnmi_pb2.Encoding.JSON_IETF],
            gNMI_version="0.8.0",
        )
        self.dev.log(f"gNMI Capabilities → OK   [{request.ByteSize()} bytes in, {resp.ByteSize()} bytes out]")
        return resp

    def Get(self, request, context):
        self.auth(context)
        dev = self.dev
        content = {0: "all", 1: "config", 2: "nonconfig", 3: "nonconfig"}.get(request.type, "all")
        enc = request.encoding
        notes = []
        try:
            with dev.lock:
                data = strip(with_state(dev.running), content)
            for p in request.path or [gnmi_pb2.Path()]:
                cont, key, leaf = gnmi_target(p, request.prefix if request.HasField("prefix") else None)
                if cont is None:
                    value = {f"{MODULE}:{c}": container_json(c, data[c]) for c in LISTS}
                elif key is None:
                    value = container_json(cont, data[cont])
                elif key not in data[cont]:
                    raise YangError("data-missing", f"Nothing at {path_text(cont, key)}.")
                elif leaf is None:
                    value = entry_json(cont, data[cont][key])
                elif leaf not in data[cont][key]:
                    raise YangError("data-missing", f"Nothing at {path_text(cont, key, leaf)}.")
                else:
                    value = data[cont][key][leaf]
                notes.append(gnmi_pb2.Notification(
                    timestamp=time.time_ns(),
                    update=[gnmi_pb2.Update(path=gpath(cont, key, leaf) if cont else gnmi_pb2.Path(), val=typed(value, enc))],
                ))
        except YangError as err:
            self.fail(context, err, "Get")
        resp = gnmi_pb2.GetResponse(notification=notes)
        dev.log(f"gNMI Get {', '.join(path_text(*gnmi_target(p)) for p in request.path) or '/'} → OK   [{request.ByteSize()} bytes in, {resp.ByteSize()} bytes out]")
        return resp

    def Set(self, request, context):
        self.auth(context)
        dev = self.dev
        prefix = request.prefix if request.HasField("prefix") else None
        results, edits = [], []
        try:
            # The specification's order: all deletes, then replaces, then updates — as one transaction.
            for p in request.delete:
                cont, key, leaf = gnmi_target(p, prefix)
                edits += gnmi_edit(cont, key, leaf, None, "delete")
                results.append(gnmi_pb2.UpdateResult(path=p, op=gnmi_pb2.UpdateResult.DELETE))
            for u in request.replace:
                cont, key, leaf = gnmi_target(u.path, prefix)
                edits += gnmi_edit(cont, key, leaf, decode(u.val), "replace")
                results.append(gnmi_pb2.UpdateResult(path=u.path, op=gnmi_pb2.UpdateResult.REPLACE))
            for u in request.update:
                cont, key, leaf = gnmi_target(u.path, prefix)
                edits += gnmi_edit(cont, key, leaf, decode(u.val), "update")
                results.append(gnmi_pb2.UpdateResult(path=u.path, op=gnmi_pb2.UpdateResult.UPDATE))
            dev.write_running(edits, f"gNMI Set ({len(request.delete)} delete, {len(request.replace)} replace, {len(request.update)} update)")
        except YangError as err:
            self.fail(context, err, "Set — nothing applied")
        resp = gnmi_pb2.SetResponse(timestamp=time.time_ns(), response=results)
        dev.log(f"gNMI Set → OK   [{request.ByteSize()} bytes in, {resp.ByteSize()} bytes out]")
        return resp

    def Subscribe(self, request_iterator, context):
        self.auth(context)
        dev = self.dev
        first = next(request_iterator, None)
        if first is None or not first.HasField("subscribe"):
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "The first message must be a SubscriptionList.")
        sl = first.subscribe
        prefix = sl.prefix if sl.HasField("prefix") else None
        enc = sl.encoding
        subs = []
        try:
            for s in sl.subscription:
                subs.append((gnmi_target(s.path, prefix), s.mode, s.sample_interval or 10_000_000_000))
        except YangError as err:
            self.fail(context, err, "Subscribe")
        mode = {0: "STREAM", 1: "ONCE", 2: "POLL"}[sl.mode]
        dev.log(f"gNMI Subscribe {mode}: " + ", ".join(
            f"{path_text(*t)} ({['TARGET_DEFINED', 'ON_CHANGE', 'SAMPLE'][m]})" for t, m, _ in subs))

        def snapshot():
            with dev.lock:
                data = with_state(dev.running)
                return dev.version, {(c, k, l): v for (cont, key, leaf), _, _ in subs for c, k, l, v in flatten(data, cont, key, leaf)}

        def notification(items, deletes=()):
            return gnmi_pb2.SubscribeResponse(update=gnmi_pb2.Notification(
                timestamp=time.time_ns(),
                update=[gnmi_pb2.Update(path=gpath(c, k, l), val=typed(v, enc)) for (c, k, l), v in items],
                delete=[gpath(c, k, l) for c, k, l in deletes],
            ))

        version, last = snapshot()
        yield notification(sorted(last.items(), key=str))
        yield gnmi_pb2.SubscribeResponse(sync_response=True)
        if mode == "ONCE":
            return
        if mode == "POLL":
            for msg in request_iterator:
                if msg.HasField("poll"):
                    version, last = snapshot()
                    yield notification(sorted(last.items(), key=str))
                    yield gnmi_pb2.SubscribeResponse(sync_response=True)
            return
        sample = [i for _, m, i in subs if m == 2]
        interval = min(sample) / 1e9 if sample else None
        next_sample = time.monotonic() + interval if interval else None
        while context.is_active():
            with dev.lock:
                wait = 1.0 if next_sample is None else max(0.05, min(1.0, next_sample - time.monotonic()))
                if dev.version == version:
                    dev.changed.wait(wait)
            now_version, now = snapshot()
            if next_sample is not None and time.monotonic() >= next_sample:
                next_sample += interval
                yield notification(sorted(now.items(), key=str))
                version, last = now_version, now
                continue
            if now_version != version and any(m != 2 for _, m, _ in subs):
                changed = [(p, v) for p, v in now.items() if last.get(p) != v]
                gone = [p for p in last if p not in now]
                if changed or gone:
                    yield notification(sorted(changed, key=str), sorted(gone, key=str))
            version, last = now_version, now


def serve_gnmi(dev, port):
    srv = grpc.server(futures.ThreadPoolExecutor(max_workers=32))
    gnmi_pb2_grpc.add_gNMIServicer_to_server(GnmiService(dev), srv)
    if not srv.add_insecure_port(f"{dev.addr}:{port}"):
        raise OSError(f"can't listen on {dev.addr}:{port}")
    srv.start()
    return srv


# ---------------------------------------------------------------- main -------------------------

def main():
    ap = argparse.ArgumentParser(description="A lab switch that speaks NETCONF, RESTCONF and gNMI.")
    ap.add_argument("--name", required=True, help="sw1 (an access switch) or sw2 (the core switch)")
    ap.add_argument("--addr", required=True, help="the loopback address to listen on, e.g. 127.0.0.11")
    ap.add_argument("--netconf-port", type=int, default=830)
    ap.add_argument("--restconf-port", type=int, default=443)
    ap.add_argument("--gnmi-port", type=int, default=9339)
    a = ap.parse_args()
    dev = Device(a.name, a.addr)
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)  # a client hanging up isn't news
    try:
        serve_netconf(dev, a.netconf_port)
        serve_restconf(dev, a.restconf_port)
        gnmi_server = serve_gnmi(dev, a.gnmi_port)  # keep a reference, or the server stops  # noqa: F841
    except OSError as e:
        raise SystemExit(f"{a.name}: {e}. Is another copy already running? Try: pkill -f labdevice.py")
    dev.log(f"up on {a.addr}: NETCONF ssh port {a.netconf_port}, RESTCONF https port {a.restconf_port}, gNMI port {a.gnmi_port}")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
