"""Read an SFDX/Metadata API source tree into a small model (read only)."""
from __future__ import annotations

import os
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

GUEST_LICENSE = "Guest User License"


def _strip_ns(tree: ET.Element) -> ET.Element:
    for el in tree.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    return tree


def parse_xml(path: str) -> ET.Element | None:
    try:
        return _strip_ns(ET.parse(path).getroot())
    except (ET.ParseError, OSError):
        return None


def _text(el: ET.Element | None, tag: str, default: str = "") -> str:
    if el is None:
        return default
    child = el.find(tag)
    return (child.text or "").strip() if child is not None and child.text else default


def _true(el: ET.Element | None, tag: str) -> bool:
    return _text(el, tag).lower() == "true"


@dataclass
class Profile:
    name: str
    path: str
    license: str
    user_permissions: set[str] = field(default_factory=set)
    object_permissions: dict[str, dict[str, bool]] = field(default_factory=dict)
    readable_fields: set[str] = field(default_factory=set)
    editable_fields: set[str] = field(default_factory=set)
    classes: set[str] = field(default_factory=set)
    flows: set[str] = field(default_factory=set)

    @property
    def is_guest(self) -> bool:
        return self.license == GUEST_LICENSE


@dataclass
class ApexClass:
    name: str
    path: str
    body: str


@dataclass
class RecordElement:
    kind: str  # recordLookups / recordUpdates / recordDeletes
    name: str
    obj: str
    refs: set[str]  # variables the element reads its target from (filters, inputReference)


@dataclass
class Flow:
    name: str
    path: str
    run_mode: str
    input_vars: set[str] = field(default_factory=set)
    record_elements: list[RecordElement] = field(default_factory=list)

    def elements_driven_by_input(self) -> list[RecordElement]:
        return [e for e in self.record_elements if e.refs & self.input_vars]


@dataclass
class Org:
    root: str
    profiles: list[Profile] = field(default_factory=list)
    external_sharing: dict[str, tuple[str, str]] = field(default_factory=dict)  # object -> (model, path)
    guest_rules: list[dict] = field(default_factory=list)
    networks: list[tuple[str, str, ET.Element]] = field(default_factory=list)  # (name, path, root)
    sharing_settings: tuple[str, ET.Element] | None = None
    classes: dict[str, ApexClass] = field(default_factory=dict)
    flows: dict[str, Flow] = field(default_factory=dict)

    @property
    def guest_profiles(self) -> list[Profile]:
        return [p for p in self.profiles if p.is_guest]


def _base(path: str, suffixes: tuple[str, ...]) -> str | None:
    name = os.path.basename(path)
    for s in suffixes:
        if name.endswith(s):
            return name[: -len(s)]
    return None


def _read_profile(path: str, name: str) -> Profile | None:
    root = parse_xml(path)
    if root is None or root.tag != "Profile":
        return None
    p = Profile(name=name, path=path, license=_text(root, "userLicense"))
    for up in root.findall("userPermissions"):
        if _true(up, "enabled"):
            p.user_permissions.add(_text(up, "name"))
    for op in root.findall("objectPermissions"):
        obj = _text(op, "object")
        p.object_permissions[obj] = {
            k: _true(op, k)
            for k in ("allowCreate", "allowRead", "allowEdit", "allowDelete", "viewAllRecords", "modifyAllRecords")
        }
    for fp in root.findall("fieldPermissions"):
        f = _text(fp, "field")
        if _true(fp, "readable"):
            p.readable_fields.add(f)
        if _true(fp, "editable"):
            p.editable_fields.add(f)
    for ca in root.findall("classAccesses"):
        if _true(ca, "enabled"):
            p.classes.add(_text(ca, "apexClass"))
    for fa in root.findall("flowAccesses"):
        if _true(fa, "enabled"):
            p.flows.add(_text(fa, "flow"))
    return p


RECORD_ELEMENT_KINDS = ("recordLookups", "recordUpdates", "recordDeletes")


def _read_flow(root: ET.Element, name: str, path: str) -> Flow:
    fl = Flow(name=name, path=path, run_mode=_text(root, "runInMode", "DefaultMode"))
    for v in root.findall("variables"):
        if _true(v, "isInput"):
            fl.input_vars.add(_text(v, "name"))
    for kind in RECORD_ELEMENT_KINDS:
        for el in root.findall(kind):
            # Only the filters and inputReference choose which records the element touches;
            # inputAssignments only supply the values written into them.
            refs = {e.text.strip().split(".", 1)[0]
                    for f in el.findall("filters") for e in f.iter("elementReference") if e.text}
            if ref := _text(el, "inputReference"):
                refs.add(ref.split(".", 1)[0])
            fl.record_elements.append(RecordElement(kind, _text(el, "name"), _text(el, "object"), refs))
    return fl


def load(root_dir: str) -> Org:
    org = Org(root=root_dir)
    for dirpath, _dirs, files in os.walk(root_dir):
        for fn in sorted(files):
            path = os.path.join(dirpath, fn)
            if (n := _base(path, (".profile-meta.xml", ".profile"))) is not None:
                if (p := _read_profile(path, n)) is not None:
                    org.profiles.append(p)
            elif (n := _base(path, (".object-meta.xml", ".object"))) is not None:
                r = parse_xml(path)
                model = _text(r, "externalSharingModel")
                if model:
                    org.external_sharing[n] = (model, path)
            elif (n := _base(path, (".sharingRules-meta.xml", ".sharingRules"))) is not None:
                r = parse_xml(path)
                if r is None:
                    continue
                for g in r.findall("sharingGuestRules"):
                    org.guest_rules.append({
                        "object": n,
                        "name": _text(g, "fullName"),
                        "access": _text(g, "accessLevel", "Read"),
                        "criteria": len(g.findall("criteriaItems")),
                        "items": [(_text(ci, "field"), _text(ci, "operation"), _text(ci, "value"))
                                  for ci in g.findall("criteriaItems")],
                        "booleanFilter": _text(g, "booleanFilter"),
                        "path": path,
                    })
            elif (n := _base(path, (".network-meta.xml", ".network"))) is not None:
                r = parse_xml(path)
                if r is not None:
                    org.networks.append((n, path, r))
            elif fn in ("Sharing.settings-meta.xml", "Sharing.settings"):
                r = parse_xml(path)
                if r is not None:
                    org.sharing_settings = (path, r)
            elif fn.endswith(".cls"):
                with open(path, encoding="utf-8", errors="replace") as fh:
                    org.classes[fn[:-4]] = ApexClass(fn[:-4], path, fh.read())
            elif (n := _base(path, (".flow-meta.xml", ".flow"))) is not None:
                r = parse_xml(path)
                if r is not None:
                    org.flows[n] = _read_flow(r, n, path)
    return org


# --- Apex helpers (regex based; a prototype, not a parser) ---------------------------------

_COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)
_STRING = re.compile(r"'(?:\\.|[^'\\])*'")


def strip_apex(body: str) -> str:
    return _STRING.sub("''", _COMMENT.sub("", body))


def sharing_mode(body: str) -> str:
    m = re.search(r"\b(with|without|inherited)\s+sharing\s+class\b", strip_apex(body), re.IGNORECASE)
    return m.group(1).lower() if m else "none"


_AURA_METHOD = re.compile(
    r"@AuraEnabled(?:\s*\([^)]*\))?\s+(?:(?:public|global|static|private)\s+)+[\w<>,\s\[\].]+?\s+(\w+)\s*\(([^)]*)\)",
    re.IGNORECASE,
)


def aura_methods(body: str) -> list[tuple[str, str]]:
    return [(m.group(1), m.group(2)) for m in _AURA_METHOD.finditer(strip_apex(body))]


def takes_record_id(params: str) -> bool:
    for p in params.split(","):
        p = p.strip()
        if not p:
            continue
        parts = p.split()
        if len(parts) < 2:
            continue
        typ, name = parts[-2], parts[-1]
        if typ.lower() == "id" or re.search(r"id$", name, re.IGNORECASE):
            return True
    return False


def has_soql_or_dml(body: str) -> bool:
    b = strip_apex(body)
    return bool(re.search(r"\[\s*SELECT\b|Database\.(query|insert|update|delete|upsert)|\b(insert|update|delete|upsert)\s+\w", b, re.IGNORECASE))


def enforces_user_access(body: str) -> bool:
    b = strip_apex(body)
    return bool(re.search(r"WITH\s+USER_MODE|WITH\s+SECURITY_ENFORCED|AccessLevel\.USER_MODE|stripInaccessible", b, re.IGNORECASE))
