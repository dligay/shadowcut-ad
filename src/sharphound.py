"""SharpHound / BloodHound CE collector output: {"meta": {"type": ...}, "data": [...]} files.

Edge direction is always attacker -> object the attacker gains control of. Each edge keeps the
rights behind it in "grants", with real names and SIDs, for the remediation scripts.
"""

from __future__ import annotations

import io
import zipfile
import zlib
from typing import Any

import networkx as nx

from src.bh_loader import (
    DEFAULT_RELATION_COST,
    _extract_owned,
    _normalize_target_name,
    load_bloodhound_json,
    parse_uploaded_json_bytes,
)

# Object types with attack edges. GPOs, OUs, containers and certificate services are skipped.
ROLES = {"users": "user", "groups": "group", "computers": "computer", "domains": "domain"}

_CONTROL = {"GenericAll", "WriteDacl", "WriteOwner", "Owns"}
# Rights that give control of the object, per type of the object that carries the ACE
ACE_RIGHTS = {
    "user": _CONTROL
    | {"GenericWrite", "ForceChangePassword", "AllExtendedRights", "AddKeyCredentialLink",
       "WriteSPN", "ReadGMSAPassword"},
    "group": _CONTROL | {"GenericWrite", "AddMember", "AddSelf"},
    "computer": _CONTROL
    | {"GenericWrite", "AddAllowedToAct", "WriteAccountRestrictions", "AddKeyCredentialLink",
       "ReadLAPSPassword", "AllExtendedRights"},
    "domain": _CONTROL | {"AllExtendedRights"},
}  # fmt: skip

# Local group RID -> right on the computer (SharpHound "LocalGroups")
LOCAL_GROUP_RIDS = {"-544": "AdminTo", "-555": "CanRDP", "-562": "ExecuteDCOM", "-580": "CanPSRemote"}
# The same data in BloodHound 4.x files
LEGACY_LOCAL_GROUPS = {
    "LocalAdmins": "AdminTo",
    "RemoteDesktopUsers": "CanRDP",
    "DcomUsers": "ExecuteDCOM",
    "PSRemoteUsers": "CanPSRemote",
}
# SYSTEM, SELF, CREATOR OWNER, OWNER RIGHTS are not principals an attacker can become
_PSEUDO_SIDS = ("S-1-5-18", "S-1-5-10", "S-1-3-0", "S-1-3-4")
# Groups nobody is added to or removed from, written as "DOMAIN.NAME-S-1-5-11"
_AUTHENTICATED_USERS, _EVERYONE = "-S-1-5-11", "-S-1-1-0"
_WELL_KNOWN = {_AUTHENTICATED_USERS: "AUTHENTICATED USERS", _EVERYONE: "EVERYONE"}
# Domain Users, Domain Guests, Domain Computers: the default primary groups
_DEFAULT_PRIMARY = ("-513", "-514", "-515")
# Tier 0 groups: Domain Admins, Domain Controllers, Schema Admins, Enterprise Admins of a domain,
# and BUILTIN Administrators, Account, Server, Print and Backup Operators
_TIER0_DOMAIN = ("-512", "-516", "-518", "-519")
_TIER0_BUILTIN = tuple(f"S-1-5-32-{rid}" for rid in (544, 548, 549, 550, 551))


class UploadError(ValueError):
    """`code` names the translation key of the message."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _read_zip(raw: bytes, max_bytes: int, max_members: int, max_ratio: int) -> list[bytes]:
    """JSON members of a zip, read in memory. Nothing is ever written to disk."""
    documents, total = [], 0
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            members = archive.infolist()
            if len(members) > max_members:
                raise UploadError("zip_too_many")
            for info in members:
                if info.is_dir() or not info.filename.lower().endswith(".json"):
                    continue
                # bzip2 and LZMA expand a whole input block at once, before any limit can act
                if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    raise UploadError("zip_bad")
                chunks, size = [], 0
                with archive.open(info) as stream:
                    # Count what really comes out: the sizes in the header can lie
                    while chunk := stream.read(65536):
                        size += len(chunk)
                        total += len(chunk)
                        if total > max_bytes:
                            raise UploadError("zip_too_big")
                        if size > max(info.compress_size, 1) * max_ratio:
                            raise UploadError("zip_ratio")
                        chunks.append(chunk)
                documents.append(b"".join(chunks))
    except (zipfile.BadZipFile, zlib.error, RuntimeError, NotImplementedError, EOFError, OSError):
        raise UploadError("zip_bad") from None  # damaged, encrypted or unsupported
    return documents


def load_uploads(
    files: list[tuple[str, bytes]],
    target_label: str,
    max_unzipped_bytes: int,
    max_members: int,
    max_ratio: int,
) -> nx.DiGraph:
    """One graph from the uploaded files: SharpHound JSON files and zips, or one other export."""
    documents: list[bytes] = []
    unzipped, members_left = 0, max_members
    for name, raw in files:
        if not name.lower().endswith(".zip"):
            documents.append(raw)
            continue
        inside = _read_zip(raw, max_unzipped_bytes - unzipped, members_left, max_ratio)
        unzipped += sum(map(len, inside))
        members_left -= len(inside)
        documents += inside
    if not documents:
        raise UploadError("upload_no_json")
    parsed = [parse_uploaded_json_bytes(raw) for raw in documents]
    if all(_is_sharphound(doc) for doc in parsed):
        return load_sharphound(parsed, target_label)
    if len(parsed) == 1:
        return load_bloodhound_json(parsed[0], target_label=target_label)
    raise UploadError("upload_mixed")


def _is_sharphound(doc: dict[str, Any]) -> bool:
    return isinstance(doc.get("meta"), dict) and isinstance(doc.get("data"), list)


def _dicts(value: Any) -> list[dict]:
    """The objects of a list, or of its {"Results": [...]} wrapper if that part was collected."""
    if isinstance(value, dict):
        value = value.get("Results") if value.get("Collected") is not False else None
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _sid(value: Any) -> str:
    return value.strip().upper() if isinstance(value, str) else ""


def _properties(obj: dict) -> dict:
    props = obj.get("Properties")
    return props if isinstance(props, dict) else {}


def _is_dc(computer: dict) -> bool:
    """A writable domain controller. A read-only one (-521) does not give the domain."""
    primary = _sid(computer.get("PrimaryGroupSID"))
    return not primary.endswith("-521") and bool(computer.get("IsDC") or primary.endswith("-516"))


def load_sharphound(documents: list[dict], target_label: str = "DOMAIN_ADMINS") -> nx.DiGraph:
    """Merge SharpHound documents into one graph, with objects identified by SID across files."""
    objects: dict[str, tuple[str, dict]] = {}
    for doc in documents:
        role = ROLES.get(str(doc["meta"].get("type", "")).lower())
        if role is None:
            continue
        for obj in doc["data"]:
            if not isinstance(obj, dict) or not _sid(obj.get("ObjectIdentifier")):
                raise ValueError(f"{role}: an object has no ObjectIdentifier")
            if not obj.get("IsDeleted"):
                objects[_sid(obj["ObjectIdentifier"])] = (role, obj)

    names = {sid: str(_properties(obj).get("name") or sid) for sid, (_, obj) in objects.items()}
    uses: dict[str, int] = {}
    for name in names.values():
        uses[name.upper()] = uses.get(name.upper(), 0) + 1

    def is_target(sid: str) -> bool:
        # Privileged groups, the domain and its DCs
        if sid.startswith("S-1-5-21-") and sid.endswith(_TIER0_DOMAIN):
            return True
        if sid.endswith(_TIER0_BUILTIN):
            return True
        role = objects.get(sid, ("",))[0]
        name = names.get(sid, "")
        if role == "computer" and _is_dc(objects[sid][1]):
            return True
        return role == "domain" or (
            role == "group" and _normalize_target_name(name, target_label) == target_label
        )

    def node(sid: str) -> str:
        if is_target(sid):
            return target_label
        name = names.get(sid) or next(
            (f"{label}@{sid[:-len(end)]}" for end, label in _WELL_KNOWN.items() if sid.endswith(end)), sid
        )
        # A shared name would merge two principals and invent paths
        return sid if uses.get(name.upper(), 0) > 1 or name == target_label else name

    g = nx.DiGraph()
    g.add_node(target_label, role="target")
    for sid, (role, obj) in objects.items():
        if not is_target(sid):
            owned = _extract_owned({"owned": obj.get("owned"), "Properties": _properties(obj)})
            g.add_node(node(sid), role=role, owned=owned)
            if _properties(obj).get("enabled") is False:  # cannot be where an attack starts
                g.nodes[node(sid)]["enabled"] = False

    seen: set[tuple[str, str, str]] = set()  # a list scan is quadratic on collapsed edges
    well_known: set[str] = set()  # the built-in groups that some right or group refers to

    def link(src_sid: Any, dst_sid: Any, relation: str) -> None:
        src_sid, dst_sid = _sid(src_sid), _sid(dst_sid)
        if not src_sid or not dst_sid or src_sid == dst_sid:
            return
        src, dst = node(src_sid), node(dst_sid)
        if src in (dst, target_label):  # what the target can do is past the end of a path
            return
        if (src_sid, dst_sid, relation) in seen:
            return
        seen.add((src_sid, dst_sid, relation))
        if src_sid.endswith(tuple(_WELL_KNOWN)):
            well_known.add(src_sid)
        # An account that is in a privileged group itself: an administrator, not a way to become one
        privileged = (
            dst == target_label
            and relation in ("MemberOf", "PrimaryGroup")
            and objects.get(src_sid, ("",))[0] == "user"
        )
        # A link that no plan may cut
        fixed = privileged or dst_sid.endswith(tuple(_WELL_KNOWN)) or (
            relation == "PrimaryGroup" and dst_sid.endswith(_DEFAULT_PRIMARY)
        )
        grant = {
            "relation": relation,
            "src": names.get(src_sid, src_sid),
            "dst": names.get(dst_sid, dst_sid),
            "src_sid": src_sid,
            "dst_sid": dst_sid,
        }
        cost = DEFAULT_RELATION_COST.get(relation, 2.5)
        if not g.has_edge(src, dst):
            g.add_edge(src, dst, relation=relation, cost=cost, grants=[grant])
            if fixed:
                g.edges[src, dst]["immutable"] = True
            if privileged:
                g.nodes[src]["privileged"] = True
            return
        data = g.edges[src, dst]
        data["grants"].append(grant)  # cutting the edge means removing every one of these
        if fixed:
            data["immutable"] = True
        if privileged:  # the membership is why the link stays, so it names the link
            g.nodes[src]["privileged"] = True
            data.update(relation=relation, cost=cost)
        elif cost > data["cost"] and not (dst == target_label and g.nodes[src].get("privileged")):
            data.update(relation=relation, cost=cost)

    for sid, (role, obj) in objects.items():
        _add_aces(sid, role, obj, link)
        for member in _dicts(obj.get("Members")):
            link(member.get("ObjectIdentifier"), sid, "MemberOf")
        if role in ("user", "computer"):
            _add_principal_edges(sid, role, obj, link)
        if role == "computer":
            _add_computer_edges(sid, obj, link)
    _link_well_known(objects, g, node, link, well_known)
    return g


def _link_well_known(objects: dict, g: nx.DiGraph, node, link, well_known: set[str]) -> None:
    """
    Membership that is in no file, added as BloodHound does: Domain Users and Domain Computers
    are Authenticated Users, and those are Everyone. Only for groups that something refers to.
    """
    domains: dict[str, str] = {}  # NAME -> SID, from whatever object of the domain tells both
    for sid, (role, obj) in objects.items():
        props = _properties(obj)
        own_name = str(props.get("name") or "")
        name = own_name if role == "domain" else props.get("domain") or own_name.partition("@")[2]
        domain_sid = sid if role == "domain" else sid.rsplit("-", 1)[0]
        if name and domain_sid.startswith("S-1-5-21-"):
            domains[str(name).upper()] = domain_sid

    for sid in [s for s in well_known if s.endswith(_EVERYONE)]:
        authenticated = sid[: -len(_EVERYONE)] + _AUTHENTICATED_USERS
        link(authenticated, sid, "MemberOf")
        well_known.add(authenticated)
    for sid in [s for s in well_known if s.endswith(_AUTHENTICATED_USERS)]:
        domain_sid = domains.get(sid[: -len(_AUTHENTICATED_USERS)])
        for rid in ("-513", "-515"):
            if domain_sid and node(domain_sid + rid) in g:
                link(domain_sid + rid, sid, "MemberOf")


def _add_aces(sid: str, role: str, obj: dict, link) -> None:
    aces = [(_sid(a.get("PrincipalSID")), a.get("RightName")) for a in _dicts(obj.get("Aces"))]
    # With OWNER RIGHTS entries, being or becoming the owner may not give control
    owner_limited = any(principal.endswith("S-1-3-4") for principal, _ in aces)
    replication: dict[str, set[str]] = {}
    for principal, right in aces:
        if principal.endswith(_PSEUDO_SIDS):
            continue
        if role == "domain" and right in ("GetChanges", "GetChangesAll"):
            replication.setdefault(principal, set()).add(right)
        if not isinstance(right, str) or right not in ACE_RIGHTS[role]:
            continue
        if owner_limited and right in ("Owns", "WriteOwner"):
            continue
        # On a computer, extended rights matter only as the right to read its LAPS password
        if (role, right) == ("computer", "AllExtendedRights") and not _properties(obj).get("haslaps"):
            continue
        link(principal, sid, "WriteDACL" if right == "WriteDacl" else right)
    for principal, rights in replication.items():
        if len(rights) == 2:  # either right alone does not allow DCSync
            link(principal, sid, "DCSync")


def _add_principal_edges(sid: str, role: str, obj: dict, link) -> None:
    primary = _sid(obj.get("PrimaryGroupSID"))
    link(sid, primary, "PrimaryGroup")  # not in the group's member list, so not a plain MemberOf
    for target in _dicts(obj.get("AllowedToDelegate")):
        link(sid, target.get("ObjectIdentifier"), "AllowedToDelegate")
    for target in _dicts(obj.get("HasSIDHistory")):
        link(sid, target.get("ObjectIdentifier"), "HasSIDHistory")
    props = _properties(obj)
    is_dc = _is_dc(obj) or primary.endswith("-521")  # no TGT coercion from any DC
    unconstrained = obj.get("UnconstrainedDelegation") or props.get("unconstraineddelegation")
    domain = _sid(obj.get("DomainSID") or props.get("domainsid"))
    if unconstrained is True and domain and not is_dc:
        # The domain is part of the target; without domains.json it would not be known as such
        link(sid, f"{domain}-512", "CoerceToTGT")


def _add_computer_edges(sid: str, obj: dict, link) -> None:
    for actor in _dicts(obj.get("AllowedToAct")):
        link(actor.get("ObjectIdentifier"), sid, "AllowedToAct")
    for account in _dicts(obj.get("DumpSMSAPassword")):
        link(sid, account.get("ObjectIdentifier"), "DumpSMSAPassword")
    for key in ("Sessions", "PrivilegedSessions", "RegistrySessions"):
        for session in _dicts(obj.get(key)):
            link(session.get("ComputerSID") or sid, session.get("UserSID"), "HasSession")
    for group in _dicts(obj.get("LocalGroups")):
        right = LOCAL_GROUP_RIDS.get(_sid(group.get("ObjectIdentifier"))[-4:])
        if right:
            for member in _dicts(group):
                link(member.get("ObjectIdentifier"), sid, right)
    for key, right in LEGACY_LOCAL_GROUPS.items():
        for member in _dicts(obj.get(key)):
            link(member.get("ObjectIdentifier"), sid, right)
