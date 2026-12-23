"""SharpHound format. Every SID and name here is made up."""

import io
import json
import time
import zipfile

import networkx as nx
import pytest

from src.bh_loader import load_bloodhound_json
from src.hardener import find_best_edges_to_cut
from src.i18n import t
from src.remediation_gen import generate_remediation_scripts
from src.service import analyze
from src.sharphound import UploadError, load_sharphound, load_uploads
from src.ui import sidebar
from test_ui import _run

LANGS = ["en", "ru"]
T = "DOMAIN_ADMINS"
DOM = "S-1-5-21-1-2-3"
ADMINS = "EXAMPLE.TEST-S-1-5-32-544"
ALICE, BOB, CAROL, HELP, DA = (f"{DOM}-{rid}" for rid in (1101, 1102, 1103, 1200, 512))
USERS_GRP, PC, SRV = f"{DOM}-513", f"{DOM}-1301", f"{DOM}-1302"


def _ace(sid, right):
    return {"PrincipalSID": sid, "PrincipalType": "User", "RightName": right, "IsInherited": False}


def _obj(sid, name, **extra):
    return {"ObjectIdentifier": sid, "Properties": {"name": name}, **extra}


def _ref(*sids):
    return [{"ObjectIdentifier": sid, "ObjectType": "Base"} for sid in sids]


def _results(*items, collected=True):
    return {"Results": list(items), "Collected": collected, "FailureReason": None}


def _doc(kind, *objects):
    meta = {"type": kind, "count": len(objects), "version": 6, "methods": 0}
    return json.dumps({"meta": meta, "data": list(objects)}).encode()


def _files():
    return {
        "users.json": _doc(
            "users",
            _obj(ALICE, "ALICE@EXAMPLE.TEST", PrimaryGroupSID=USERS_GRP, owned=True),
            _obj(BOB, "BOB@EXAMPLE.TEST", Aces=[_ace(HELP, "ForceChangePassword")]),
            _obj(CAROL, "CAROL@EXAMPLE.TEST", AllowedToDelegate=_ref(SRV)),
        ),
        "groups.json": _doc(
            "groups",
            _obj(HELP, "HELPDESK@EXAMPLE.TEST", Members=_ref(ALICE),
                 Aces=[_ace(BOB, "WriteDacl"), _ace(BOB, "GenericAll"), _ace("S-1-5-18", "GenericAll"),
                       _ace(CAROL, "GetChanges"), _ace(HELP, "GenericAll")]),
            _obj(DA, "АДМИНИСТРАТОРЫ ДОМЕНА@EXAMPLE.TEST", Members=_ref(BOB)),
            _obj(USERS_GRP, "DOMAIN USERS@EXAMPLE.TEST", Members=[]),
        ),  # fmt: skip
        "computers.json": _doc(
            "computers",
            _obj(PC, "PC1.EXAMPLE.TEST",
                 Sessions=_results({"UserSID": BOB, "ComputerSID": PC}),
                 PrivilegedSessions=_results({"UserSID": CAROL, "ComputerSID": PC}, collected=False),
                 LocalGroups=[{"ObjectIdentifier": f"{PC}-544", **_results(*_ref(HELP))},
                              {"ObjectIdentifier": f"{PC}-555", **_results(*_ref(CAROL))}],
                 AllowedToAct=_ref(ALICE)),
            _obj(SRV, "SRV.EXAMPLE.TEST"),
        ),  # fmt: skip
        "domains.json": _doc(
            "domains",
            _obj(DOM, "EXAMPLE.TEST",
                 Aces=[_ace(HELP, "GetChanges"), _ace(HELP, "GetChangesAll"),
                       _ace(ALICE, "GetChanges"), _ace(BOB, "GetChangesAll"),
                       _ace(CAROL, "GetChangesInFilteredSet"), _ace(ADMINS, "GenericAll")]),
        ),  # fmt: skip
        "gpos.json": _doc("gpos", _obj("GUID-1", "POLICY@EXAMPLE.TEST", Aces=[_ace(ALICE, "GenericAll")])),
    }


def _load(files, max_bytes=10**7, members=20, ratio=200):
    return load_uploads(list(files.items()), T, max_bytes, members, ratio)


def _zip(files, compression=zipfile.ZIP_DEFLATED):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as archive:
        for name, raw in files.items():
            archive.writestr(name, raw)
    return buffer.getvalue()


def _edges(g):
    return {(u, v): d["relation"] for u, v, d in g.edges(data=True)}


A, B, C = (f"{n}@EXAMPLE.TEST" for n in ("ALICE", "BOB", "CAROL"))
H, DU = "HELPDESK@EXAMPLE.TEST", "DOMAIN USERS@EXAMPLE.TEST"
P, S = "PC1.EXAMPLE.TEST", "SRV.EXAMPLE.TEST"


def test_relations_and_directions_across_files():
    g = _load(_files())
    assert _edges(g) == {
        (A, H): "MemberOf",
        (A, DU): "PrimaryGroup",
        (H, B): "ForceChangePassword",
        (B, H): "GenericAll",  # the dearer of the two rights
        (B, T): "MemberOf",  # Domain Admins found by RID -512 despite its name
        (C, S): "AllowedToDelegate",
        (P, B): "HasSession",
        (H, P): "AdminTo",
        (C, P): "CanRDP",
        (A, P): "AllowedToAct",
        (H, T): "DCSync",  # ALICE and BOB hold one replication right each: nothing
    }
    assert g.nodes[A]["owned"] and not g.nodes[B]["owned"]
    assert [x["relation"] for x in g.edges[B, H]["grants"]] == ["WriteDACL", "GenericAll"]


def test_domain_controllers_are_the_target():
    dc, rodc = f"{DOM}-1000", f"{DOM}-1001"
    admins = {"ObjectIdentifier": f"{ADMINS}", **_results(*_ref(CAROL))}
    files = {
        "users.json": _doc("users", _obj(BOB, "B"), _obj(CAROL, "C")),
        "computers.json": _doc(
            "computers",
            _obj(dc, "DC1.EXAMPLE.TEST", IsDC=True, PrimaryGroupSID=f"{DOM}-516",
                 LocalGroups=[{**admins, "ObjectIdentifier": f"{dc}-544"}],
                 Sessions=_results({"UserSID": BOB, "ComputerSID": dc})),
            _obj(rodc, "RODC.EXAMPLE.TEST", IsDC=True, PrimaryGroupSID=f"{DOM}-521", Aces=[_ace(BOB, "Owns")]),
        ),  # fmt: skip
    }
    g = _load(files)
    rodc_edges = {("B", "RODC.EXAMPLE.TEST"): "Owns", ("RODC.EXAMPLE.TEST", f"{DOM}-521"): "PrimaryGroup"}
    assert _edges(g) == {("C", T): "AdminTo", **rodc_edges}
    plan = [{"step": 1, "edge": f"C -> {T}", "relation": "AdminTo", "cost": 2.5}]
    text = generate_remediation_scripts(plan, graph=g)["remediate.ps1"]
    assert "$dst = 'DC1.EXAMPLE.TEST'" in text and f"$src = '{CAROL}'" in text
    assert f"$dstSid = '{dc}'" in text


def test_zip_and_separate_files_give_the_same_graph():
    files = _files()
    packed = _zip({**files, "readme.txt": b"x", "inner.zip": b"PK"})
    assert _edges(_load({"x.zip": packed})) == _edges(_load(files))


def test_shared_names_do_not_merge_principals():
    files = {"users.json": _doc("users", _obj(ALICE, "SAME"), _obj(BOB, "SAME", Aces=[_ace(ALICE, "Owns")]))}
    assert _edges(_load(files)) == {(ALICE, BOB): "Owns"}


def test_owner_rights_suppress_ownership_edges():
    aces = [_ace(ALICE, "Owns"), _ace(ALICE, "WriteOwner"), _ace("EXAMPLE.TEST-S-1-3-4", "ReadX")]
    assert not _load({"u.json": _doc("users", _obj(BOB, "B", Aces=aces))}).edges


def test_old_shapes_still_load_one_at_a_time():
    old = json.dumps({"nodes": [{"id": "a"}], "edges": [{"source": "a", "target": "DOMAIN ADMINS"}]})
    assert list(_load({"x.json": old.encode()}).edges) == [("a", T)]
    with pytest.raises(UploadError, match="upload_mixed"):
        _load({"x.json": old.encode(), **_files()})


@pytest.mark.parametrize(
    ("files", "limits", "code"),
    [
        ({"a.zip": b"PK\x03\x04broken"}, {}, "zip_bad"),
        ({"a.zip": _zip({"notes.txt": b"x"})}, {}, "upload_no_json"),
        ({"a.zip": _zip(_files())}, {"members": 4}, "zip_too_many"),
        ({"a.zip": _zip(_files())}, {"max_bytes": 500}, "zip_too_big"),
        ({"a.zip": _zip({"a.json": b" " * 100_000})}, {"ratio": 5}, "zip_ratio"),
    ],
)
def test_zip_limits(files, limits, code):
    with pytest.raises(UploadError, match=code):
        _load(files, **limits)


def test_size_and_member_limits_span_all_archives():
    one = _zip({"a.json": b" " * 600}, zipfile.ZIP_STORED)
    for limits, code in (({"max_bytes": 1000}, "zip_too_big"), ({"members": 1}, "zip_too_many")):
        with pytest.raises(UploadError, match=code):
            _load({"a.zip": one, "b.zip": one}, **limits)


def test_scripts_cover_every_right_and_use_sids():
    g = _load(_files())
    plan = [
        {"step": i, "edge": f"{u} -> {v}", "relation": g.edges[u, v]["relation"], "cost": 1.0}
        for i, (u, v) in enumerate([(B, T), (B, H), (A, DU), (H, P), (H, T)], start=1)
    ]
    text = generate_remediation_scripts(plan, graph=g)["remediate.ps1"]
    # The member is removed from the real group, by SID, not from "DOMAIN_ADMINS"
    assert f"$src = '{BOB}'\n$dst = '{DA}'\n" in text
    assert "Where-Object { $_.SID.Value -eq $src }" in text
    assert "Step 2.1" in text and "Step 2.2" in text
    assert "Get-ADObject -Filter 'objectSid -eq $dst'" in text
    assert f"$dst = '{DOM}'" in text
    assert "PRIMARY GROUP REVIEW" in text and text.count("\nRemove-ADGroupMember") == 1
    # Local groups: SID for the member, DNS name for Invoke-Command
    assert f"$dstSid = '{PC}'" in text and f"$src = '{HELP}'" in text
    assert "-ComputerName (Get-ADComputer -Identity $dstSid).DNSHostName " in text


def test_hostile_names_and_identifiers_stay_quoted():
    evil, evil_sid = "x'; Invoke-Pwned; '", "S-1-$(Invoke-Pwned)"
    files = {
        "users.json": _doc("users", _obj(evil_sid, evil), _obj(BOB, "B")),
        "groups.json": _doc(
            "groups", _obj(DA, evil + "da", Aces=[_ace(evil_sid, "GenericAll"), _ace(BOB, "GenericAll")])
        ),
    }
    g = _load(files)
    plan = find_best_edges_to_cut(g, steps=5)
    assert len(plan) == 2
    for text in generate_remediation_scripts(plan, graph=g).values():
        assert "SKIPPED" in text  # an identifier that is not a SID never reaches a command
        for line in text.splitlines():
            if "invoke-pwned" in line.lower():
                name, literal = line.split(" = ", 1)
                assert name in {"$src", "$dst", "$edge"}
                assert literal.startswith("'") and literal.endswith("'")


@pytest.mark.parametrize("lang", LANGS)
def test_app_accepts_a_zip_and_several_files(lang):
    for upload in ([("x.zip", _zip(_files()), "application/zip")],
                   [(n, raw, "application/json") for n, raw in _files().items()]):  # fmt: skip
        at = _run(lang, "file")
        at.file_uploader(key="bh_json_uploader").set_value(upload).run()
        assert not at.exception and not at.error and at.metric and at.tabs


@pytest.mark.parametrize("lang", LANGS)
@pytest.mark.parametrize(
    ("raw", "key"),
    [(b"PK\x03\x04broken", "zip_bad"), (_zip({"a.txt": b"x"}), "upload_no_json")],
)
def test_app_reports_bad_archives(lang, raw, key):
    at = _run(lang, "file")
    at.file_uploader(key="bh_json_uploader").upload("x.zip", raw, "application/zip").run()
    assert not at.exception and not at.metric and not at.tabs
    assert [e.value for e in at.error] == [t(lang, key)]


@pytest.mark.parametrize("lang", LANGS)
def test_app_reports_every_zip_limit(lang, monkeypatch):
    for name, value, key, limit in (
        ("MAX_ZIP_MEMBERS", 1, "zip_too_many", 1),
        ("MAX_UNZIPPED_MB", 0, "zip_too_big", 0),
        ("MAX_ZIP_RATIO", 0, "zip_ratio", 0),
    ):
        with monkeypatch.context() as patch:
            patch.setattr(sidebar, name, value)
            at = _run(lang, "file")
            at.file_uploader(key="bh_json_uploader").upload("x.zip", _zip(_files()), "application/zip").run()
            assert [e.value for e in at.error] == [t(lang, key, limit=limit)]


@pytest.mark.parametrize("lang", LANGS)
def test_app_reports_malformed_sharphound(lang):
    at = _run(lang, "file")
    raw = _doc("users", {"Properties": {}})
    at.file_uploader(key="bh_json_uploader").upload("u.json", raw, "application/json").run()
    assert not at.exception and [e.value for e in at.error] == [t(lang, "bh_parse_err")]


@pytest.mark.parametrize("method", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_block_compressed_members_are_refused(method):
    with pytest.raises(UploadError, match="zip_bad"):
        _load({"a.zip": _zip(_files(), method)})


@pytest.mark.parametrize("packed", [False, True])
def test_unpaired_surrogates_are_refused(packed):
    raw = _doc("users", _obj(ALICE, "a\udfff"))  # json.dumps writes it as an escape
    files = {"a.zip": _zip({"u.json": raw})} if packed else {"u.json": raw}
    with pytest.raises(UnicodeError):
        _load(files)


def _scripts(files, relation):
    g = _load(files)
    plan = [
        {"step": i, "edge": f"{u} -> {v}", "relation": d["relation"], "cost": 1.0}
        for i, (u, v, d) in enumerate(g.edges(data=True), 1)
        if d["relation"] == relation
    ]
    return generate_remediation_scripts(plan, graph=g)


def test_builtin_groups_are_asked_in_their_own_domain():
    groups = [
        _obj(f"{d}.TEST-S-1-5-32-549", f"SERVER OPERATORS@{d}.TEST", Members=_ref(ALICE),
             Aces=[_ace(BOB, "GenericAll")])
        for d in "AB"
    ]  # fmt: skip
    files = {"groups.json": _doc("groups", *groups)}
    for name, text in _scripts(files, "MemberOf").items():
        lines = text.splitlines()
        commands = [line for line in lines if line.startswith(("# Add-AD", "# Remove-AD"))]
        assert len(commands) == 2 and all(" -Server $server " in line for line in commands), name
        # The server comes from the upload, so nothing that runs may contact it
        assert not any("-Server" in line for line in lines if not line.startswith("#")), name
        assert text.count("[CHECK DOMAIN]") == 2
        assert "$server = 'A.TEST'" in text and "$server = 'B.TEST'" in text
    for text in _scripts(files, "GenericAll").values():
        assert "-Filter 'objectSid -eq $dst' -Server $server)" in text


@pytest.mark.parametrize("sid", ["S-1-5-32-549", "-S-1-5-32-549"])
def test_builtin_group_without_a_domain_is_left_to_review(sid):
    files = {"groups.json": _doc("groups", _obj(sid, "OPS", Members=_ref(ALICE)))}
    for text in _scripts(files, "MemberOf").values():
        assert "SKIPPED" in text and "ADGroupMember" not in text


def test_repeated_rights_are_kept_once_and_count_toward_the_limit(monkeypatch):
    dcs = [_obj(f"{DOM}-{rid}", f"DC{rid}", IsDC=True, Aces=[_ace(ALICE, "GenericAll")] * 2)
           for rid in (2001, 2002, 2003)]  # fmt: skip
    raw = _doc("computers", *dcs)
    g = _load({"c.json": raw})
    assert g.number_of_edges() == 1 and len(g.edges[ALICE, T]["grants"]) == 3
    monkeypatch.setattr(sidebar, "MAX_EDGES", 2)
    at = _run("en", "file")
    at.file_uploader(key="bh_json_uploader").upload("c.json", raw, "application/json").run()
    assert [e.value for e in at.error] == [
        t("en", "graph_too_large", nodes=2, edges=3, max_nodes=20_000, max_edges=2)
    ]


def test_delegation_removes_only_the_target_and_keeps_a_backup():
    scripts = _scripts(_files(), "AllowedToDelegate")
    text = scripts["remediate.ps1"]
    assert "-Clear" not in text
    assert text.index("Set-Content") < text.index("-Remove @{ 'msDS-AllowedToDelegateTo' = $spns } -WhatIf")
    assert "backup_delegation_step" in scripts["rollback.ps1"]
    for script in scripts.values():
        changes = [line for line in script.splitlines() if "Set-ADObject" in line]
        assert changes and all(line.startswith("#") and "-WhatIf" in line for line in changes)


def test_computers_with_one_name_are_looked_up_by_sid():
    computers = [
        _obj(f"{DOM}-{rid}", "PC.A.TEST",
             LocalGroups=[{"ObjectIdentifier": f"{DOM}-{rid}-544", **_results(*_ref(user))}])
        for rid, user in ((2001, ALICE), (2002, BOB))
    ]  # fmt: skip
    text = _scripts({"c.json": _doc("computers", *computers)}, "AdminTo")["remediate.ps1"]
    assert f"$dstSid = '{DOM}-2001'" in text and f"$dstSid = '{DOM}-2002'" in text
    assert "-ComputerName $dst " not in text


def test_many_rights_on_one_link_load_quickly():
    dcs = [_obj(f"{DOM}-{10000 + i}", f"DC{i}", IsDC=True, Aces=[_ace(ALICE, "GenericAll")])
           for i in range(20_000)]  # fmt: skip
    raw = _doc("computers", *dcs)
    started = time.perf_counter()
    g = _load({"c.json": raw})
    assert time.perf_counter() - started < 5  # a list scan per right took 10 s
    assert len(g.edges[ALICE, T]["grants"]) == 20_000


@pytest.mark.parametrize("lang", LANGS)
def test_app_reports_an_unpaired_surrogate(lang):
    at = _run(lang, "file")
    raw = _doc("users", _obj(ALICE, "a\udfff"))
    at.file_uploader(key="bh_json_uploader").upload("u.json", raw, "application/json").run()
    assert not at.exception and [e.value for e in at.error] == [t(lang, "bh_parse_err")]


def _built_in_groups(principal):
    """An ordinary account, and Domain Admins that `principal` controls."""
    return {
        "users.json": _doc("users", _obj(ALICE, A, PrimaryGroupSID=USERS_GRP)),
        "groups.json": _doc(
            "groups",
            _obj(USERS_GRP, DU),
            _obj(DA, "DOMAIN ADMINS@EXAMPLE.TEST", Aces=[_ace(principal, "GenericAll")]),
        ),
    }


@pytest.mark.parametrize("principal", ["EXAMPLE.TEST-S-1-5-11", "EXAMPLE.TEST-S-1-1-0"])
def test_rights_of_built_in_groups_reach_every_account(principal):
    g = _load(_built_in_groups(principal))
    assert nx.has_path(g, A, T)
    # Nobody can be taken out of these groups: the right itself has to go
    plan = find_best_edges_to_cut(g, sources=[A], steps=3)
    assert len(plan) == 1 and plan[0]["relation"] == "GenericAll"
    scripts = generate_remediation_scripts(plan, graph=g)["remediate.ps1"]
    assert f"$src = '{principal.removeprefix('EXAMPLE.TEST-')}'" in scripts


def test_built_in_groups_appear_only_when_something_refers_to_them():
    assert not any("S-1-" in n or "EVERYONE" in n for n in _load(_files()).nodes)


def test_default_primary_group_is_never_cut():
    admins = [f"{DOM}-{1500 + i}" for i in range(5)]
    computers = [
        _obj(f"{DOM}-{2500 + i}", f"PC{i}", Aces=[_ace(USERS_GRP, "GenericAll")],
             Sessions=_results({"UserSID": admin, "ComputerSID": f"{DOM}-{2500 + i}"}))
        for i, admin in enumerate(admins)
    ]  # fmt: skip
    files = {
        "users.json": _doc("users", _obj(ALICE, A, PrimaryGroupSID=USERS_GRP),
                           *(_obj(admin, f"ADM{i}") for i, admin in enumerate(admins))),
        "groups.json": _doc("groups", _obj(USERS_GRP, DU),
                            _obj(DA, "DOMAIN ADMINS@EXAMPLE.TEST", Members=_ref(*admins))),
        "computers.json": _doc("computers", *computers),
    }  # fmt: skip
    # Cutting ALICE -> Domain Users would be one change against five, but it cannot be made
    result = analyze(_load(files), sources=[A], max_cuts=10, max_budget=30.0)
    for plan in (result.plan, result.milp_steps, result.hits_plan, result.cheapest_plan, result.ml_plan):
        assert plan and f"{A} -> {DU}" not in [step["edge"] for step in plan]


@pytest.mark.parametrize("flag", [True, "true"])
def test_protected_edges_of_the_simple_format_are_never_cut(flag):
    data = {
        "nodes": [{"id": "u"}, {"id": "g"}],
        "edges": [
            {"source": "u", "target": "g", "relation": "MemberOf", "cost": 1, "protected": flag},
            {"source": "g", "target": "DOMAIN ADMINS", "relation": "GenericAll", "cost": 5},
        ],
    }
    g = _load({"x.json": json.dumps(data).encode()})
    result = analyze(g, sources=["u"], max_cuts=1)
    for plan in (result.plan, result.milp_steps, result.hits_plan, result.cheapest_plan, result.ml_plan):
        assert [step["edge"] for step in plan] == [f"g -> {T}"]


def test_administrators_are_not_removed_and_not_counted():
    admin = f"{DOM}-1600"
    files = {
        "users.json": _doc("users", _obj(ALICE, A), _obj(admin, "ADMIN@EXAMPLE.TEST")),
        "groups.json": _doc("groups", _obj(HELP, H, Members=_ref(ALICE)),
                            _obj(DA, "DOMAIN ADMINS@EXAMPLE.TEST", Members=_ref(admin))),
        "computers.json": _doc("computers", _obj(PC, P, Sessions=_results({"UserSID": admin, "ComputerSID": PC}),
                                                 LocalGroups=[{"ObjectIdentifier": f"{PC}-544",
                                                               **_results(*_ref(HELP))}])),
    }  # fmt: skip
    result = analyze(_load(files), max_cuts=4)
    assert result.privileged == ["ADMIN@EXAMPLE.TEST"]
    assert "ADMIN@EXAMPLE.TEST" not in result.accounts
    # The way in is the admin's session or the help desk's right, never the admin's membership
    for plan in (result.plan, result.milp_steps, result.reach_plan, result.hits_plan):
        assert plan and f"ADMIN@EXAMPLE.TEST -> {T}" not in [step["edge"] for step in plan]
    assert result.exposed_after(result.recommended) == 0


def test_a_group_inside_a_privileged_group_can_be_taken_out():
    files = {
        "users.json": _doc("users", _obj(ALICE, A), _obj(BOB, B)),
        "groups.json": _doc("groups", _obj(HELP, H, Members=_ref(ALICE, BOB)),
                            _obj(DA, "DOMAIN ADMINS@EXAMPLE.TEST",
                                 Members=[{"ObjectIdentifier": HELP, "ObjectType": "Group"}])),
    }  # fmt: skip
    result = analyze(_load(files), max_cuts=1)
    assert not result.privileged and result.exposed_before == 2
    assert [step["edge"] for step in result.reach_plan] == [f"{H} -> {T}"]


@pytest.mark.parametrize("sid", [f"{DOM}-518", "EXAMPLE.TEST-S-1-5-32-548", "EXAMPLE.TEST-S-1-5-32-549",
                                 "EXAMPLE.TEST-S-1-5-32-550", "EXAMPLE.TEST-S-1-5-32-551"])
def test_other_tier_zero_groups_are_part_of_the_target(sid):
    files = {
        "users.json": _doc("users", _obj(ALICE, A), _obj(BOB, B, Aces=[_ace(ALICE, "GenericAll")])),
        "groups.json": _doc("groups", _obj(sid, "OPERATORS@EXAMPLE.TEST", Members=_ref(BOB))),
    }
    g = _load(files)
    assert list(nx.shortest_path(g, A, T)) == [A, B, T]
    assert g.nodes[B]["privileged"]


def test_disabled_accounts_are_not_entry_points():
    files = {
        "users.json": _doc("users", _obj(ALICE, A), {**_obj(BOB, B), "Properties": {"name": B, "enabled": False}},
                           _obj(CAROL, C, Aces=[_ace(BOB, "GenericAll")])),
        "groups.json": _doc("groups", _obj(DA, "DOMAIN ADMINS@EXAMPLE.TEST", Aces=[_ace(CAROL, "GenericAll")])),
    }  # fmt: skip
    result = analyze(_load(files))
    assert sorted(result.accounts) == [A, C]
    assert all(path[0] != B for path in result.initial_paths)
    # An account named as compromised counts whatever its state
    assert analyze(_load(files), sources=[B]).accounts == [B]


def test_simple_format_knows_disabled_accounts_and_administrators():
    export = {
        "nodes": [{"id": "admin", "role": "user"}, {"id": "old", "role": "user", "enabled": False},
                  {"id": "ann", "role": "user"}],
        "edges": [{"source": "admin", "target": "DOMAIN ADMINS@CORP", "relation": "MemberOf"},
                  {"source": "old", "target": "admin", "relation": "GenericAll"},
                  {"source": "ann", "target": "admin", "relation": "ForceChangePassword"}],
    }  # fmt: skip
    result = analyze(load_bloodhound_json(export))
    assert result.accounts == ["ann"] and result.privileged == ["admin"]
    assert [step["edge"] for step in result.reach_plan] == ["ann -> admin"]


@pytest.mark.parametrize("admin_of_dc_first", [True, False])
def test_an_administrators_link_is_named_by_the_membership(admin_of_dc_first):
    groups = _doc("groups", _obj(DA, "DOMAIN ADMINS@EXAMPLE.TEST", Members=_ref(ALICE)))
    computers = _doc("computers", _obj(PC, P, IsDC=True, LocalGroups=[
        {"ObjectIdentifier": f"{PC}-544", **_results(*_ref(ALICE))}]))  # fmt: skip
    docs = [computers, groups] if admin_of_dc_first else [groups, computers]
    g = load_sharphound([json.loads(d) for d in (_doc("users", _obj(ALICE, A)), *docs)])
    edge = g.edges[A, T]
    assert edge["relation"] == "MemberOf" and edge["immutable"]
    assert {grant["relation"] for grant in edge["grants"]} == {"MemberOf", "AdminTo"}


def test_no_plan_cuts_the_other_rights_of_an_administrator():
    export = {
        "nodes": [{"id": "admin", "role": "user"}, {"id": "ann", "role": "user"}],
        "edges": [{"source": "admin", "target": "DOMAIN ADMINS@CORP", "relation": "MemberOf"},
                  {"source": "admin", "target": "keys", "relation": "MemberOf"},
                  {"source": "keys", "target": "DOMAIN ADMINS@CORP", "relation": "AdminTo"},
                  {"source": "ann", "target": "pc", "relation": "AdminTo"},
                  {"source": "pc", "target": "admin", "relation": "HasSession"}],
    }  # fmt: skip
    g = load_bloodhound_json(export)
    result = analyze(g, max_cuts=4)
    # One path per way to become the administrator, none that goes on from there
    assert sorted(result.initial_paths) == [["ann", "pc", "admin", T], ["keys", T], ["pc", "admin", T]]
    for name in ("shadowcut", "milp", "reach"):
        assert "admin -> keys" not in [step["edge"] for step in result.steps(name)]
    assert g.has_edge("admin", "keys")  # the graph given to analyze() is left as it was
