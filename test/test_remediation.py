import json
import shutil
import subprocess

import networkx as nx
import pytest

from src.bh_loader import load_bloodhound_json
from src.hardener import find_best_edges_to_cut
from src.remediation_gen import SCRIPT_ENCODING, generate_remediation_scripts

RELATIONS = [
    "MemberOf", "GenericAll", "WriteDACL", "DCSync", "AdminTo", "CanRDP",
    "HasSession", "AllowedToDelegate", "Custom",
]  # fmt: skip

# Must survive as plain text, exactly as given
INLINE_PAYLOADS = [
    "a'; Invoke-Pwned; '",
    "a''; Invoke-Pwned; ''",
    'a"; Invoke-Pwned; "',
    "$(Invoke-Pwned)",
    "${env:USERNAME}",
    "`$(Invoke-Pwned)`",
    "a`",
    "a; Invoke-Pwned",
    "a | Invoke-Pwned",
    "a & Invoke-Pwned",
    "a #> ; Invoke-Pwned <#",
    "{0} {1}",
    "\u2018; Invoke-Pwned; \u2018",
    "\u2019; Invoke-Pwned; \u2019",
    "\u201a; Invoke-Pwned; \u201b",
    "\u0412; Invoke-Pwned; #",  # Cyrillic: its second UTF-8 byte is a quote in ANSI
    "O'Brien",
]
# Must never reach a command: the principal cannot be identified reliably
REJECTED_PAYLOADS = [
    "a\r\nInvoke-Pwned\r\n#",
    "a\nInvoke-Pwned",
    "a\rInvoke-Pwned",
    "a\u2028Invoke-Pwned",
    "a\x00b",
    "a\u202eb",
    "a\ud800b",
    "a -> b",
    "a ->",
]


def test_remediation_scripts_memberof_uses_whatif_and_rollback_reverses_order():
    plan = [
        {"step": 1, "edge": "user_1 -> grp_helpdesk", "relation": "MemberOf", "cost": 1.0},
        {"step": 2, "edge": "grp_helpdesk -> srv_app01", "relation": "GenericAll", "cost": 2.5},
    ]
    scripts = generate_remediation_scripts(plan, target="DOMAIN_ADMINS")

    rem = scripts["remediate.ps1"]
    rb = scripts["rollback.ps1"]

    assert "$src = 'user_1'\n$dst = 'grp_helpdesk'\n" in rem
    assert "Remove-ADGroupMember -Identity $dst -Members $src -Confirm:$false -WhatIf" in rem
    assert "Export-Clixml" in rem
    assert "MANUAL ACL REVIEW REQUIRED" in rem

    # Rollback should process step 2 before step 1 and use -WhatIf on Add-ADGroupMember
    assert rb.index("Rollback Step 2") < rb.index("Rollback Step 1")
    assert "Add-ADGroupMember -Identity $dst -Members $src -Confirm:$false -WhatIf" in rb


def test_remediation_scripts_handles_empty_plan():
    scripts = generate_remediation_scripts([], target="DOMAIN_ADMINS")
    assert "No remediation steps in current plan." in scripts["remediate.ps1"]
    assert "No rollback steps required." in scripts["rollback.ps1"]


def test_remediation_scripts_covers_delegation_and_local_admin_relations():
    plan = [
        {"step": 1, "edge": "user_4 -> srv_app01", "relation": "AdminTo", "cost": 2.0},
        {"step": 2, "edge": "srv_file01 -> dc_01", "relation": "AllowedToDelegate", "cost": 3.5},
    ]
    scripts = generate_remediation_scripts(plan, target="DOMAIN_ADMINS")
    rem = scripts["remediate.ps1"]

    assert "Remove-LocalGroupMember" in rem
    assert "-WhatIf" in rem
    assert "msDS-AllowedToDelegateTo" in rem


def _plan(src, dst="grp", relation="MemberOf"):
    return [{"step": 1, "edge": f"{src} -> {dst}", "relation": relation, "cost": 1.0}]


@pytest.mark.parametrize("payload", INLINE_PAYLOADS)
def test_payload_appears_only_in_quoted_assignments(payload):
    for relation in [*RELATIONS, payload]:
        scripts = generate_remediation_scripts(_plan(payload, payload, relation), target=payload)
        for text in scripts.values():
            for line in text.splitlines():
                if "Invoke-Pwned" in line:
                    name, literal = line.split(" = ", 1)
                    assert name in {"$src", "$dst", "$relation", "$target"}
                    assert literal[0] == literal[-1] == "'"


@pytest.mark.parametrize("payload", REJECTED_PAYLOADS)
def test_unsafe_or_ambiguous_names_skip_the_step(payload):
    for plan in (_plan(payload), _plan("user", payload), [{"step": 1, "edge": "no arrow"}]):
        for text in generate_remediation_scripts(plan).values():
            assert "SKIPPED" in text
            assert "-ADGroupMember" not in text
            assert not any(line.startswith("Invoke-Pwned") for line in text.splitlines())
            text.encode(SCRIPT_ENCODING)


@pytest.mark.parametrize("payload", REJECTED_PAYLOADS)
def test_line_breaks_in_relation_and_target_stay_on_one_line(payload):
    clean = generate_remediation_scripts(_plan("u", relation="Custom"), target="T")
    dirty = generate_remediation_scripts(_plan("u", relation=payload), target=payload)
    for name in clean:
        assert len(dirty[name].splitlines()) == len(clean[name].splitlines())


# Parses each script without running it and reports what PowerShell itself sees
_INSPECT = r"""
$result = foreach ($file in Get-ChildItem -LiteralPath $args[0] -Filter *.ps1 | Sort-Object Name) {
    $tokens = $null; $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput(
        (Get-Content -LiteralPath $file.FullName -Raw), [ref]$tokens, [ref]$errors)
    $vars = @{}
    $ast.FindAll({ $args[0] -is [Management.Automation.Language.AssignmentStatementAst] }, $true) |
        ForEach-Object { $vars[$_.Left.VariablePath.UserPath] = $_.Right.Expression.Value }
    [pscustomobject]@{
        name = $file.Name
        errors = $errors.Count
        vars = $vars
        commands = @($ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true) |
            ForEach-Object { $_.Extent.Text })
    }
}
[IO.File]::WriteAllText($args[1], (ConvertTo-Json @($result) -Depth 5))
"""


@pytest.mark.parametrize("shell", ["powershell", "pwsh"])
def test_powershell_parser_sees_no_injected_commands(shell, tmp_path):
    exe = shutil.which(shell)
    if exe is None:
        pytest.skip(f"{shell} is not installed")

    scripts_dir = tmp_path / "scripts"
    scripts_dir.mkdir()
    expected = {}
    for p_idx, payload in enumerate(INLINE_PAYLOADS + REJECTED_PAYLOADS):
        for r_idx, relation in enumerate([*RELATIONS, payload]):
            scripts = generate_remediation_scripts(_plan(payload, payload, relation), target=payload)
            for name, text in scripts.items():
                file_name = f"{p_idx}_{r_idx}_{name}"
                (scripts_dir / file_name).write_bytes(text.encode(SCRIPT_ENCODING))
                expected[file_name] = payload

    # SharpHound grants carry the raw names, which the edge label check never sees
    sids = {"src_sid": "S-1-5-21-1-2-3-1101", "dst_sid": "S-1-5-21-1-2-3-1200"}
    for p_idx, payload in enumerate(REJECTED_PAYLOADS):
        grants = [{"relation": r, "src": payload, "dst": payload, **sids} for r in RELATIONS]
        # A BUILTIN destination with a domain prefix adds the $server lines
        builtin = {**sids, "dst_sid": "EXAMPLE.TEST-S-1-5-32-549"}
        grants += [{**grant, **builtin} for grant in grants]
        graph = nx.DiGraph([("a", "b", {"grants": grants})])
        for name, text in generate_remediation_scripts(_plan("a", "b"), graph=graph).items():
            file_name = f"grant{p_idx}_{name}"
            (scripts_dir / file_name).write_bytes(text.encode(SCRIPT_ENCODING))
            expected[file_name] = None

    inspect, output = tmp_path / "inspect.ps1", tmp_path / "out.json"
    inspect.write_text(_INSPECT, encoding=SCRIPT_ENCODING)
    subprocess.run(
        [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
         "-File", str(inspect), str(scripts_dir), str(output)],
        check=True, capture_output=True, timeout=120,
    )  # fmt: skip

    rows = json.loads(output.read_text(encoding="utf-8"))
    assert len(rows) == len(expected)
    allowed = {"Import-Module", "Write-Host", "Remove-ADGroupMember", "Add-ADGroupMember"}
    for row in rows:
        payload = expected[row["name"]]
        assert row["errors"] == 0, payload
        for command in row["commands"]:
            assert command.split()[0] in allowed, (payload, command)
            assert "ADGroupMember" not in command or command.endswith("-WhatIf")
        if payload in INLINE_PAYLOADS:
            assert row["vars"]["src"] == row["vars"]["dst"] == row["vars"]["target"] == payload


def test_malicious_bloodhound_json_end_to_end():
    evil_name = "svc'; Invoke-Pwned; '"
    evil_relation = "X$(Invoke-Pwned)"
    graph = load_bloodhound_json(
        {
            "nodes": [{"id": evil_name}],
            "edges": [{"source": evil_name, "target": "DOMAIN_ADMINS", "relation": evil_relation}],
        }
    )
    text = generate_remediation_scripts(find_best_edges_to_cut(graph))["remediate.ps1"]
    assert "$src = 'svc''; Invoke-Pwned; '''" in text
    assert "$relation = 'X$(Invoke-Pwned)'" in text
    assert text.count("Invoke-Pwned") == 2
