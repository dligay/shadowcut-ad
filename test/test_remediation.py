import json
import random
import re
import shutil
import subprocess

import networkx as nx
import pytest

from src.bh_loader import DEFAULT_RELATION_COST, load_bloodhound_json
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
    assert "backup_step2.sddl" in rem
    assert "backup_step2.sddl" in rb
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


def _inspect(exe, scripts_dir, tmp_path):
    """What the PowerShell parser sees in every script of a folder."""
    inspect, output = tmp_path / "inspect.ps1", tmp_path / "out.json"
    inspect.write_text(_INSPECT, encoding=SCRIPT_ENCODING)
    subprocess.run(
        [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
         "-File", str(inspect), str(scripts_dir), str(output)],
        check=True, capture_output=True, timeout=120,
    )  # fmt: skip
    return json.loads(output.read_text(encoding="utf-8"))


_ALLOWED_COMMANDS = {"Import-Module", "Write-Host", "Remove-ADGroupMember", "Add-ADGroupMember"}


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

    rows = _inspect(exe, scripts_dir, tmp_path)
    assert len(rows) == len(expected)
    for row in rows:
        payload = expected[row["name"]]
        assert row["errors"] == 0, payload
        for command in row["commands"]:
            assert command.split()[0] in _ALLOWED_COMMANDS, (payload, command)
            assert "ADGroupMember" not in command or command.endswith("-WhatIf")
        if payload in INLINE_PAYLOADS:
            assert row["vars"]["src"] == row["vars"]["dst"] == row["vars"]["target"] == payload


# Characters that matter to PowerShell quoting and comments, plus ordinary and invisible ones
_FUZZ_ALPHABET = [
    *"aZ09 _-.\\/'\"`$;|&(){}[]<>#@%,=+*?!:~^",
    *"\u0412\u044f\u2018\u2019\u201a\u201b\u201c\u201d\u201e\u2013\u2014\u00a0\u3000",
    *"\r\n\t\x00\x1b\u0085\u2028\u2029\u200b\u202e\ufeff\ud800",
    "$(", "${", "<#", "#>", "@'", "'@", ' -> ', "->", "Invoke-Pwned",
]  # fmt: skip


def test_fuzzed_names_never_add_commands(tmp_path):
    exe = shutil.which("powershell") or shutil.which("pwsh")
    if exe is None:
        pytest.skip("PowerShell is not installed")

    rng = random.Random(2026)
    scripts_dir = tmp_path / "scripts"
    scripts_dir.mkdir()
    names = {}
    for index in range(400):
        src, dst = ("".join(rng.choices(_FUZZ_ALPHABET, k=rng.randint(1, 12))) for _ in range(2))
        relation = rng.choice([*DEFAULT_RELATION_COST, src])
        grant = {"relation": relation, "src": src, "dst": dst,
                 "src_sid": "S-1-5-21-1-2-3-1101", "dst_sid": "S-1-5-21-1-2-3-1200"}  # fmt: skip
        graph = nx.DiGraph([("a", "b", {"grants": [grant]})])
        by_name = generate_remediation_scripts(_plan(src, dst, relation), target=dst)
        by_sid = generate_remediation_scripts(_plan("a", "b", relation), graph=graph)
        for kind, scripts in (("name", by_name), ("sid", by_sid)):
            for script, text in scripts.items():
                file_name = f"{index}_{kind}_{script}"
                (scripts_dir / file_name).write_bytes(text.encode(SCRIPT_ENCODING))
                names[file_name] = (kind, src, dst)

    rows = _inspect(exe, scripts_dir, tmp_path)
    assert len(rows) == len(names)
    quoted_intact = 0
    for row in rows:
        kind, src, dst = names[row["name"]]
        assert row["errors"] == 0, (src, dst)
        for command in row["commands"]:
            assert command.split()[0] in _ALLOWED_COMMANDS, (src, dst, command)
            assert "ADGroupMember" not in command or command.endswith("-WhatIf")
        # A name that made it into a script is there exactly as given
        if kind == "name" and "src" in row["vars"]:
            assert (row["vars"]["src"], row["vars"]["dst"]) == (src, dst)
            quoted_intact += 1
    assert quoted_intact > 50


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


# A command kept in a comment for the operator to run after review
_COMMENTED = re.compile(r"^# (?:(?:\d\) [^:]+|Pre-change check): )?((?:\$|\(|if \(|(?:Get|Set|Add|Remove|Invoke)-).*)$")


def _scripts_for_every_relation():
    """Name-based and SID-based scripts for each relation the loaders can produce."""
    sids = {"src_sid": "S-1-5-21-1-2-3-1101", "dst_sid": "S-1-5-21-1-2-3-1200"}
    for relation in [*DEFAULT_RELATION_COST, "Unknown"]:
        yield relation, "names", generate_remediation_scripts(_plan("src", "dst", relation))
        grants = [{"relation": relation, "src": "src", "dst": "dst", **sids}]
        graph = nx.DiGraph([("a", "b", {"grants": grants})])
        yield relation, "sids", generate_remediation_scripts(_plan("a", "b"), graph=graph)


def test_commented_commands_parse_and_changes_stay_dry_run(tmp_path):
    """E5: what the operator would uncomment must be valid PowerShell and keep -WhatIf."""
    exe = shutil.which("powershell") or shutil.which("pwsh")
    if exe is None:
        pytest.skip("PowerShell is not installed")

    scripts_dir = tmp_path / "scripts"
    scripts_dir.mkdir()
    count = 0
    for relation, kind, scripts in _scripts_for_every_relation():
        for name, text in scripts.items():
            commands = [m[1] for line in text.splitlines() if (m := _COMMENTED.match(line))]
            count += len(commands)
            for command in commands:
                if re.search(r"\b(Remove-|Add-|Set-AD|Set-Acl)", command):
                    assert "-WhatIf" in command, (relation, command)
            uncommented = "\n".join([*text.splitlines(), *commands])
            (scripts_dir / f"{relation}_{kind}_{name}").write_bytes(uncommented.encode(SCRIPT_ENCODING))
    assert count > 40

    broken = [r["name"] for r in _inspect(exe, scripts_dir, tmp_path) if r["errors"]]
    assert not broken


# Runs the generated SDDL backup and restore on an in-memory AD security object; no domain needed
_SDDL_ROUND_TRIP = r"""
Add-Type -AssemblyName System.DirectoryServices
Set-Location -LiteralPath $args[0]
$acl = New-Object System.DirectoryServices.ActiveDirectorySecurity
$acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:(A;;GA;;;SY)(A;;RP;;;BG)(OA;;CR;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;BU)')
$before = $acl.GetSecurityDescriptorSddlForm('Access')
$acl.Sddl | Set-Content -Encoding UTF8 '.\backup.sddl'
$acl.SetSecurityDescriptorSddlForm('D:(A;;GA;;;SY)', 'Access')
$changed = $acl.GetSecurityDescriptorSddlForm('Access') -ne $before
$acl.SetSecurityDescriptorSddlForm((Get-Content -Raw -Encoding UTF8 '.\backup.sddl').Trim(), 'Access')
'{0} {1}' -f $changed, ($acl.GetSecurityDescriptorSddlForm('Access') -eq $before)
"""


def test_acl_sddl_backup_restores_an_ad_security_object(tmp_path):
    exe = shutil.which("powershell")
    if exe is None:
        pytest.skip("Windows PowerShell is not installed")
    script = tmp_path / "round_trip.ps1"
    script.write_text(_SDDL_ROUND_TRIP, encoding=SCRIPT_ENCODING)
    done = subprocess.run(
        [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
         "-File", str(script), str(tmp_path)],
        check=True, capture_output=True, text=True, timeout=120,
    )  # fmt: skip
    assert done.stdout.strip() == "True True"
