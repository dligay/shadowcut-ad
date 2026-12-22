"""Safe, reviewable PowerShell remediation and rollback script generator for AD edge cuts.

Graph data comes from untrusted BloodHound JSON. It enters a script in one way only: as a
single-quoted literal assigned to a variable (see _ps_literal). Every other line, comments
included, is a constant that refers to those variables.
"""

from __future__ import annotations

import re
import unicodedata
from datetime import datetime, timezone

# Windows PowerShell 5.1 reads BOM-less files as ANSI, where bytes of ordinary Cyrillic letters
# turn into quote characters and end a literal early. Always save scripts with this encoding.
SCRIPT_ENCODING = "utf-8-sig"

# PowerShell accepts typographic single quotes as string delimiters too
_SINGLE_QUOTES = re.compile("(['\u2018\u2019\u201a\u201b])")
# Control, invisible/bidi, surrogate, and line/paragraph separator characters
_UNSAFE_CATEGORIES = {"Cc", "Cf", "Cs", "Zl", "Zp"}
# A SID, possibly prefixed with the domain name as SharpHound does for well-known principals
_SID = re.compile(r"(?:([A-Z0-9._-]*?)-)?(S-1(?:-\d+)+)", re.IGNORECASE)
_ACL_RELATIONS = {
    "GenericAll", "GenericWrite", "WriteDACL", "WriteOwner", "DCSync", "AllExtendedRights",
    "AddMember", "AddSelf", "ForceChangePassword", "AddKeyCredentialLink", "WriteSPN",
    "AddAllowedToAct", "WriteAccountRestrictions", "ReadLAPSPassword",
}  # fmt: skip
# Built-in local groups by relation. Commands use the SID because Windows localizes the names.
_LOCAL_GROUPS = {
    "AdminTo": ("Administrators", "S-1-5-32-544"),
    "CanRDP": ("Remote Desktop Users", "S-1-5-32-555"),
}
# Relations whose commands look objects up in AD, which needs a SID and not a BloodHound name
_BY_SID = _ACL_RELATIONS | {"MemberOf", "AllowedToDelegate", "AdminTo", "CanRDP"}


def _is_safe(value: str) -> bool:
    return bool(value) and not any(unicodedata.category(c) in _UNSAFE_CATEGORIES for c in value)


def _ps_literal(value: str) -> str:
    """Quote a value as a verbatim PowerShell string: no $, backtick, or $() expansion."""
    printable = "".join(c if _is_safe(c) else "?" for c in value)
    return "'" + _SINGLE_QUOTES.sub(r"\1\1", printable) + "'"


def _parse_edge(edge_label: str) -> tuple[str, str] | None:
    """Split 'src -> dst'. None if a name is unsafe or the split is ambiguous."""
    src, arrow, dst = edge_label.partition(" -> ")
    if not arrow or "->" in src or "->" in dst or not (_is_safe(src) and _is_safe(dst)):
        return None
    # Trimming would retarget the step: U+00A0 and U+3000 are part of a principal's name
    if src != src.strip() or dst != dst.strip():
        return None
    return src, dst


def _step_header(title: str, color: str, step: int, src: str, dst: str, relation: str) -> list[str]:
    return [
        f"$src = {_ps_literal(src)}",
        f"$dst = {_ps_literal(dst)}",
        f"$relation = {_ps_literal(relation)}",
        f"Write-Host ('[{title} {step}] {{0}}: {{1}} -> {{2}}' -f $relation, $src, $dst) -ForegroundColor {color}",
    ]


def _sids(relation: str, grant: dict) -> tuple[str, str, str | None] | None:
    """(source SID, destination SID, domain to ask). None if AD cannot be asked reliably."""
    found = [_SID.fullmatch(grant[key]) for key in ("src_sid", "dst_sid")]
    if not all(found):
        return None
    server = None
    if relation not in _LOCAL_GROUPS:
        # BUILTIN SIDs are the same in every domain: only the prefix tells them apart
        domains = {m[1] or None for m in found if m[2].upper().startswith("S-1-5-32-")}
        if None in domains or len(domains) > 1:
            return None
        server = next(iter(domains), None)
    return found[0][2], found[1][2], server


def _use_sids(relation: str, sids: tuple[str, str, str | None] | None) -> list[str]:
    """Point the commands at SIDs. A computer's DNS name is looked up, names are not unique."""
    if sids is None or relation not in _BY_SID:
        return []
    src, dst, server = sids
    lines = [f"$src = {_ps_literal(src)}"]
    if relation in _LOCAL_GROUPS:
        lines.append(f"$dstSid = {_ps_literal(dst)}")
        lines.append("Write-Host ('  AD identifiers: {0} -> {1}' -f $src, $dstSid)")
    else:
        lines.append(f"$dst = {_ps_literal(dst)}")
        if server:
            lines.append(f"$server = {_ps_literal(server)}")
        lines.append("Write-Host ('  AD identifiers: {0} -> {1}' -f $src, $dst)")
    return lines


def _on_server(sids: tuple[str, str, str | None] | None) -> str:
    return " -Server $server" if sids and sids[2] else ""


def _membership(command: str, sids: tuple[str, str, str | None] | None) -> list[str]:
    """A group membership cmdlet. It stays commented if the upload chose the server to contact.

    Even with -WhatIf the cmdlet looks its objects up, signing in to that server as the admin.
    """
    if not _on_server(sids):
        return [command]
    return [
        f"# {command.replace(' -Confirm', ' -Server $server -Confirm')}",
        "Write-Host ('  [CHECK DOMAIN] {0} comes from the upload. Run the commented command only if it is your domain.' -f $server) -ForegroundColor Yellow",
    ]


def _computer(sids: tuple[str, str, str | None] | None) -> str:
    return "(Get-ADComputer -Identity $dstSid).DNSHostName" if sids else "$dst"


def _skipped_block(title: str, step: int, edge_label: str) -> list[str]:
    """No commands for a step whose principals cannot be identified reliably."""
    return [
        f"# --- {title} {step}: SKIPPED ---",
        f"$edge = {_ps_literal(edge_label)}",
        f"Write-Host ('[{title} {step}] SKIPPED, unsafe or ambiguous name, review manually: {{0}}' -f $edge) -ForegroundColor Red",
        "",
    ]


def _notice(text: str) -> str:
    """Yellow reminder. `text` is a constant using {0}=relation, {1}=source, {2}=destination."""
    return f"Write-Host ('  {text}' -f $relation, $src, $dst) -ForegroundColor Yellow"


def _remediate_block(
    step: str, src: str, dst: str, relation: str, cost: float, sids: tuple[str, str, str | None] | None = None
) -> list[str]:
    lines = [
        f"# --- Step {step}: Sever edge (cost={cost}) ---",
        *_step_header("Step", "Cyan", step, src, dst, relation),
        *_use_sids(relation, sids),
    ]

    if relation == "MemberOf":
        member = "$_.SID.Value" if sids else "$_.SamAccountName"
        lines.extend(
            [
                f"# Pre-change check: Get-ADGroupMember -Identity $dst{_on_server(sids)} | Where-Object {{ {member} -eq $src }}",
                *_membership("Remove-ADGroupMember -Identity $dst -Members $src -Confirm:$false -WhatIf", sids),
                "# Remove -WhatIf above after change-window approval to apply.",
            ]
        )
    elif relation in _ACL_RELATIONS:
        match, trustee = "Name", "([string]$_.IdentityReference).Contains($src)"
        if sids:
            match = "objectSid"
            trustee = "$_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq $src"
        lines.extend(
            [
                "# ACL / Replication Privilege Review:",
                f"# 1) Inspect ACL: $dn = (Get-ADObject -Filter '{match} -eq $dst'{_on_server(sids)}).DistinguishedName; (Get-Acl \"AD:$dn\").Access | Where-Object {{ {trustee} }}",
                f"# 2) Backup ACL before modifying: (Get-Acl \"AD:$dn\").Sddl | Set-Content -Encoding UTF8 '.\\backup_step{step}.sddl'",
                "# 3) Remove ACE via ADUC / dsacls / Set-Acl after owner sign-off (dry-run placeholder):",
                _notice("[MANUAL ACL REVIEW REQUIRED] Revoke {0} for {1} on {2}"),
            ]
        )
    elif relation in _LOCAL_GROUPS:
        group, group_sid = _LOCAL_GROUPS[relation]
        lines.extend(
            [
                "# Local privilege review on the destination computer:",
                f"# Invoke-Command -ComputerName {_computer(sids)} -ScriptBlock {{ Remove-LocalGroupMember -SID '{group_sid}' -Member $using:src -WhatIf }}",
                _notice(f"[GPO / LOCAL GROUP REVIEW] Remove {{1}} from {group} on {{2}}"),
            ]
        )
    elif relation == "HasSession":
        lines.extend(
            [
                "# Enforce Authentication Policy Silos / Protected Users for $dst and terminate stale sessions on $src.",
                _notice("[SESSION HYGIENE] Restrict interactive/delegated logons for {2} on {1}"),
            ]
        )
    elif relation == "PrimaryGroup":
        lines.extend(
            [
                "# A primary group cannot be removed with Remove-ADGroupMember: set another one first.",
                _notice("[PRIMARY GROUP REVIEW] {2} is the primary group of {1}"),
            ]
        )
    elif relation == "AllowedToDelegate":
        if sids:  # the source may be a user or a computer
            read = "Get-ADObject -Filter 'objectSid -eq $src'"
            target, write = "Get-ADComputer -Identity $dst", "Set-ADObject"
        else:
            read = "Get-ADComputer -Identity $src"
            target, write = "Get-ADComputer -Identity $dst", "Set-ADComputer"
        lines.extend(
            [
                "# Delegation review: remove only the SPNs of this target, after saving the current list.",
                f"# $account = {read} -Properties 'msDS-AllowedToDelegateTo'",
                f"# $account.'msDS-AllowedToDelegateTo' | Set-Content -Encoding UTF8 '.\\backup_delegation_step{step}.txt'",
                f"# $computer = {target}",
                "# $spns = [string[]]($account.'msDS-AllowedToDelegateTo' | Where-Object { ($_ -split '[/:]')[1] -in @($computer.DNSHostName, $computer.Name) })",
                f"# if ($spns) {{ $account | {write} -Remove @{{ 'msDS-AllowedToDelegateTo' = $spns }} -WhatIf }}",
                _notice("[DELEGATION REVIEW] Audit and scope delegation from {1} to {2}"),
            ]
        )
    else:
        lines.append(_notice("[REVIEW] Validate and revoke {0} from {1} to {2}"))

    lines.append("")
    return lines


def _rollback_block(
    step: str, src: str, dst: str, relation: str, sids: tuple[str, str, str | None] | None = None
) -> list[str]:
    lines = [
        f"# --- Rollback Step {step}: Restore edge ---",
        *_step_header("Rollback", "Magenta", step, src, dst, relation),
        *_use_sids(relation, sids),
    ]

    if relation == "MemberOf":
        lines.extend(
            [
                *_membership("Add-ADGroupMember -Identity $dst -Members $src -Confirm:$false -WhatIf", sids),
                "# Remove -WhatIf above only if rollback is authorized.",
            ]
        )
    elif relation in _ACL_RELATIONS:
        match = "objectSid" if sids else "Name"
        lines.extend(
            [
                # SDDL, not Export-Clixml: Set-Acl rejects a deserialized AD security object
                "# Restore the DACL saved as SDDL (this also reverts later changes to this DACL):",
                f"# $dn = (Get-ADObject -Filter '{match} -eq $dst'{_on_server(sids)}).DistinguishedName; $acl = Get-Acl \"AD:$dn\"; $acl.SetSecurityDescriptorSddlForm((Get-Content -Raw -Encoding UTF8 '.\\backup_step{step}.sddl').Trim(), 'Access'); Set-Acl -Path \"AD:$dn\" -AclObject $acl -WhatIf",
                _notice("[MANUAL ACL ROLLBACK] Restore ACL backup for {2} ({1})"),
            ]
        )
    elif relation in _LOCAL_GROUPS:
        group, group_sid = _LOCAL_GROUPS[relation]
        lines.extend(
            [
                f"# Invoke-Command -ComputerName {_computer(sids)} -ScriptBlock {{ Add-LocalGroupMember -SID '{group_sid}' -Member $using:src -WhatIf }}",
                _notice(f"[GPO / LOCAL GROUP ROLLBACK] Re-add {{1}} to {group} on {{2}}"),
            ]
        )
    elif relation == "AllowedToDelegate":
        read = "Get-ADObject -Filter 'objectSid -eq $src'" if sids else "Get-ADComputer -Identity $src"
        write = "Set-ADObject" if sids else "Set-ADComputer"
        lines.extend(
            [
                "# Restore the saved delegation list:",
                f"# {read} | {write} -Replace @{{ 'msDS-AllowedToDelegateTo' = [string[]](Get-Content -Encoding UTF8 '.\\backup_delegation_step{step}.txt') }} -WhatIf",
                _notice("[MANUAL ROLLBACK] Restore delegation from {1} to {2}"),
            ]
        )
    else:
        lines.append(
            _notice("[MANUAL ROLLBACK] Restore {0} from {1} to {2} using pre-change snapshot")
        )

    lines.append("")
    return lines


def generate_remediation_scripts(
    plan: list[dict],
    target: str = "DOMAIN_ADMINS",
    truncated: bool = False,
    graph=None,
) -> dict[str, str]:
    """
    Generate safe, reviewable PowerShell scripts ('remediate.ps1' and 'rollback.ps1')
    for a ShadowCut-AD remediation plan. All mutating cmdlets default to -WhatIf.
    Save the returned text with SCRIPT_ENCODING.
    With the analyzed `graph`, an edge that carries "grants" (SharpHound data) gets one step
    per underlying right, with real object names and SIDs.
    """
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    preamble = [
        "Import-Module ActiveDirectory -ErrorAction SilentlyContinue",
        "$ErrorActionPreference = 'Stop'",
        f"$target = {_ps_literal(target)}",
        "Write-Host ('Target: {0}' -f $target)",
        "",
    ]

    remediate_lines = [
        "<#",
        "  ShadowCut-AD Remediation Script (DRY-RUN / REVIEW MODE)",
        f"  Generated (UTC): {timestamp}",
        "  Pre-change backup hint:",
        "    - Save each AD object ACL as SDDL (see the steps below) before removing -WhatIf.",
        "    - Test in a staging OU/domain before production rollout.",
        "#>",
        "",
        *preamble,
    ]

    rollback_lines = [
        "<#",
        "  ShadowCut-AD Rollback Script (DRY-RUN / REVIEW MODE)",
        f"  Generated (UTC): {timestamp}",
        "  Note: Applies steps in reverse order using -WhatIf by default.",
        "#>",
        "",
        *preamble,
    ]

    if truncated:
        warning = [
            "Write-Warning 'Attack path search hit its limits: this plan may not cut all paths.'",
            "",
        ]
        remediate_lines.extend(warning)
        rollback_lines.extend(warning)

    if not plan:
        remediate_lines.append("Write-Host 'No remediation steps in current plan.' -ForegroundColor Green")
        rollback_lines.append("Write-Host 'No rollback steps required.' -ForegroundColor Green")

    rollback_blocks: list[list[str]] = []
    for item in plan:
        step = int(item.get("step", 0))
        label = str(item.get("edge", ""))
        relation = str(item.get("relation", "Unknown"))
        cost = float(item.get("cost", 0.0))
        edge = _parse_edge(label)
        if edge is None:
            remediate_lines.extend(_skipped_block("Step", step, label))
            rollback_blocks.append(_skipped_block("Rollback", step, label))
            continue
        grants = None
        if graph is not None and graph.has_edge(*edge):
            grants = graph.edges[edge].get("grants")
        if not grants:
            remediate_lines.extend(_remediate_block(step, *edge, relation, cost))
            rollback_blocks.append(_rollback_block(step, *edge, relation))
            continue
        for index, grant in enumerate(grants, start=1):
            number = f"{step}.{index}" if len(grants) > 1 else str(step)
            names, right = (grant["src"], grant["dst"]), grant["relation"]
            sids = _sids(right, grant)
            if sids is None and right in _BY_SID:
                remediate_lines.extend(_skipped_block("Step", number, label))
                rollback_blocks.append(_skipped_block("Rollback", number, label))
                continue
            remediate_lines.extend(_remediate_block(number, *names, right, cost, sids))
            rollback_blocks.append(_rollback_block(number, *names, right, sids))

    for block in reversed(rollback_blocks):
        rollback_lines.extend(block)

    return {
        "remediate.ps1": "\n".join(remediate_lines).rstrip() + "\n",
        "rollback.ps1": "\n".join(rollback_lines).rstrip() + "\n",
    }
