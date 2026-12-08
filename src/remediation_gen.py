"""Safe, reviewable PowerShell remediation and rollback script generator for AD edge cuts."""

from __future__ import annotations

from datetime import datetime, timezone


def _ps_escape(value: str) -> str:
    """Escape a string for safe inclusion inside PowerShell double quotes."""
    return value.replace("`", "``").replace('"', '`"').replace("$", "`$")


def _parse_edge(edge_label: str) -> tuple[str, str]:
    """Split 'src -> dst' into (src, dst)."""
    if " -> " in edge_label:
        src, dst = edge_label.split(" -> ", 1)
        return src.strip(), dst.strip()
    return edge_label.strip(), "UNKNOWN_TARGET"


def _remediate_block(step: int, src: str, dst: str, relation: str, cost: float) -> list[str]:
    s_esc = _ps_escape(src)
    d_esc = _ps_escape(dst)
    lines = [
        f"# --- Step {step}: Sever [{src}] --({relation})--> [{dst}] (cost={cost}) ---",
        f'Write-Host "[Step {step}] Reviewing {relation}: {s_esc} -> {d_esc}" -ForegroundColor Cyan',
    ]

    if relation == "MemberOf":
        lines.extend(
            [
                f'# Pre-change check: Get-ADGroupMember -Identity "{d_esc}" | Where-Object {{ $_.SamAccountName -eq "{s_esc}" }}',
                f'Remove-ADGroupMember -Identity "{d_esc}" -Members "{s_esc}" -Confirm:$false -WhatIf',
                "# Remove -WhatIf above after change-window approval to apply.",
            ]
        )
    elif relation in {"GenericAll", "WriteDACL", "DCSync"}:
        lines.extend(
            [
                f'# ACL / Replication Privilege Review ({relation}):',
                f'# 1) Inspect ACL: $dn = (Get-ADObject -Filter "Name -eq \'{d_esc}\'").DistinguishedName; (Get-Acl "AD:$dn").Access | Where-Object {{ $_.IdentityReference -match "{s_esc}" }}',
                f'# 2) Backup ACL before modifying: (Get-Acl "AD:$dn") | Export-Clixml ".\\backup_step{step}_{d_esc}.xml"',
                f'# 3) Remove ACE via ADUC / dsacls / Set-Acl after owner sign-off (dry-run placeholder):',
                f'Write-Host "  [MANUAL ACL REVIEW REQUIRED] Revoke {relation} for {s_esc} on {d_esc}" -ForegroundColor Yellow',
            ]
        )
    elif relation in {"AdminTo", "CanRDP"}:
        group_hint = "Administrators" if relation == "AdminTo" else "Remote Desktop Users"
        lines.extend(
            [
                f'# Local privilege review on computer "{d_esc}" ({group_hint}):',
                f'# Invoke-Command -ComputerName "{d_esc}" -ScriptBlock {{ Remove-LocalGroupMember -Group "{group_hint}" -Member "{s_esc}" -WhatIf }}',
                f'Write-Host "  [GPO / LOCAL GROUP REVIEW] Remove {s_esc} from {group_hint} on {d_esc}" -ForegroundColor Yellow',
            ]
        )
    elif relation == "HasSession":
        lines.extend(
            [
                f'# Session hygiene & Tiering enforcement between "{src}" and "{dst}":',
                f'# Enforce Authentication Policy Silos / Protected Users for "{d_esc}" and terminate stale sessions on "{s_esc}".',
                f'Write-Host "  [SESSION HYGIENE] Restrict interactive/delegated logons for {d_esc} on {s_esc}" -ForegroundColor Yellow',
            ]
        )
    elif relation == "AllowedToDelegate":
        lines.extend(
            [
                f'# Constrained / Unconstrained Delegation review on "{s_esc}" -> "{d_esc}":',
                f'# Get-ADComputer -Identity "{s_esc}" -Properties msDS-AllowedToDelegateTo',
                f'# Set-ADComputer -Identity "{s_esc}" -Clear "msDS-AllowedToDelegateTo" -WhatIf',
                f'Write-Host "  [DELEGATION REVIEW] Audit and scope delegation from {s_esc} to {d_esc}" -ForegroundColor Yellow',
            ]
        )
    else:
        lines.extend(
            [
                f'# Generic relation review ({relation}): inspect permissions between "{s_esc}" and "{d_esc}".',
                f'Write-Host "  [REVIEW] Validate and revoke {relation} from {s_esc} to {d_esc}" -ForegroundColor Yellow',
            ]
        )

    lines.append("")
    return lines


def _rollback_block(step: int, src: str, dst: str, relation: str) -> list[str]:
    s_esc = _ps_escape(src)
    d_esc = _ps_escape(dst)
    lines = [
        f"# --- Rollback Step {step}: Restore [{src}] --({relation})--> [{dst}] ---",
        f'Write-Host "[Rollback {step}] Restoring {relation}: {s_esc} -> {d_esc}" -ForegroundColor Magenta',
    ]

    if relation == "MemberOf":
        lines.extend(
            [
                f'Add-ADGroupMember -Identity "{d_esc}" -Members "{s_esc}" -Confirm:$false -WhatIf',
                "# Remove -WhatIf above only if rollback is authorized.",
            ]
        )
    elif relation in {"GenericAll", "WriteDACL", "DCSync"}:
        lines.extend(
            [
                f'# Restore backed-up ACL from Export-Clixml snapshot:',
                f'# $acl = Import-Clixml ".\\backup_step{step}_{d_esc}.xml"; Set-Acl -Path "AD:$dn" -AclObject $acl -WhatIf',
                f'Write-Host "  [MANUAL ACL ROLLBACK] Restore ACL backup for {d_esc} ({s_esc})" -ForegroundColor Yellow',
            ]
        )
    elif relation in {"AdminTo", "CanRDP"}:
        group_hint = "Administrators" if relation == "AdminTo" else "Remote Desktop Users"
        lines.extend(
            [
                f'# Invoke-Command -ComputerName "{d_esc}" -ScriptBlock {{ Add-LocalGroupMember -Group "{group_hint}" -Member "{s_esc}" -WhatIf }}',
                f'Write-Host "  [GPO / LOCAL GROUP ROLLBACK] Re-add {s_esc} to {group_hint} on {d_esc}" -ForegroundColor Yellow',
            ]
        )
    else:
        lines.extend(
            [
                f'Write-Host "  [MANUAL ROLLBACK] Restore {relation} from {s_esc} to {d_esc} using pre-change snapshot" -ForegroundColor Yellow',
            ]
        )

    lines.append("")
    return lines


def generate_remediation_scripts(
    plan: list[dict],
    target: str = "DOMAIN_ADMINS",
) -> dict[str, str]:
    """
    Generate safe, reviewable PowerShell scripts ('remediate.ps1' and 'rollback.ps1')
    for a ShadowCut-AD remediation plan. All mutating cmdlets default to -WhatIf.
    """
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    target_esc = _ps_escape(target)

    remediate_lines = [
        "<#",
        "  ShadowCut-AD Remediation Script (DRY-RUN / REVIEW MODE)",
        f"  Target: {target_esc}",
        f"  Generated (UTC): {timestamp}",
        "  Pre-change backup hint:",
        "    - Snapshot AD object ACLs with Export-Clixml or ldifde before removing -WhatIf.",
        "    - Test in a staging OU/domain before production rollout.",
        "#>",
        "",
        "Import-Module ActiveDirectory -ErrorAction SilentlyContinue",
        '$ErrorActionPreference = "Stop"',
        "",
    ]

    rollback_lines = [
        "<#",
        "  ShadowCut-AD Rollback Script (DRY-RUN / REVIEW MODE)",
        f"  Target: {target_esc}",
        f"  Generated (UTC): {timestamp}",
        "  Note: Applies steps in reverse order using -WhatIf by default.",
        "#>",
        "",
        "Import-Module ActiveDirectory -ErrorAction SilentlyContinue",
        '$ErrorActionPreference = "Stop"',
        "",
    ]

    if not plan:
        remediate_lines.append('Write-Host "No remediation steps in current plan." -ForegroundColor Green')
        rollback_lines.append('Write-Host "No rollback steps required." -ForegroundColor Green')
    else:
        for item in plan:
            step = int(item.get("step", 0))
            src, dst = _parse_edge(str(item.get("edge", "")))
            relation = str(item.get("relation", "Unknown"))
            cost = float(item.get("cost", 0.0))
            remediate_lines.extend(_remediate_block(step, src, dst, relation, cost))

        for item in reversed(plan):
            step = int(item.get("step", 0))
            src, dst = _parse_edge(str(item.get("edge", "")))
            relation = str(item.get("relation", "Unknown"))
            rollback_lines.extend(_rollback_block(step, src, dst, relation))

    return {
        "remediate.ps1": "\n".join(remediate_lines).rstrip() + "\n",
        "rollback.ps1": "\n".join(rollback_lines).rstrip() + "\n",
    }
