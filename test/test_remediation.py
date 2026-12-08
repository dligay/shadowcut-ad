from src.remediation_gen import generate_remediation_scripts


def test_remediation_scripts_memberof_uses_whatif_and_rollback_reverses_order():
    plan = [
        {"step": 1, "edge": "user_1 -> grp_helpdesk", "relation": "MemberOf", "cost": 1.0},
        {"step": 2, "edge": "grp_helpdesk -> srv_app01", "relation": "GenericAll", "cost": 2.5},
    ]
    scripts = generate_remediation_scripts(plan, target="DOMAIN_ADMINS")

    rem = scripts["remediate.ps1"]
    rb = scripts["rollback.ps1"]

    assert 'Remove-ADGroupMember -Identity "grp_helpdesk" -Members "user_1" -Confirm:$false -WhatIf' in rem
    assert "Export-Clixml" in rem
    assert "MANUAL ACL REVIEW REQUIRED" in rem

    # Rollback should process step 2 before step 1 and use -WhatIf on Add-ADGroupMember
    assert rb.index("Rollback Step 2") < rb.index("Rollback Step 1")
    assert 'Add-ADGroupMember -Identity "grp_helpdesk" -Members "user_1" -Confirm:$false -WhatIf' in rb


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
