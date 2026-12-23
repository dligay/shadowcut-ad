# Security policy

## Purpose and scope

ShadowCut-AD is a defensive tool: it reads an already collected attack graph, proposes which relationships to remove and writes PowerShell for a person to review. Use it only on directories you own or are authorized in writing to assess.

It does not collect data from a domain, exploit anything, evade controls or run changes on its own. Contributions that add any of these will not be accepted.

## Reporting a vulnerability

Please report privately through **Security → Report a vulnerability** on the GitHub repository. If that button is not there, open an issue that only asks for a private contact, without details.

Never attach data from a real domain, even anonymised. Reproduce the problem with a small synthetic file.

In scope, for example:

- input data that adds or changes a command in a generated script;
- a generated script that changes a directory without `-WhatIf` or an explicit edit by the operator;
- a crafted upload that runs code, reads files or makes the app contact another host;
- the app listening on anything other than `127.0.0.1` with its default settings.

## What protects you

- Names and identifiers from the input enter a script only as single-quoted PowerShell literals. Steps with unsafe or ambiguous names are skipped. Tests parse the generated scripts with PowerShell, including randomly generated names.
- The only commands that run as generated are group membership changes, and they carry `-WhatIf`. Other changes are commented out for review.
- The app binds to `127.0.0.1`, limits upload and archive size and reads uploads in memory.
- `.gitignore` excludes collections, exports and generated scripts. Check `git status` before every commit anyway: an attack graph of a real domain is sensitive.

## Limits

The scripts have not been run against a test domain yet, so neither the changes nor the rollback are verified. Read every script and try it in a lab first.

`requirements.txt` gives minimum versions. `requirements.lock.txt` records the exact set the tests last passed with.
