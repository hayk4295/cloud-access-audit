# Cloud Access Audit

A small offline access review for synthetic cloud roles. Compare what a local
policy grants with what a reviewer approved, and follow unexpected grants back
to the statements that supplied them. Requires Python 3.10+ and no packages.

```sh
python audit.py inventory.example.json
python audit.py inventory.example.json --format json
python -B -m unittest -v
```

The example has three approved grants, one excess grant, two unreviewed grants,
and one blocked grant. The old report importer can write to the report store
even though its role is approved only to read. The night operator can read two
resources with no review on record; an explicit deny blocks a third. Start with
the grant's source before deciding whether to remove it or document an approved
exception.

## What's modeled

- The inventory lists the only principals and resources this model knows. Each
  statement names exactly one principal; it selects exact resources and actions
  or a list containing only `"*"`. Actions are `read`, `write`, `rotate` and
  `delete`. A wildcard expands only over this finite inventory/action list.
- Matching allows are combined. A matching deny overrides any allow regardless
  of order. No allow means no effective access in this model. `blocked` counts an
  allow-and-deny overlap, not every absent or denied permission.
- A review covers the whole named principal. Anything it does not list is
  excess, so an empty `approved` list approves nothing. An absent review means
  `unreviewed`, not automatically forbidden or approved. Approvals are
  ceilings, not required rights; the CLI does not report missing grants.
- The document is validated as a unit. Unknown names, extra fields and duplicate
  identifiers are rejected rather than evaluated heuristically. Exit codes:
  0 clean (blocked rows alone don't fail); 1 excess or unreviewed access;
  2 invalid input or CLI error.

This is not an AWS IAM, Azure RBAC, or GCP policy evaluator. It does not model
provider-specific actions, conditions, resource policies, groups, assumed
roles, inherited permissions, or organization policy. A clean result says
nothing about policies omitted from the fixture. Never use this output as a
production authorization decision. The CLI only reads a local JSON document;
it changes no policies and calls no APIs.

## Exercise: narrow the night shift

Work on a copy of the sample. Remove the `old-report-import` statement. Change
`night-read-all` so it names only `demo-reports`, and add a review for
`night-operator` approving `read` on `demo-reports`. Leave the backup deny in
place. Run the audit again: four grants are now approved and no findings
remain. Before adding the review, the narrowed grant should still show as
unreviewed. Explain why no blocked finding appears after narrowing the allow:
the backup deny is still present, but it no longer overlaps any grant.
