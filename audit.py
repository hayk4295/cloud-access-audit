"""Compare synthetic access grants against a per-role approval baseline."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import sys

ACTIONS = ("read", "write", "rotate", "delete")
TOKEN = re.compile(r"[a-z][a-z0-9-]{0,39}", re.ASCII)
MAX_BYTES = 262_144


def object_with(obj, fields, where):
    if not isinstance(obj, dict) or set(obj) != set(fields):
        raise ValueError(f"{where}: expected exactly {', '.join(sorted(fields))}")
    return obj


def array(value, where, maximum, minimum=0):
    if not isinstance(value, list) or not minimum <= len(value) <= maximum:
        raise ValueError(f"{where}: expected an array of {minimum}–{maximum} items")
    return value


def names(value, where, maximum, minimum=0, *, known=None, wildcard=False):
    result = array(value, where, maximum, minimum)
    if any(not isinstance(item, str) or not (TOKEN.fullmatch(item) or (wildcard and item == "*")) for item in result):
        raise ValueError(f"{where}: invalid identifier or selector")
    if len(set(result)) != len(result):
        raise ValueError(f"{where}: duplicate identifier")
    if "*" in result:
        if len(result) != 1:
            raise ValueError(f"{where}: '*' must appear alone")
        return tuple(known)
    if known is not None and set(result) - set(known):
        unknown = ", ".join(sorted(set(result) - set(known)))
        raise ValueError(f"{where}: unknown identifier(s): {unknown}")
    return tuple(result)


def identifier(value, where):
    return names([value], where, 1, 1)[0]


def no_duplicates(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON property: {key}")
        obj[key] = value
    return obj


def read_json(path):
    with Path(path).open("rb") as handle:
        content = handle.read(MAX_BYTES + 1)
    if len(content) > MAX_BYTES:
        raise ValueError(f"input exceeds {MAX_BYTES} bytes")
    return json.loads(content.decode("utf-8"), object_pairs_hook=no_duplicates)


def audit(data):
    object_with(data, ("principals", "resources", "statements", "reviews"), "document")
    principals = names(data["principals"], "principals", 32, 1)
    resources = names(data["resources"], "resources", 64, 1)
    allowed, denied = defaultdict(set), defaultdict(set)
    seen_ids = set()
    for i, row in enumerate(array(data["statements"], "statements", 128), 1):
        at = f"statement {i}"
        object_with(row, ("id", "effect", "principal", "resources", "actions"), at)
        key = identifier(row["id"], f"{at}.id")
        if key in seen_ids:
            raise ValueError(f"{at}: repeated statement id {key}")
        seen_ids.add(key)
        principal = names([row["principal"]], f"{at}.principal", 1, 1, known=principals)[0]
        scope = names(row["resources"], f"{at}.resources", 64, 1, known=resources, wildcard=True)
        actions = names(row["actions"], f"{at}.actions", len(ACTIONS), 1, known=ACTIONS, wildcard=True)
        effect = row["effect"]
        if effect not in ("allow", "deny"):
            raise ValueError(f"{at}.effect: expected allow or deny")
        destination = allowed if effect == "allow" else denied
        for resource in scope:
            for action in actions:
                destination[principal, resource, action].add(key)

    reviews = {}
    for i, row in enumerate(array(data["reviews"], "reviews", 32), 1):
        at = f"review {i}"
        object_with(row, ("principal", "approved"), at)
        principal = names([row["principal"]], f"{at}.principal", 1, 1, known=principals)[0]
        if principal in reviews:
            raise ValueError(f"{at}: repeated review for {principal}")
        approved = set()
        reviewed_resources = set()
        for j, entry in enumerate(array(row["approved"], f"{at}.approved", 64), 1):
            loc = f"{at}.approved {j}"
            object_with(entry, ("resource", "actions"), loc)
            resource = names([entry["resource"]], f"{loc}.resource", 1, 1, known=resources)[0]
            if resource in reviewed_resources:
                raise ValueError(f"{loc}: repeated approved resource {resource}")
            reviewed_resources.add(resource)
            actions = names(entry["actions"], f"{loc}.actions", len(ACTIONS), 1, known=ACTIONS)
            approved.update((resource, action) for action in actions)
        reviews[principal] = approved

    findings = []
    summary = dict(approved=0, excess=0, unreviewed=0, blocked=0)
    for (principal, resource, action), grant_ids in sorted(allowed.items()):
        key = (principal, resource, action)
        deny_ids = sorted(denied.get(key, ()))
        if deny_ids:
            result = "blocked"
        elif principal not in reviews:
            result = "unreviewed"
        elif (resource, action) not in reviews[principal]:
            result = "excess"
        else:
            result = "approved"
        summary[result] += 1
        if result != "approved":
            findings.append(dict(principal=principal, resource=resource, action=action,
                                 result=result, allows=sorted(grant_ids), denies=deny_ids))
    return dict(summary=summary, findings=findings)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("document", help="local synthetic JSON document")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)
    try:
        result = audit(read_json(args.document))
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        print(f"audit: {exc}", file=sys.stderr)
        return 2
    summary = result["summary"]
    if args.format == "json":
        print(json.dumps(result, indent=2))
    else:
        print("Access audit: " + ", ".join(f"{key}={value}" for key, value in summary.items()))
        for row in result["findings"]:
            allow = ", ".join(row["allows"])
            deny = ", ".join(row["denies"]) or "none"
            print(f"{row['result'].upper()} {row['principal']} {row['action']} {row['resource']} "
                  f"(allow: {allow}; deny: {deny})")
    return int(summary["excess"] > 0 or summary["unreviewed"] > 0)


if __name__ == "__main__":
    raise SystemExit(main())
