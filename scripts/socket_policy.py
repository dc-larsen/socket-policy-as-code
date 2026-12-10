#!/usr/bin/env python3
"""Sync a Socket.dev org security policy with a JSON file in this repo.

Subcommands:

  validate  Check policy/security-policy.json offline: JSON shape, policy
            default, and rule actions. No token needed.

  plan      Read the live policy and show what `apply` would change. Makes
            no writes. Exits 0 whether or not there are changes; exits
            non-zero only on errors (invalid file, unknown rule names, API
            failure). Use --markdown for a pull request or job summary.

  apply     POST the file to the Socket API, read the policy back and
            verify every rule in the file is live. Skips the POST when the
            live policy already matches. Exits non-zero if the API rejects
            the update or the verification read does not match.

  pull      Read the live policy and write it to the file. Used by the
            drift workflow and to seed the file.

  diff      Compare the committed file (git HEAD) with the working copy
            and print a summary. Used by the drift workflow to describe a
            pull request. --markdown for Markdown output.

The file uses the API's write shape:

  {
    "policyDefault": "high",
    "policyRules": {
      "telemetry": {"action": "warn"}
    }
  }

GET returns securityPolicyRules and securityPolicyDefault, while POST
expects policyRules and policyDefault. This script normalizes reads into
the write shape so the file round-trips.

The POST endpoint merges: rules in the body are upserted and rules missing
from the body are left alone, so applying the file never removes a
customization made in the dashboard. The drift workflow covers that
direction by pulling the live policy and opening a pull request when it
differs from the file.

Environment:
  SOCKET_API_KEY    API token with security-policy:read and
                    security-policy:update scopes (read only for plan/pull).
  SOCKET_ORG_SLUG   Org slug, for example my-org.
  SOCKET_API_BASE   Optional, defaults to https://api.socket.dev/v0.
"""

from __future__ import annotations

import argparse
import base64
import json
import logging
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_API_BASE = "https://api.socket.dev/v0"
POLICY_FILE = Path(__file__).resolve().parent.parent / "policy" / "security-policy.json"
VALID_ACTIONS = ("defer", "error", "warn", "monitor", "ignore")
VALID_DEFAULTS = ("default", "low", "medium", "high")
RETRY_STATUSES = {429, 500, 502, 503, 504}
MAX_ATTEMPTS = 5
USER_AGENT = "socket-policy-as-code/2.0"

log = logging.getLogger("socket-policy")

Policy = dict[str, Any]


class PolicyError(Exception):
    """A problem that should fail the run with a clear message."""


# ---------------------------------------------------------------------------
# File handling and validation


def validate(policy: Any) -> list[str]:
    """Return a list of problems with a policy document (empty if valid)."""
    problems: list[str] = []
    if not isinstance(policy, dict):
        return ["the file must contain a JSON object"]
    unknown_keys = sorted(set(policy) - {"policyDefault", "policyRules"})
    if unknown_keys:
        problems.append(f"unknown top-level key(s): {', '.join(unknown_keys)}")
    default = policy.get("policyDefault")
    if default is not None and default not in VALID_DEFAULTS:
        problems.append(f"policyDefault must be one of {', '.join(VALID_DEFAULTS)}, got {default!r}")
    rules = policy.get("policyRules", {})
    if not isinstance(rules, dict):
        problems.append("policyRules must be an object of ruleName: {action}")
        return problems
    for name, rule in rules.items():
        if not isinstance(rule, dict) or set(rule) != {"action"}:
            problems.append(f"{name}: each rule must be exactly {{\"action\": ...}}")
            continue
        if rule["action"] not in VALID_ACTIONS:
            problems.append(f"{name}: action must be one of {', '.join(VALID_ACTIONS)}, got {rule['action']!r}")
    if default is None and not rules:
        problems.append("the file sets neither policyDefault nor any policyRules")
    return problems


def load_policy(path: Path | None = None) -> Policy:
    path = path or POLICY_FILE
    if not path.exists():
        raise PolicyError(f"policy file not found: {path}")
    try:
        policy = json.loads(path.read_text())
    except json.JSONDecodeError as err:
        raise PolicyError(f"{path} is not valid JSON: {err}") from err
    problems = validate(policy)
    if problems:
        raise PolicyError("invalid policy file:\n  " + "\n  ".join(problems))
    return policy


def dump_policy(policy: Policy) -> str:
    return json.dumps(policy, indent=2) + "\n"


def write_policy(policy: Policy, path: Path | None = None) -> None:
    path = path or POLICY_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dump_policy(policy))


def normalize(api_response: dict[str, Any]) -> Policy:
    """Convert the GET response shape into the file shape, with rules sorted
    by name so diffs stay stable."""
    rules = api_response.get("securityPolicyRules") or {}
    return {
        "policyDefault": api_response.get("securityPolicyDefault", "default"),
        "policyRules": {name: {"action": rules[name]["action"]} for name in sorted(rules)},
    }


# ---------------------------------------------------------------------------
# Comparison


def compare(desired: Policy, live: Policy) -> dict[str, Any]:
    """Describe how `desired` differs from `live`.

    Only rules named in `desired` count as changes, because the API merges.
    Rules customized live but missing from `desired` are reported separately
    as `live_only`: applying the file leaves them as they are.
    """
    desired_rules: dict[str, Any] = desired.get("policyRules", {})
    live_rules: dict[str, Any] = live.get("policyRules", {})
    changes = []
    for name in sorted(desired_rules):
        want = desired_rules[name].get("action")
        have = (live_rules.get(name) or {}).get("action")
        if want != have:
            changes.append({"rule": name, "from": have, "to": want})
    default_change = None
    want_default = desired.get("policyDefault")
    if want_default not in (None, "default") and want_default != live.get("policyDefault"):
        default_change = {"from": live.get("policyDefault"), "to": want_default}
    return {
        "default": default_change,
        "changes": changes,
        "live_only": sorted(set(live_rules) - set(desired_rules)),
    }


def render(
    result: dict[str, Any], markdown: bool, title: str, columns: tuple[str, str] = ("Live", "File")
) -> str:
    lines: list[str] = []
    changed = bool(result["default"] or result["changes"])
    if markdown:
        lines.append(f"### {title}")
        lines.append("")
    if not changed:
        lines.append("No changes: the live policy already matches.")
    else:
        if result["default"]:
            d = result["default"]
            lines.append(f"Policy default: `{d['from']}` -> `{d['to']}`")
            lines.append("")
        if result["changes"]:
            if markdown:
                lines.append(f"| Rule | {columns[0]} | {columns[1]} |")
                lines.append("|---|---|---|")
                for c in result["changes"]:
                    lines.append(f"| `{c['rule']}` | {c['from'] or '(not customized)'} | {c['to']} |")
            else:
                for c in result["changes"]:
                    lines.append(f"  {c['rule']}: {c['from'] or '(not customized)'} -> {c['to']}")
    if result["live_only"]:
        lines.append("")
        count = len(result["live_only"])
        note = f"{count} rule(s) are customized live but not in the file. Applying the file leaves them unchanged."
        if markdown:
            names = ", ".join(f"`{n}`" for n in result["live_only"])
            lines.append(f"<details><summary>{note}</summary>\n\n{names}\n\n</details>")
        else:
            lines.append(f"{note} {', '.join(result['live_only'])}")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# API client


class SocketClient:
    def __init__(self, token: str, org_slug: str, api_base: str = DEFAULT_API_BASE) -> None:
        self.org_slug = org_slug
        self.api_base = api_base.rstrip("/")
        encoded = base64.b64encode(f"{token}:".encode()).decode("ascii")
        self._auth = f"Basic {encoded}"

    def _url(self, custom_rules_only: bool) -> str:
        url = f"{self.api_base}/orgs/{self.org_slug}/settings/security-policy"
        return url + ("?custom_rules_only=true" if custom_rules_only else "")

    def request(self, method: str, url: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        data = json.dumps(body).encode() if body is not None else None
        for attempt in range(1, MAX_ATTEMPTS + 1):
            req = urllib.request.Request(
                url,
                data=data,
                method=method,
                headers={
                    "Authorization": self._auth,
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "User-Agent": USER_AGENT,
                },
            )
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    return json.load(resp)
            except urllib.error.HTTPError as err:
                detail = err.read().decode(errors="replace")[:2000]
                if err.code in RETRY_STATUSES and attempt < MAX_ATTEMPTS:
                    wait = _retry_after(err.headers.get("Retry-After"), attempt)
                    log.warning("%s %s returned HTTP %d, retrying in %ss", method, url, err.code, wait)
                    time.sleep(wait)
                    continue
                raise PolicyError(_explain_http_error(method, url, err.code, detail)) from None
            except (urllib.error.URLError, TimeoutError) as err:
                if attempt < MAX_ATTEMPTS:
                    wait = _retry_after(None, attempt)
                    log.warning("%s %s failed (%s), retrying in %ss", method, url, err, wait)
                    time.sleep(wait)
                    continue
                raise PolicyError(f"{method} {url} failed: {err}") from None
        raise PolicyError(f"{method} {url} failed after {MAX_ATTEMPTS} attempts")

    def get_custom(self) -> Policy:
        return normalize(self.request("GET", self._url(custom_rules_only=True)))

    def known_rule_names(self) -> set[str]:
        resolved = self.request("GET", self._url(custom_rules_only=False))
        return set(resolved.get("securityPolicyRules") or {})

    def post(self, body: Policy) -> None:
        self.request("POST", self._url(custom_rules_only=True), body)


def _retry_after(header: str | None, attempt: int) -> int:
    if header and header.strip().isdigit():
        return min(int(header.strip()), 120)
    return min(2**attempt, 30)


def _explain_http_error(method: str, url: str, status: int, detail: str) -> str:
    message = f"{method} {url} returned HTTP {status}: {detail}"
    if status == 401:
        message += "\nCheck that SOCKET_API_KEY is a valid API token."
    elif status == 403:
        message += (
            "\nThe token is missing a scope. It needs security-policy:read, plus"
            " security-policy:update for apply."
        )
    elif status == 404:
        message += "\nCheck SOCKET_ORG_SLUG and that the token belongs to that org."
    elif status == 409:
        message += (
            "\nThis org's security policy can't be written through this endpoint."
            " Orgs that have moved to Policies manage rules there instead."
        )
    return message


# ---------------------------------------------------------------------------
# Commands


def client_from_env() -> SocketClient:
    token = os.environ.get("SOCKET_API_KEY", "").strip()
    org = os.environ.get("SOCKET_ORG_SLUG", "").strip()
    missing = [n for n, v in (("SOCKET_API_KEY", token), ("SOCKET_ORG_SLUG", org)) if not v]
    if missing:
        raise PolicyError(f"missing environment variable(s): {', '.join(missing)}")
    return SocketClient(token, org, os.environ.get("SOCKET_API_BASE", DEFAULT_API_BASE))


def check_rule_names(client: SocketClient, desired: Policy) -> None:
    known = client.known_rule_names()
    if not known:
        log.warning("could not read the rule catalog; skipping the rule-name check")
        return
    unknown = sorted(set(desired.get("policyRules", {})) - known)
    if unknown:
        raise PolicyError(f"unknown rule name(s): {', '.join(unknown)}")


def write_summary(text: str) -> None:
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as fh:
            fh.write(text + "\n")


def cmd_validate(_: argparse.Namespace) -> int:
    policy = load_policy()
    log.info("policy file is valid (%d rule(s))", len(policy.get("policyRules", {})))
    return 0


def cmd_plan(args: argparse.Namespace) -> int:
    desired = load_policy()
    client = client_from_env()
    check_rule_names(client, desired)
    result = compare(desired, client.get_custom())
    text = render(result, args.markdown, f"Socket policy plan for `{client.org_slug}`")
    print(text, end="")
    if args.markdown:
        write_summary(text)
    return 0


def cmd_apply(_: argparse.Namespace) -> int:
    desired = load_policy()
    client = client_from_env()
    check_rule_names(client, desired)
    before = compare(desired, client.get_custom())
    if not (before["default"] or before["changes"]):
        log.info("live policy already matches the file; nothing to apply")
        write_summary(render(before, True, f"Socket policy apply for `{client.org_slug}`"))
        return 0

    print(render(before, False, ""), end="")
    body: Policy = {}
    if desired.get("policyDefault") is not None:
        body["policyDefault"] = desired["policyDefault"]
    if desired.get("policyRules"):
        body["policyRules"] = desired["policyRules"]
    log.info("applying %d rule(s) to org %s", len(desired.get("policyRules", {})), client.org_slug)
    client.post(body)

    after = compare(desired, client.get_custom())
    if after["default"] or after["changes"]:
        for c in after["changes"]:
            log.error("verify failed: %s wanted %s, live %s", c["rule"], c["to"], c["from"])
        if after["default"]:
            log.error("verify failed: policyDefault wanted %s, live %s", after["default"]["to"], after["default"]["from"])
        return 1
    if after["live_only"]:
        log.warning(
            "%d rule(s) are customized live but not in the file (the API merges, so apply leaves them): %s",
            len(after["live_only"]),
            ", ".join(after["live_only"]),
        )
    write_summary(render(before, True, f"Socket policy applied to `{client.org_slug}`"))
    log.info("applied and verified")
    return 0


def cmd_pull(_: argparse.Namespace) -> int:
    client = client_from_env()
    live = client.get_custom()
    problems = validate(live)
    if problems:
        raise PolicyError("live policy could not be written as a valid file:\n  " + "\n  ".join(problems))
    write_policy(live)
    log.info("wrote %s (%d rule(s), policyDefault=%s)", POLICY_FILE, len(live["policyRules"]), live["policyDefault"])
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    rel = POLICY_FILE.relative_to(POLICY_FILE.parent.parent).as_posix()
    try:
        committed_text = subprocess.run(
            ["git", "show", f"HEAD:{rel}"],
            cwd=POLICY_FILE.parent.parent,
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        committed: Policy = json.loads(committed_text)
    except (subprocess.CalledProcessError, json.JSONDecodeError):
        committed = {"policyRules": {}}
    working = load_policy()
    # Direction: the working copy holds the live policy; describe what merging
    # it would change relative to the committed file.
    result = compare(working, committed)
    result["live_only"] = []
    removed = sorted(set(committed.get("policyRules", {})) - set(working.get("policyRules", {})))
    text = render(result, args.markdown, "Dashboard changes not yet in the repo", ("Repo", "Dashboard"))
    if removed:
        names = ", ".join(f"`{n}`" if args.markdown else n for n in removed)
        text += f"\nNo longer customized live (back to the policy default): {names}\n"
    print(text, end="")
    return 0


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    parser = argparse.ArgumentParser(description="Sync a Socket org security policy with this repo.")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("validate", help="check the policy file offline").set_defaults(func=cmd_validate)
    for name, func, help_text in (
        ("plan", cmd_plan, "show what apply would change (read only)"),
        ("diff", cmd_diff, "compare the committed file with the working copy"),
    ):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--markdown", action="store_true", help="Markdown output")
        p.set_defaults(func=func)
    sub.add_parser("apply", help="apply the file and verify").set_defaults(func=cmd_apply)
    sub.add_parser("pull", help="write the live policy to the file").set_defaults(func=cmd_pull)
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except PolicyError as err:
        log.error("%s", err)
        return 1


if __name__ == "__main__":
    sys.exit(main())
