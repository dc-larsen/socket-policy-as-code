# socket-policy-as-code

Manage a [Socket.dev](https://socket.dev) org security policy from a git repo. The policy lives in `policy/security-policy.json`, every change goes through a pull request, and three GitHub Actions workflows keep the repo and the Socket dashboard in sync in both directions.

| Workflow | When it runs | What it does |
|---|---|---|
| **Check policy** (`check.yml`) | Every pull request | Runs the unit tests, validates the policy file, and posts a read-only plan of what merging would change to the job summary. |
| **Apply policy** (`apply.yml`) | A change to the policy file lands on `main` | Validates the file, POSTs it to the Socket API, reads the policy back and fails the job if anything didn't apply. Skips the POST when the live policy already matches. |
| **Detect policy drift** (`drift.yml`) | Daily at 06:17 UTC, or by hand | Pulls the live policy. If someone changed it in the dashboard, it keeps **one** pull request (branch `socket-policy-drift`) open with the change, refreshes that same PR on later runs, and closes it when the dashboard and the file agree again. |

Every policy change is a reviewed commit, and edits made in the dashboard show up as a pull request instead of silent divergence.

## Setup

1. Create a Socket API token (Dashboard, Settings, API Tokens) with the `security-policy:read` and `security-policy:update` scopes. Use a dedicated token for this repo.
2. In the GitHub repo, add it as an Actions secret named `SOCKET_API_KEY`.
3. Add an Actions variable named `SOCKET_ORG_SLUG` with your org slug.
4. In Settings, Actions, General, enable **Allow GitHub Actions to create and approve pull requests** so the drift job can open its PR.
5. Optional but recommended: protect `main` and require the **Check policy** status check.
6. Seed the file from your current live policy and commit it:

   ```bash
   cp .env.example .env   # fill in, then:
   set -a; . ./.env; set +a
   python3 scripts/socket_policy.py pull
   git add policy/security-policy.json && git commit -m "Seed policy from live org"
   ```

Python 3.10 or later, standard library only. Nothing to install.

## Making a change

Edit `policy/security-policy.json` on a branch and open a pull request. The Check policy job shows exactly which rules would change. Merge it and the Apply job pushes it to Socket.

Rule names match the dashboard's security policy page. Each rule takes one action: `defer`, `error` (block), `warn`, `monitor`, or `ignore`. `policyDefault` is one of `low`, `medium`, `high`, or `default`.

```json
{
  "policyDefault": "high",
  "policyRules": {
    "recentlyPublished": { "action": "error" },
    "telemetry": { "action": "warn" }
  }
}
```

## Commands

```bash
python3 scripts/socket_policy.py validate          # offline check of the file, no token needed
python3 scripts/socket_policy.py plan [--markdown] # what apply would change (read only)
python3 scripts/socket_policy.py apply             # apply and verify
python3 scripts/socket_policy.py pull              # write the live policy to the file
python3 scripts/socket_policy.py diff [--markdown] # committed file vs working copy
python3 -m unittest discover -s tests              # offline unit tests
```

`plan` and `apply` also reject rule names the org's rule catalog doesn't know, so a typo fails before anything is written.

## How the drift pull request behaves

- One branch, `socket-policy-drift`, one open PR at most. Each run force-pushes the branch with the current live policy and refreshes the PR description.
- The commit is pinned to the base commit's date, so the same drift produces the same commit. On days nothing changed, the push is a no-op and the PR isn't touched.
- When the dashboard and the file agree again, the next run cleans up: if someone reverted the dashboard change, it closes the open PR and deletes the branch; if you merged or closed the PR yourself, it deletes the leftover branch.
- Merge the PR to accept the dashboard change. To keep the repo version instead, close the PR and push the intended values to the file; the Apply job re-asserts them.
- GitHub holds workflow runs on PRs opened by the workflow's built-in token until someone approves them. To see the Check policy plan on a drift PR, click **Approve workflows to run** on the PR. If you merge without approving, the held run is marked failed ("required approval but was not approved before it expired"). That is expected and doesn't affect the Apply job.

## API notes

- **Read and write shapes differ.** `GET /v0/orgs/{org}/settings/security-policy` returns `securityPolicyRules` / `securityPolicyDefault`; `POST` to the same path expects `policyRules` / `policyDefault`. The script converts reads into the write shape so the file round-trips.
- **POST merges.** Rules in the body are upserted; rules missing from the body stay as they are. To undo a customization, set the rule back to its intended action in the file. `POST {"resetPolicyRules": true}` (sent without `policyRules`) clears every customization.
- **`custom_rules_only=true`** returns the rules the org has stored as customizations, which is what the file mirrors. If the org has customized most of the catalog, the file will list most of the catalog too.
- **Orgs that have moved to Policies** manage rules there, and this endpoint rejects writes with HTTP 409. The script reports that clearly.
- Auth is HTTP Basic with the token as username and an empty password: `curl -u "$SOCKET_API_KEY:" ...`
- Docs: [Get security policy](https://docs.socket.dev/reference/getorgsecuritypolicy), [Update security policy](https://docs.socket.dev/reference/updateorgsecuritypolicy).

## GitHub notes

- In a public repository, GitHub disables scheduled workflows after 60 days with no repository activity. If the drift job stops running, re-enable it from the Actions tab.
- All actions are pinned to a commit SHA.
- Apply and drift share a concurrency group, so they never run at the same time.

## Extending the pattern to triage rules

Alert triage rules (allowlist and blocklist entries) have the same kind of API and the same pattern applies:

- `GET /v0/orgs/{org}/triage/alerts` lists entries (scope `triage:alerts-list`).
- `POST /v0/orgs/{org}/triage/alerts` upserts a batch (scope `triage:alerts-update`): `{"alertTriage": [{"packageType": "npm", "packageNamespace": null, "packageName": "left-pad", "packageVersion": null, "alertType": "recentlyPublished", "alertKey": null, "cveOrGhsaId": null, "cvssScoreCmp": null, "state": "ignore", "note": "why"}]}`. Every filter field must be present (`null` or `"*"` for wildcards), and entries without a specific `alertKey` need `?force=true`.
- `DELETE /v0/orgs/{org}/triage/alerts/{uuid}` removes an entry.
- Docs: [Update alert triage](https://docs.socket.dev/reference/updateorgalerttriage).

Triage entries are keyed by a server-generated UUID, so a sync script for `policy/triage-alerts.json` diffs on the filter fields and issues DELETEs for entries that leave the file. Like the security policy endpoint, triage writes are rejected once an org has moved to Policies.
