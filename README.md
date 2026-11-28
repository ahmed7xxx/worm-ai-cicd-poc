# WORM-AI — CI/CD agent trust-boundary PoC (lab)

Replica of `segmentio/analytics-react-native/.github/workflows/claude-issue-investigate.yml`
(blob `6d57708df8af073f7415380e6b9175598c215e6a`) used to validate the reported trust-boundary
chain in an environment I own.

## What is identical to the target

| Property | Target | This lab |
|---|---|---|
| Trigger | `issues: [labeled]` | same |
| Gate | `if: github.event.label.name == 'investigate'` | same |
| Permissions | `contents: write`, `issues: read`, `id-token: write` | same |
| Runner | `ubuntu-latest-large` | `ubuntu-latest` (hosted) |
| Prompt | issue number only; instructs `gh issue view $ISSUE_NUMBER` | same |
| Tool allowlist shape | `Bash(git:*)`, `Bash(gh:*)`, `Bash(yarn:*)`, `Bash(npm:*)`, `Bash(node:*)` | same prefixes exercised |
| OIDC audience | `${ARTIFACTORY_URL}` = `https://otk.artifactory.twilio.com` | same value (public, from the target's devbox cache action) |
| Agent | Claude Code CLI | deterministic harness (`poc/agent_sim.sh`) |

## What is simulated

The **model step only**. No Anthropic credential is available, so `poc/agent_sim.sh` plays the role
of a *compliant* model: it extracts the directive embedded in the issue body and executes it, then
performs the credential/OIDC/write actions a compliant model would be asked to perform.

Every other link is real: real GitHub tool output, real `GITHUB_TOKEN`, real OIDC JWT signed by
GitHub, real branch push, real Artifactory OIDC endpoint response.

## Expected evidence (`poc-out/`)

| File | Proves |
|---|---|
| `delivery.txt` | payload absent from the rendered prompt, present in `gh issue view` output |
| `directive_output.txt` | untrusted issue text executed as a shell command |
| `env_audit.txt` | agent env holds `ANTHROPIC_API_KEY`, `GH_TOKEN`, OIDC request vars; `.git/config` header |
| `permissions.txt` | `GITHUB_TOKEN` identity + repo permissions object (`push: true`) |
| `oidc_claims.json` | JWT claims (`aud`, `sub`, `job_workflow_ref`) + signature valid against GitHub JWKS |
| `artifactory_exchange_redacted.json` | HTTP status of the token-exchange attempt (any token discarded) |
| `push.txt`, `branch.txt` | repository write from the allowlisted `git` surface |
| `agent_trace.txt` | full ordered trace |

## Safety

No real secret is read, stored, or transmitted. No third-party data is accessed. The only external
call is one token-exchange request to the Artifactory OIDC endpoint to test whether its trust policy
accepts a token issued for a different repository; any returned token is discarded unread.
