#!/usr/bin/env bash
# Read-only tidy report for a repo. Changes nothing.
# Usage: tidy.sh owner/repo [days=3]
set -euo pipefail
PY=$(command -v python3 || command -v python)
REPO="${1:?usage: tidy.sh owner/repo [days]}"; DAYS="${2:-3}"
HERE="$(cd "$(dirname "$0")" && pwd)"
# Branches that are never leftovers (release-log is the signed release log wallets read).
KEEP=$("$PY" -c "import json,sys;print(chr(10).join(set(json.load(open(sys.argv[1])).get('keep_branches',[]))|{'main'}))" "$HERE/thresholds.json" | tr -d '\r')
CUTOFF=$("$PY" -c "import datetime as d,sys;print((d.datetime.now(d.timezone.utc)-d.timedelta(days=int(sys.argv[1]))).strftime('%Y-%m-%dT%H:%M:%SZ'))" "$DAYS")

echo "== Open PRs older than $DAYS days"
gh pr list -R "$REPO" --state open --limit 200 --json number,title,createdAt,headRefName,isDraft \
  --jq ".[] | select(.createdAt < \"$CUTOFF\") | \"#\(.number) \(.title)  [\(.headRefName)]\(if .isDraft then \" draft\" else \"\" end)\""

echo "== Branches with no open PR"
OPEN=$(gh pr list -R "$REPO" --state open --limit 200 --json headRefName --jq '.[].headRefName')
gh api --paginate "repos/$REPO/branches?per_page=100" --jq '.[].name' | while read -r b; do
  grep -qxF "$b" <<<"$KEEP" && continue
  grep -qxF "$b" <<<"$OPEN" || echo "$b"
done

echo "== Badly named branches (not type/issue-words)"
gh api --paginate "repos/$REPO/branches?per_page=100" --jq '.[].name' | grep -vxF "$KEEP" \
  | grep -Ev '^(main|(feat|fix|docs|test|ci|chore|refactor)/[0-9]+-[a-z0-9-]+|release/.+)$' || true

echo "== Open issues with no labels"
gh issue list -R "$REPO" --state open --limit 200 --json number,title,labels --jq '.[] | select(.labels|length==0) | "#\(.number) \(.title)"'

echo "== Open PRs with no linked issue"
gh pr list -R "$REPO" --state open --limit 200 --json number,title,closingIssuesReferences \
  --jq '.[] | select(.closingIssuesReferences|length==0) | "#\(.number) \(.title)"'
