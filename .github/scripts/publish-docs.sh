#!/usr/bin/env bash
set -euo pipefail

if [[ "$GITHUB_EVENT_NAME" == pull_request_target ]]; then
    state=$(gh api "repos/$GITHUB_REPOSITORY/pulls/$PR" --jq .state)
    [[ "$state" == closed ]] || exit 0
elif [[ -z "$PR" ]]; then
    current=$(gh api "repos/$GITHUB_REPOSITORY/commits/main" --jq .sha)
    [[ "$current" == "$SHA" ]] || exit 0
else
    pr=$(gh api "repos/$GITHUB_REPOSITORY/pulls/$PR")
    jq -e --arg sha "$SHA" --arg repo "$GITHUB_REPOSITORY" '
        .state == "open" and .head.sha == $sha and .head.repo.full_name == $repo
        and .user.type == "User"
        and (.author_association == "OWNER" or .author_association == "COLLABORATOR" or .author_association == "MEMBER")
    ' <<< "$pr" || exit 0
fi

if [[ "$GITHUB_EVENT_NAME" == workflow_run ]]; then
    gh run download "$BUILD_ID" --repo "$GITHUB_REPOSITORY" --name documentation --dir site
fi

git init -b gh-pages pages
cd pages
git remote add origin "$1"
branch=$(git ls-remote --heads origin gh-pages)
if [[ -n "$branch" ]]; then
    git fetch --depth=1 origin gh-pages
    git checkout -B gh-pages FETCH_HEAD
fi

preview="pr-preview/pr-$PR"
if [[ "$GITHUB_EVENT_NAME" == pull_request_target ]]; then
    [[ -d "$preview" ]] || exit 0
    git rm -qr -- "$preview"
elif [[ -n "$PR" ]]; then
    grep -q 'name="robots" content="noindex"' ../site/index.html
    grep -Fq "/$preview/" ../site/index.html
    mkdir -p "$preview"
    rsync -r --delete ../site/ "$preview/"
else
    rsync -r --delete --exclude=/.git --exclude=/pr-preview ../site/ ./
fi
test -s index.html
git add -A
if ! git diff --cached --quiet; then
    git config user.name "github-actions[bot]"
    git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
    git commit -qm "docs: Update ${PR:-main} (run $GITHUB_RUN_ID)"
    git push origin gh-pages
fi
echo "deploy=true" >> "$GITHUB_OUTPUT"
