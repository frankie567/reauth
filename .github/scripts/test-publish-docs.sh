#!/usr/bin/env bash
set -euo pipefail

publisher="$PWD/.github/scripts/publish-docs.sh"
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GITHUB_REPOSITORY=example/docs BUILD_ID=1
git init -q --bare -b gh-pages "$root/remote.git"

gh() {
    case "$1 $2" in
        "api repos/example/docs/commits/main") echo current ;;
        "api repos/example/docs/pulls/$PR")
            if [[ "$GITHUB_EVENT_NAME" == pull_request_target ]]; then
                echo "$STATE"
            else
                jq -n --arg author "${AUTHOR:-OWNER}" '{
                    state: "open", user: {type: "User"}, author_association: $author,
                    head: {sha: "current", repo: {full_name: "example/docs"}}
                }'
            fi
            ;;
        "run download")
            mkdir site
            echo "$GITHUB_RUN_ID" > site/index.html
            if [[ -n "$PR" ]]; then
                echo '<meta name="robots" content="noindex">' >> site/index.html
                echo "/pr-preview/pr-$PR/" >> site/index.html
            fi
            ;;
        *) return 1 ;;
    esac
}
export -f gh

publish() (
    export GITHUB_RUN_ID="$1" PR="$2" GITHUB_EVENT_NAME="$3" SHA="${4:-current}" STATE="${5:-closed}"
    mkdir "$root/$1"
    cd "$root/$1"
    export GITHUB_OUTPUT="$PWD/output"
    bash "$publisher" "file://$root/remote.git"
)

publish main '' workflow_run
publish first 1 workflow_run
publish second 2 workflow_run
publish update 1 workflow_run
publish stale 1 workflow_run old
[[ ! -e "$root/stale/output" ]]
AUTHOR=CONTRIBUTOR publish untrusted 3 workflow_run
[[ ! -e "$root/untrusted/output" ]]
publish rebuilt '' workflow_run
grep -qx rebuilt "$root/rebuilt/pages/index.html"
grep -qx update "$root/rebuilt/pages/pr-preview/pr-1/index.html"
publish reopened 1 pull_request_target current open
[[ ! -e "$root/reopened/output" ]]
git --git-dir="$root/remote.git" show gh-pages:pr-preview/pr-1/index.html | grep -qx update
publish closed 1 pull_request_target
[[ ! -e "$root/closed/pages/pr-preview/pr-1" ]]
grep -qx second "$root/closed/pages/pr-preview/pr-2/index.html"
grep -qx rebuilt "$root/closed/pages/index.html"
