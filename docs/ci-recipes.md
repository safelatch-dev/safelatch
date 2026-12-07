# CI and Git hook recipes

Use SafeLatch **v0.3.2** in the examples below. Audit exits with `0` when the threshold is clear, `2` when a finding meets it, and `1` when the command cannot complete. The npm recipes may download the pinned package on first use. The scanner reads the selected inputs locally.

## GitHub Actions

### Upload SARIF for one repository

Save as `.github/workflows/safelatch-sarif.yml`. The workflow runs on pushes to `main` and uploads the audit under the `safelatch` Code Scanning category. Private repositories need GitHub Code Security enabled. The upload needs `security-events: write`. [GitHub SARIF upload requirements](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file)

```yaml
name: SafeLatch SARIF

on:
  push:
    branches: [main]

permissions: {}

jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      actions: read
      security-events: write
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: safelatch-dev/safelatch@v0.3.2
        with:
          path: .
          fail-on: high
          upload-sarif: "true"
          sarif-category: safelatch
```

### Audit multiple targets in a monorepo

Save as `.github/workflows/safelatch-monorepo.yml`. Replace the two example paths with directories that contain audit inputs. Keep the category unique and stable for each target. `fail-fast: false` lets each target produce its own result after another target fails.

```yaml
name: SafeLatch monorepo SARIF

on:
  push:
    branches: [main]

permissions: {}

jobs:
  audit:
    name: Audit ${{ matrix.category }}
    runs-on: ubuntu-latest
    permissions:
      contents: read
      actions: read
      security-events: write
    strategy:
      fail-fast: false
      matrix:
        include:
          - path: packages/desktop
            category: safelatch-desktop
          - path: packages/agent
            category: safelatch-agent
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: safelatch-dev/safelatch@v0.3.2
        with:
          path: ${{ matrix.path }}
          fail-on: high
          upload-sarif: "true"
          sarif-category: ${{ matrix.category }}
```

### Require an audit on pull requests

Save as `.github/workflows/safelatch-pr.yml`. After the first run, add `SafeLatch PR gate` to the required status checks for the target branch. The job scans the pull request checkout with read-only repository permissions and puts findings in the job summary. [GitHub protected branch requirements](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches)

```yaml
name: SafeLatch pull request audit

on:
  pull_request:

permissions:
  contents: read

jobs:
  gate:
    name: SafeLatch PR gate
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: safelatch-dev/safelatch@v0.3.2
        with:
          path: .
          fail-on: high
          upload-sarif: "false"
```

## GitLab CI and other runners

Add this job to `.gitlab-ci.yml`. Markdown appears in the job log. GitLab stores the SARIF file as a downloadable job artifact, including when SafeLatch finds a high-severity issue. [GitLab job artifacts](https://docs.gitlab.com/ci/jobs/job_artifacts/)

```yaml
safelatch-audit:
  stage: test
  image: node:22-bookworm-slim
  script:
    - npx -y safelatch@0.3.2 audit --path . --md --out-sarif safelatch.sarif --fail-on high
  artifacts:
    when: always
    paths:
      - safelatch.sarif
```

On another runner with Node.js 20 or later, run this command from the checkout and collect `safelatch.sarif` as an artifact on success or failure. Use a fresh output path for each audit. SafeLatch refuses to overwrite an existing report.

```sh
npx -y safelatch@0.3.2 audit --path . --md --out-sarif safelatch.sarif --fail-on high
```

## Local Git pre-commit hook

Put this in the repository's executable `pre-commit` hook. Git uses `.git/hooks/pre-commit` by default and `core.hooksPath` when configured. To combine it with an existing shell hook, place this check after the existing checks and omit the second shebang. The recipe uses a POSIX shell or Git Bash on Windows.

The trigger checks the index for changes to `.mcp.json`, `.claude/`, `.cursor/`, or `.agents/`. It audits a temporary copy of the index, so an unstaged fix cannot hide a finding in the staged version. The hook propagates both input errors and findings. A repository with no recognized audit inputs after a deletion returns `1` and requires inspecting the staged result.

```sh
#!/bin/sh

repo_root=$(git rev-parse --show-toplevel) || exit $?
cd "$repo_root" || exit $?

if git diff --cached --quiet --no-ext-diff -- .mcp.json .claude/ .cursor/ .agents/; then
  exit 0
else
  diff_status=$?
  [ "$diff_status" -eq 1 ] || exit "$diff_status"
fi

stage_dir=$(mktemp -d "${TMPDIR:-/tmp}/safelatch-staged.XXXXXX") || exit $?
trap 'rm -rf -- "$stage_dir"' 0
trap 'exit 1' HUP INT TERM
git checkout-index --all --prefix="$stage_dir/" || exit $?

(
  cd "$stage_dir" || exit $?
  npx -y safelatch@0.3.2 audit --path . --fail-on high
)
```
