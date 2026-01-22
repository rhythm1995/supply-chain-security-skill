# GitHub Actions Security Templates

Ready-to-use workflow configurations for different scenarios.

## Basic Security Scan (Recommended Starting Point)

```yaml
name: Security Scan

on:
  pull_request:
  push:
    branches: [main]

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: pnpm/action-setup@v2
        with:
          version: 8
      - uses: actions/setup-node@v4
        with:
          node-version: '20'
          cache: 'pnpm'
      - run: pnpm install --frozen-lockfile
      - run: pnpm audit --audit-level=high
```

## Strict Security (Block on Any Vulnerability)

```yaml
name: Strict Security

on:
  pull_request:
  push:
    branches: [main, develop]

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      
      - uses: pnpm/action-setup@v2
        with:
          version: 8
          
      - uses: actions/setup-node@v4
        with:
          node-version: '20'
          cache: 'pnpm'
          
      - name: Install dependencies
        run: pnpm install --frozen-lockfile
        
      - name: Security audit
        run: |
          # Fail on any vulnerability
          pnpm audit --audit-level=low
          
      - name: Check for known vulnerabilities
        uses: aquasecurity/trivy-action@master
        with:
          scan-type: 'fs'
          severity: 'LOW,MEDIUM,HIGH,CRITICAL'
          exit-code: '1'
```

## Scheduled Daily Scan with Notifications

```yaml
name: Daily Security Scan

on:
  schedule:
    - cron: '0 8 * * *'  # 8 AM UTC daily
  workflow_dispatch:

jobs:
  daily-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      
      - uses: pnpm/action-setup@v2
        with:
          version: 8
          
      - uses: actions/setup-node@v4
        with:
          node-version: '20'
          cache: 'pnpm'
          
      - run: pnpm install --frozen-lockfile
      
      - name: Run audit
        id: audit
        continue-on-error: true
        run: |
          pnpm audit --json > audit.json 2>&1 || true
          
          # Extract counts
          CRITICAL=$(jq '[.advisories | to_entries[] | select(.value.severity == "critical")] | length' audit.json 2>/dev/null || echo "0")
          HIGH=$(jq '[.advisories | to_entries[] | select(.value.severity == "high")] | length' audit.json 2>/dev/null || echo "0")
          
          echo "critical=$CRITICAL" >> $GITHUB_OUTPUT
          echo "high=$HIGH" >> $GITHUB_OUTPUT
          
      - name: Create issue if vulnerabilities found
        if: steps.audit.outputs.critical > 0 || steps.audit.outputs.high > 0
        uses: actions/github-script@v7
        with:
          script: |
            const critical = ${{ steps.audit.outputs.critical }};
            const high = ${{ steps.audit.outputs.high }};
            
            await github.rest.issues.create({
              owner: context.repo.owner,
              repo: context.repo.repo,
              title: `🚨 Security Alert: ${critical} critical, ${high} high vulnerabilities`,
              body: `Daily security scan found vulnerabilities that need attention.\n\n- Critical: ${critical}\n- High: ${high}\n\nRun \`pnpm audit\` locally for details.`,
              labels: ['security', 'automated']
            });
```

## PR Comment with Audit Results

```yaml
name: PR Security Check

on:
  pull_request:

jobs:
  security-check:
    runs-on: ubuntu-latest
    permissions:
      pull-requests: write
      
    steps:
      - uses: actions/checkout@v4
      
      - uses: pnpm/action-setup@v2
        with:
          version: 8
          
      - uses: actions/setup-node@v4
        with:
          node-version: '20'
          cache: 'pnpm'
          
      - run: pnpm install --frozen-lockfile
      
      - name: Run audit
        id: audit
        run: |
          pnpm audit --json > audit.json 2>&1 || true
          
          # Generate summary
          echo "## Security Audit Results" > audit-summary.md
          echo "" >> audit-summary.md
          
          if [ -s audit.json ]; then
            CRITICAL=$(jq '[.advisories // {} | to_entries[] | select(.value.severity == "critical")] | length' audit.json 2>/dev/null || echo "0")
            HIGH=$(jq '[.advisories // {} | to_entries[] | select(.value.severity == "high")] | length' audit.json 2>/dev/null || echo "0")
            MODERATE=$(jq '[.advisories // {} | to_entries[] | select(.value.severity == "moderate")] | length' audit.json 2>/dev/null || echo "0")
            
            echo "| Severity | Count |" >> audit-summary.md
            echo "|----------|-------|" >> audit-summary.md
            echo "| 🔴 Critical | $CRITICAL |" >> audit-summary.md
            echo "| 🟠 High | $HIGH |" >> audit-summary.md
            echo "| 🟡 Moderate | $MODERATE |" >> audit-summary.md
            
            if [ "$CRITICAL" -gt "0" ] || [ "$HIGH" -gt "0" ]; then
              echo "" >> audit-summary.md
              echo "⚠️ **Action required**: Please address critical/high vulnerabilities before merging." >> audit-summary.md
            else
              echo "" >> audit-summary.md
              echo "✅ No critical or high vulnerabilities found." >> audit-summary.md
            fi
          else
            echo "✅ No vulnerabilities found." >> audit-summary.md
          fi
          
      - name: Comment on PR
        uses: actions/github-script@v7
        with:
          script: |
            const fs = require('fs');
            const summary = fs.readFileSync('audit-summary.md', 'utf8');
            
            await github.rest.issues.createComment({
              owner: context.repo.owner,
              repo: context.repo.repo,
              issue_number: context.issue.number,
              body: summary
            });
```

## Dependency Update with Auto-fix

```yaml
name: Dependency Security Update

on:
  schedule:
    - cron: '0 6 * * 1'  # Monday 6 AM UTC
  workflow_dispatch:

jobs:
  update-deps:
    runs-on: ubuntu-latest
    permissions:
      contents: write
      pull-requests: write
      
    steps:
      - uses: actions/checkout@v4
      
      - uses: pnpm/action-setup@v2
        with:
          version: 8
          
      - uses: actions/setup-node@v4
        with:
          node-version: '20'
          cache: 'pnpm'
          
      - run: pnpm install
      
      - name: Run audit fix
        run: |
          pnpm audit --fix || true
          pnpm install
          
      - name: Check for changes
        id: changes
        run: |
          if [ -n "$(git status --porcelain)" ]; then
            echo "has_changes=true" >> $GITHUB_OUTPUT
          fi
          
      - name: Create PR
        if: steps.changes.outputs.has_changes == 'true'
        uses: peter-evans/create-pull-request@v5
        with:
          token: ${{ secrets.GITHUB_TOKEN }}
          commit-message: 'chore(security): fix vulnerabilities'
          title: '🔒 Security: Automated vulnerability fixes'
          body: |
            This PR was automatically created to fix security vulnerabilities.
            
            Please review the changes and ensure tests pass before merging.
          branch: security/auto-fix
          labels: security,automated
```

## Monorepo Security Scan

```yaml
name: Monorepo Security

on:
  pull_request:
  push:
    branches: [main]

jobs:
  detect-changes:
    runs-on: ubuntu-latest
    outputs:
      packages: ${{ steps.changes.outputs.packages }}
    steps:
      - uses: actions/checkout@v4
      - id: changes
        uses: dorny/paths-filter@v2
        with:
          list-files: json
          filters: |
            packages:
              - 'packages/*/package.json'
              - 'packages/*/pnpm-lock.yaml'
              
  audit:
    needs: detect-changes
    if: needs.detect-changes.outputs.packages == 'true'
    runs-on: ubuntu-latest
    strategy:
      matrix:
        package: [web, api, shared]  # List your packages
        
    steps:
      - uses: actions/checkout@v4
      
      - uses: pnpm/action-setup@v2
        with:
          version: 8
          
      - uses: actions/setup-node@v4
        with:
          node-version: '20'
          cache: 'pnpm'
          
      - run: pnpm install --frozen-lockfile
      
      - name: Audit package
        working-directory: packages/${{ matrix.package }}
        run: pnpm audit --audit-level=high
```

## Integration with External Tools

### Socket.dev Integration
```yaml
- name: Socket Security Check
  uses: socket-security/socket-action@v1
  with:
    github-token: ${{ secrets.GITHUB_TOKEN }}
```

### Snyk Integration
```yaml
- name: Snyk Security Scan
  uses: snyk/actions/node@master
  env:
    SNYK_TOKEN: ${{ secrets.SNYK_TOKEN }}
  with:
    args: --severity-threshold=high
```

### Dependabot Alternative (Renovate)
```yaml
# renovate.json
{
  "extends": ["config:base", ":semanticCommitTypeAll(chore)"],
  "vulnerabilityAlerts": {
    "enabled": true,
    "labels": ["security"]
  },
  "packageRules": [
    {
      "matchUpdateTypes": ["patch", "minor"],
      "groupName": "non-major dependencies",
      "automerge": true
    }
  ]
}
```
