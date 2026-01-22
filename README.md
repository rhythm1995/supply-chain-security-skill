---
name: supply-chain-security
description: >
  Frontend supply chain security toolkit for Node.js/pnpm projects. Use when users need to
  audit npm/pnpm dependencies for vulnerabilities, detect malicious or suspicious packages
  (typosquatting, hijacked packages), generate security fix recommendations and PRs, set up
  GitHub Actions security scanning pipelines, analyze postinstall scripts and package behaviors,
  or generate SBOM (Software Bill of Materials). Triggers on keywords like dependency audit,
  npm security, malicious package, supply chain, vulnerability scan, SBOM, license check.
---

# Supply Chain Security Skill

Comprehensive toolkit for frontend supply chain security auditing, malicious package detection, and CI/CD security integration.

## Quick Start

### 1. Dependency Audit

Run the audit script to analyze vulnerabilities:

```bash
python3 scripts/audit_dependencies.py /path/to/project
```

Output includes:
- Vulnerability summary by severity (critical/high/medium/low)
- Exploitability assessment
- Fix recommendations with specific version upgrades
- Breaking change warnings

### 2. Malicious Package Detection

Detect suspicious packages:

```bash
python3 scripts/detect_malicious.py /path/to/project
```

Checks for:
- Typosquatting (similar names to popular packages)
- Suspicious postinstall/preinstall scripts
- Recently transferred package ownership
- Unusual dependency patterns
- Known malicious package signatures

### 3. GitHub Actions Integration

Generate security scanning workflow:

```bash
python3 scripts/generate_gha_workflow.py --output .github/workflows/security.yml
```

## Core Workflows

### Vulnerability Assessment Workflow

1. Run `audit_dependencies.py` to get vulnerability report
2. Review critical/high findings first
3. For each vulnerability:
   - Check if upgrade path exists without breaking changes
   - If breaking changes required, assess impact
   - Generate fix PR or document manual remediation
4. For unfixable vulnerabilities, document in security exceptions

### Malicious Package Investigation Workflow

1. Run `detect_malicious.py` for automated scan
2. For flagged packages:
   - Review package source on npm/GitHub
   - Check maintainer history
   - Analyze postinstall scripts manually if needed
   - Cross-reference with security advisories
3. Decide: remove, replace, or document exception

## Reference Files

- **[references/vulnerability-db.md](references/vulnerability-db.md)**: Common vulnerability patterns and fix strategies
- **[references/malicious-patterns.md](references/malicious-patterns.md)**: Known malicious package patterns and detection heuristics
- **[references/gha-templates.md](references/gha-templates.md)**: GitHub Actions workflow templates for different scenarios

## Scripts

| Script | Purpose |
|--------|---------|
| `scripts/audit_dependencies.py` | Comprehensive pnpm audit with enriched analysis |
| `scripts/detect_malicious.py` | Typosquatting and malicious package detection |
| `scripts/generate_gha_workflow.py` | Generate GitHub Actions security workflow |
| `scripts/generate_sbom.py` | Generate CycloneDX SBOM (optional) |

## Decision Guide

**When to block deployment:**
- Any critical vulnerability with known exploit
- High vulnerability in production dependency (not devDependency)
- Detected malicious package (any confidence level)

**When to warn but allow:**
- High vulnerability in devDependency only
- Medium vulnerabilities without known exploits
- Packages with suspicious but not confirmed malicious behavior

**When to document and monitor:**
- Low vulnerabilities
- Packages with low maintenance activity
- License compliance warnings
