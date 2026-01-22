#!/usr/bin/env python3
"""
Supply Chain Security - Malicious Package Detection
Detect typosquatting, suspicious scripts, and potentially malicious packages
"""

import json
import subprocess
import sys
import os
import re
from pathlib import Path
from datetime import datetime
from typing import Optional, List, Dict, Set
from difflib import SequenceMatcher
import argparse


class MaliciousPackageDetector:
    """Detect potentially malicious packages in project dependencies"""
    
    # Popular packages that are common typosquatting targets
    POPULAR_PACKAGES = {
        # React ecosystem
        'react', 'react-dom', 'react-router', 'react-router-dom', 'redux',
        'react-redux', 'next', 'nextjs', 'gatsby', 'create-react-app',
        # Vue ecosystem
        'vue', 'vuex', 'vue-router', 'nuxt', 'vite',
        # Angular
        'angular', '@angular/core', '@angular/cli',
        # Build tools
        'webpack', 'babel', 'eslint', 'prettier', 'rollup', 'esbuild',
        'typescript', 'ts-node', 'tslib',
        # Utilities
        'lodash', 'underscore', 'moment', 'dayjs', 'axios', 'request',
        'express', 'fastify', 'koa', 'nest', 'nestjs',
        # Testing
        'jest', 'mocha', 'chai', 'cypress', 'playwright', 'vitest',
        # Node.js
        'node', 'npm', 'yarn', 'pnpm', 'npx',
        # Security sensitive
        'jsonwebtoken', 'bcrypt', 'crypto', 'crypto-js', 'uuid',
        # Common utilities
        'chalk', 'commander', 'yargs', 'inquirer', 'ora', 'colors',
        'dotenv', 'cross-env', 'nodemon', 'concurrently',
        # Database
        'mongoose', 'sequelize', 'prisma', 'typeorm', 'knex',
        'mysql', 'mysql2', 'pg', 'postgres', 'mongodb', 'redis',
    }
    
    # Known malicious package name patterns
    MALICIOUS_PATTERNS = [
        r'.*-debug$',           # package-name-debug
        r'.*-log$',             # package-name-log
        r'.*-logger$',          # package-name-logger
        r'^@[^/]+/[^/]+-\d+$',  # Scoped packages ending in numbers
        r'.*eval.*',            # Contains 'eval'
        r'.*exec.*',            # Contains 'exec' 
        r'.*shell.*',           # Contains 'shell'
        r'.*hack.*',            # Contains 'hack'
        r'.*exploit.*',         # Contains 'exploit'
    ]
    
    # Suspicious lifecycle scripts
    SUSPICIOUS_SCRIPTS = [
        'preinstall',
        'postinstall', 
        'preuninstall',
        'postuninstall',
    ]
    
    # Dangerous script patterns
    DANGEROUS_SCRIPT_PATTERNS = [
        r'curl\s+.*\|\s*(sh|bash)',        # Curl pipe to shell
        r'wget\s+.*\|\s*(sh|bash)',        # Wget pipe to shell
        r'eval\s*\(',                       # eval() calls
        r'child_process',                   # Child process usage
        r'exec\s*\(',                       # exec() calls
        r'spawn\s*\(',                      # spawn() calls
        r'Function\s*\(',                   # Function constructor
        r'require\s*\(\s*[\'"]child',       # require('child_process')
        r'process\.env\.(AWS|GITHUB|NPM|TOKEN|KEY|SECRET|PASSWORD|CREDENTIAL)',  # Credential access
        r'https?://[^\s]+\.(ru|cn|tk|ml|ga|cf)/',  # Suspicious TLDs
        r'base64',                          # Base64 encoding (often used to hide malicious code)
        r'\\x[0-9a-fA-F]{2}',              # Hex encoded strings
        r'fromCharCode',                    # Character code obfuscation
        r'atob\s*\(',                       # Base64 decode
    ]
    
    def __init__(self, project_path: str):
        self.project_path = Path(project_path)
        self.findings: List[Dict] = []
        self.package_json = self._load_package_json()
        self.all_dependencies = self._get_all_dependencies()
        
    def _load_package_json(self) -> dict:
        """Load package.json from project"""
        pkg_path = self.project_path / 'package.json'
        if not pkg_path.exists():
            print(f"Warning: No package.json found at {self.project_path}")
            return {}
        
        with open(pkg_path) as f:
            return json.load(f)
    
    def _get_all_dependencies(self) -> Dict[str, str]:
        """Get all dependencies from package.json"""
        deps = {}
        deps.update(self.package_json.get('dependencies', {}))
        deps.update(self.package_json.get('devDependencies', {}))
        deps.update(self.package_json.get('optionalDependencies', {}))
        deps.update(self.package_json.get('peerDependencies', {}))
        return deps
    
    def _similarity_score(self, a: str, b: str) -> float:
        """Calculate string similarity score (0-1)"""
        return SequenceMatcher(None, a.lower(), b.lower()).ratio()
    
    def _levenshtein_distance(self, s1: str, s2: str) -> int:
        """Calculate Levenshtein distance between two strings"""
        if len(s1) < len(s2):
            return self._levenshtein_distance(s2, s1)
        if len(s2) == 0:
            return len(s1)
        
        prev_row = range(len(s2) + 1)
        for i, c1 in enumerate(s1):
            curr_row = [i + 1]
            for j, c2 in enumerate(s2):
                insertions = prev_row[j + 1] + 1
                deletions = curr_row[j] + 1
                substitutions = prev_row[j] + (c1 != c2)
                curr_row.append(min(insertions, deletions, substitutions))
            prev_row = curr_row
        
        return prev_row[-1]
    
    def detect_typosquatting(self) -> List[Dict]:
        """Detect packages that look like typosquatting attempts"""
        findings = []
        
        for dep_name in self.all_dependencies:
            # Remove scope for comparison
            clean_name = dep_name.split('/')[-1] if '/' in dep_name else dep_name
            
            for popular in self.POPULAR_PACKAGES:
                popular_clean = popular.split('/')[-1] if '/' in popular else popular
                
                # Skip if exact match
                if clean_name.lower() == popular_clean.lower():
                    continue
                
                # Check Levenshtein distance (1-2 edits is suspicious)
                distance = self._levenshtein_distance(clean_name.lower(), popular_clean.lower())
                
                if 0 < distance <= 2:
                    similarity = self._similarity_score(clean_name, popular_clean)
                    findings.append({
                        'type': 'typosquatting',
                        'severity': 'high' if distance == 1 else 'medium',
                        'package': dep_name,
                        'similar_to': popular,
                        'edit_distance': distance,
                        'similarity': round(similarity, 2),
                        'message': f"Package '{dep_name}' is similar to popular package '{popular}' (edit distance: {distance})"
                    })
        
        return findings
    
    def detect_malicious_patterns(self) -> List[Dict]:
        """Detect packages matching known malicious naming patterns"""
        findings = []
        
        for dep_name in self.all_dependencies:
            for pattern in self.MALICIOUS_PATTERNS:
                if re.match(pattern, dep_name, re.IGNORECASE):
                    findings.append({
                        'type': 'suspicious_name',
                        'severity': 'medium',
                        'package': dep_name,
                        'pattern': pattern,
                        'message': f"Package '{dep_name}' matches suspicious naming pattern"
                    })
                    break
        
        return findings
    
    def analyze_scripts(self) -> List[Dict]:
        """Analyze package.json scripts for suspicious patterns"""
        findings = []
        scripts = self.package_json.get('scripts', {})
        
        # Check main package.json scripts
        for script_name, script_cmd in scripts.items():
            if script_name in self.SUSPICIOUS_SCRIPTS:
                findings.append({
                    'type': 'lifecycle_script',
                    'severity': 'low',
                    'package': 'project',
                    'script_name': script_name,
                    'script_content': script_cmd[:200],
                    'message': f"Project has lifecycle script '{script_name}' that runs automatically"
                })
            
            # Check for dangerous patterns in any script
            for pattern in self.DANGEROUS_SCRIPT_PATTERNS:
                if re.search(pattern, script_cmd, re.IGNORECASE):
                    findings.append({
                        'type': 'dangerous_script',
                        'severity': 'high',
                        'package': 'project',
                        'script_name': script_name,
                        'pattern': pattern,
                        'script_content': script_cmd[:200],
                        'message': f"Dangerous pattern detected in script '{script_name}'"
                    })
        
        return findings
    
    def analyze_node_modules(self) -> List[Dict]:
        """Analyze installed packages for suspicious scripts"""
        findings = []
        node_modules = self.project_path / 'node_modules'
        
        if not node_modules.exists():
            return findings
        
        # Only check direct dependencies to avoid overwhelming output
        for dep_name in self.all_dependencies:
            if dep_name.startswith('@'):
                # Scoped package
                parts = dep_name[1:].split('/')
                pkg_path = node_modules / f"@{parts[0]}" / parts[1] / 'package.json'
            else:
                pkg_path = node_modules / dep_name / 'package.json'
            
            if not pkg_path.exists():
                continue
            
            try:
                with open(pkg_path) as f:
                    pkg_data = json.load(f)
            except:
                continue
            
            scripts = pkg_data.get('scripts', {})
            
            # Check lifecycle scripts
            for script_name in self.SUSPICIOUS_SCRIPTS:
                if script_name in scripts:
                    script_content = scripts[script_name]
                    
                    # Check for dangerous patterns
                    for pattern in self.DANGEROUS_SCRIPT_PATTERNS:
                        if re.search(pattern, script_content, re.IGNORECASE):
                            findings.append({
                                'type': 'dangerous_dependency_script',
                                'severity': 'critical',
                                'package': dep_name,
                                'script_name': script_name,
                                'pattern': pattern,
                                'script_content': script_content[:300],
                                'message': f"Dangerous pattern in {dep_name}'s {script_name} script"
                            })
                            break
                    else:
                        # Lifecycle script without obvious dangerous patterns
                        findings.append({
                            'type': 'dependency_lifecycle_script',
                            'severity': 'low',
                            'package': dep_name,
                            'script_name': script_name,
                            'script_content': script_content[:200],
                            'message': f"Package '{dep_name}' has lifecycle script '{script_name}'"
                        })
        
        return findings
    
    def check_deprecated_packages(self) -> List[Dict]:
        """Check for deprecated packages (requires npm registry access)"""
        findings = []
        
        # This would require network access to npm registry
        # For offline use, we maintain a list of known deprecated/compromised packages
        KNOWN_COMPROMISED = {
            'event-stream': 'Compromised in 2018 (flatmap-stream incident)',
            'ua-parser-js': 'Compromised versions 0.7.29, 0.8.0, 1.0.0',
            'coa': 'Compromised in Nov 2021',
            'rc': 'Compromised in Nov 2021',
            'colors': 'Sabotaged by maintainer in Jan 2022 (v1.4.1+)',
            'faker': 'Sabotaged by maintainer in Jan 2022 (v6.6.6)',
            'node-ipc': 'Protestware in Mar 2022',
            'peacenotwar': 'Protestware dependency',
        }
        
        for dep_name, version in self.all_dependencies.items():
            clean_name = dep_name.split('/')[-1] if '/' in dep_name else dep_name
            if clean_name in KNOWN_COMPROMISED:
                findings.append({
                    'type': 'known_compromised',
                    'severity': 'critical',
                    'package': dep_name,
                    'version': version,
                    'message': f"Package '{dep_name}' was previously compromised: {KNOWN_COMPROMISED[clean_name]}"
                })
        
        return findings
    
    def run_full_scan(self) -> List[Dict]:
        """Run all detection methods"""
        print("🔍 Running malicious package detection...")
        
        print("  Checking for typosquatting...")
        self.findings.extend(self.detect_typosquatting())
        
        print("  Checking for malicious naming patterns...")
        self.findings.extend(self.detect_malicious_patterns())
        
        print("  Analyzing project scripts...")
        self.findings.extend(self.analyze_scripts())
        
        print("  Checking for known compromised packages...")
        self.findings.extend(self.check_deprecated_packages())
        
        print("  Analyzing node_modules scripts...")
        self.findings.extend(self.analyze_node_modules())
        
        # Sort by severity
        severity_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
        self.findings.sort(key=lambda x: severity_order.get(x['severity'], 4))
        
        return self.findings
    
    def generate_report(self, output_format: str = 'text') -> str:
        """Generate detection report"""
        if not self.findings:
            self.run_full_scan()
        
        if output_format == 'json':
            return json.dumps({
                'findings': self.findings,
                'summary': {
                    'critical': len([f for f in self.findings if f['severity'] == 'critical']),
                    'high': len([f for f in self.findings if f['severity'] == 'high']),
                    'medium': len([f for f in self.findings if f['severity'] == 'medium']),
                    'low': len([f for f in self.findings if f['severity'] == 'low']),
                },
                'total_packages_scanned': len(self.all_dependencies),
                'generated_at': datetime.now().isoformat(),
                'project_path': str(self.project_path),
            }, indent=2)
        
        # Text format
        lines = [
            "=" * 60,
            "MALICIOUS PACKAGE DETECTION REPORT",
            "=" * 60,
            f"Project: {self.project_path}",
            f"Packages Scanned: {len(self.all_dependencies)}",
            f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "",
            "SUMMARY",
            "-" * 40,
            f"  Critical: {len([f for f in self.findings if f['severity'] == 'critical'])}",
            f"  High:     {len([f for f in self.findings if f['severity'] == 'high'])}",
            f"  Medium:   {len([f for f in self.findings if f['severity'] == 'medium'])}",
            f"  Low:      {len([f for f in self.findings if f['severity'] == 'low'])}",
            "",
        ]
        
        if not self.findings:
            lines.append("✅ No suspicious packages detected!")
            return '\n'.join(lines)
        
        lines.append("FINDINGS")
        lines.append("-" * 40)
        
        for finding in self.findings:
            severity_icon = {
                'critical': '🔴',
                'high': '🟠',
                'medium': '🟡',
                'low': '🟢'
            }.get(finding['severity'], '⚪')
            
            lines.extend([
                "",
                f"{severity_icon} [{finding['severity'].upper()}] {finding['type'].upper()}",
                f"   Package: {finding['package']}",
                f"   {finding['message']}",
            ])
            
            if 'similar_to' in finding:
                lines.append(f"   Similar to: {finding['similar_to']} (similarity: {finding['similarity']})")
            
            if 'script_content' in finding:
                content = finding['script_content']
                if len(content) > 100:
                    content = content[:100] + '...'
                lines.append(f"   Script: {content}")
        
        # Recommendations
        lines.extend([
            "",
            "=" * 60,
            "RECOMMENDED ACTIONS",
            "=" * 60,
        ])
        
        critical_high = [f for f in self.findings if f['severity'] in ('critical', 'high')]
        if critical_high:
            lines.append("\n🚨 IMMEDIATE ACTION REQUIRED:")
            for finding in critical_high:
                if finding['type'] == 'typosquatting':
                    lines.append(f"   Verify '{finding['package']}' is the intended package, not '{finding['similar_to']}'")
                elif finding['type'] in ('dangerous_script', 'dangerous_dependency_script'):
                    lines.append(f"   Review '{finding['package']}' script content immediately")
                elif finding['type'] == 'known_compromised':
                    lines.append(f"   Remove or replace '{finding['package']}' - it was previously compromised")
        
        typos = [f for f in self.findings if f['type'] == 'typosquatting']
        if typos:
            lines.append("\n🔍 VERIFY PACKAGE NAMES:")
            for finding in typos:
                lines.append(f"   pnpm why {finding['package']}")
        
        return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(
        description='Detect malicious or suspicious packages in project dependencies'
    )
    parser.add_argument(
        'project_path',
        nargs='?',
        default='.',
        help='Path to the project directory (default: current directory)'
    )
    parser.add_argument(
        '--format', '-f',
        choices=['text', 'json'],
        default='text',
        help='Output format (default: text)'
    )
    parser.add_argument(
        '--output', '-o',
        help='Output file path (default: stdout)'
    )
    
    args = parser.parse_args()
    
    detector = MaliciousPackageDetector(args.project_path)
    report = detector.generate_report(args.format)
    
    if args.output:
        Path(args.output).write_text(report)
        print(f"Report written to {args.output}")
    else:
        print(report)


if __name__ == '__main__':
    main()
