#!/usr/bin/env python3
"""
Supply Chain Security - Dependency Audit Script
Comprehensive pnpm/npm audit with enriched vulnerability analysis
"""

import json
import subprocess
import sys
import os
from pathlib import Path
from datetime import datetime
from typing import Optional
import argparse


class VulnerabilityAnalyzer:
    """Analyze and enrich vulnerability data from pnpm audit"""
    
    # CVSS score thresholds
    SEVERITY_SCORES = {
        'critical': 9.0,
        'high': 7.0,
        'medium': 4.0,
        'low': 0.1
    }
    
    # Known highly exploitable vulnerability patterns
    EXPLOITABLE_PATTERNS = [
        'prototype pollution',
        'remote code execution',
        'arbitrary code execution',
        'command injection',
        'sql injection',
        'path traversal',
        'directory traversal',
        'server-side request forgery',
        'ssrf',
        'xss',
        'cross-site scripting',
        'deserialization',
        'buffer overflow',
    ]
    
    def __init__(self, project_path: str):
        self.project_path = Path(project_path)
        self.package_manager = self._detect_package_manager()
        self.vulnerabilities = []
        self.summary = {
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0,
            'info': 0
        }
        
    def _detect_package_manager(self) -> str:
        """Detect which package manager is used"""
        if (self.project_path / 'pnpm-lock.yaml').exists():
            return 'pnpm'
        elif (self.project_path / 'yarn.lock').exists():
            return 'yarn'
        elif (self.project_path / 'package-lock.json').exists():
            return 'npm'
        else:
            # Default to pnpm
            return 'pnpm'
    
    def run_audit(self) -> dict:
        """Run package manager audit and return results"""
        cmd_map = {
            'pnpm': ['pnpm', 'audit', '--json'],
            'npm': ['npm', 'audit', '--json'],
            'yarn': ['yarn', 'audit', '--json']
        }
        
        cmd = cmd_map.get(self.package_manager, cmd_map['pnpm'])
        
        try:
            result = subprocess.run(
                cmd,
                cwd=self.project_path,
                capture_output=True,
                text=True
            )
            # Audit commands return non-zero exit code when vulnerabilities found
            # so we don't check returncode
            
            if result.stdout:
                return self._parse_audit_output(result.stdout)
            else:
                return {'advisories': {}, 'metadata': {}}
                
        except FileNotFoundError:
            print(f"Error: {self.package_manager} not found. Please install it first.")
            sys.exit(1)
        except Exception as e:
            print(f"Error running audit: {e}")
            return {'advisories': {}, 'metadata': {}}
    
    def _parse_audit_output(self, output: str) -> dict:
        """Parse JSON output from audit command"""
        try:
            # pnpm audit may output multiple JSON objects, take the last complete one
            lines = output.strip().split('\n')
            for line in reversed(lines):
                try:
                    return json.loads(line)
                except json.JSONDecodeError:
                    continue
            return json.loads(output)
        except json.JSONDecodeError:
            # Try parsing as NDJSON (npm audit format)
            try:
                results = {'advisories': {}, 'metadata': {}}
                for line in output.strip().split('\n'):
                    if line:
                        data = json.loads(line)
                        if 'advisories' in data:
                            results['advisories'].update(data.get('advisories', {}))
                        if 'metadata' in data:
                            results['metadata'] = data.get('metadata', {})
                return results
            except:
                return {'advisories': {}, 'metadata': {}}
    
    def analyze(self) -> list:
        """Run full analysis and return enriched vulnerabilities"""
        audit_data = self.run_audit()
        
        advisories = audit_data.get('advisories', {})
        if not advisories:
            # Try alternative format (pnpm)
            advisories = audit_data.get('vulnerabilities', {})
        
        for advisory_id, advisory in advisories.items():
            vuln = self._enrich_vulnerability(advisory_id, advisory)
            self.vulnerabilities.append(vuln)
            
            severity = vuln.get('severity', 'info').lower()
            if severity in self.summary:
                self.summary[severity] += 1
        
        # Sort by severity and exploitability
        self.vulnerabilities.sort(
            key=lambda v: (
                -self.SEVERITY_SCORES.get(v.get('severity', 'low').lower(), 0),
                -v.get('exploitability_score', 0)
            )
        )
        
        return self.vulnerabilities
    
    def _enrich_vulnerability(self, advisory_id: str, advisory: dict) -> dict:
        """Enrich vulnerability with additional analysis"""
        title = advisory.get('title', advisory.get('name', ''))
        overview = advisory.get('overview', advisory.get('via', ''))
        if isinstance(overview, list):
            overview = ' '.join(str(v) for v in overview)
        
        # Calculate exploitability score
        exploitability = self._calculate_exploitability(title, overview)
        
        # Determine if it's a dev dependency
        is_dev = self._is_dev_dependency(advisory)
        
        # Get fix information
        fix_info = self._get_fix_info(advisory)
        
        return {
            'id': advisory_id,
            'package': advisory.get('module_name', advisory.get('name', 'unknown')),
            'severity': advisory.get('severity', 'unknown'),
            'title': title,
            'overview': overview[:500] if overview else '',
            'vulnerable_versions': advisory.get('vulnerable_versions', advisory.get('range', '')),
            'patched_versions': advisory.get('patched_versions', ''),
            'recommendation': advisory.get('recommendation', ''),
            'url': advisory.get('url', advisory.get('source', '')),
            'cwe': advisory.get('cwe', advisory.get('cwe', [])),
            'cvss_score': advisory.get('cvss', {}).get('score', 0),
            'exploitability_score': exploitability,
            'is_dev_dependency': is_dev,
            'fix_available': fix_info.get('available', False),
            'fix_version': fix_info.get('version', ''),
            'breaking_change': fix_info.get('breaking', False),
            'direct_dependency': advisory.get('isDirect', False),
        }
    
    def _calculate_exploitability(self, title: str, overview: str) -> float:
        """Calculate exploitability score based on vulnerability type"""
        text = f"{title} {overview}".lower()
        score = 0.0
        
        for pattern in self.EXPLOITABLE_PATTERNS:
            if pattern in text:
                score += 2.0
        
        # Check for network-accessible indicators
        if any(word in text for word in ['remote', 'network', 'http', 'request']):
            score += 1.0
        
        # Check for no-auth-required indicators
        if any(word in text for word in ['unauthenticated', 'without authentication', 'no auth']):
            score += 1.5
            
        return min(score, 10.0)
    
    def _is_dev_dependency(self, advisory: dict) -> bool:
        """Check if vulnerability is in a dev dependency"""
        findings = advisory.get('findings', [])
        for finding in findings:
            if finding.get('dev', False):
                return True
        
        # Check effects/paths for dev indicators
        effects = advisory.get('effects', [])
        return any('devDependencies' in str(e) for e in effects)
    
    def _get_fix_info(self, advisory: dict) -> dict:
        """Extract fix information from advisory"""
        fix_available = advisory.get('fixAvailable', False)
        
        if isinstance(fix_available, dict):
            return {
                'available': True,
                'version': fix_available.get('version', ''),
                'breaking': fix_available.get('isSemVerMajor', False)
            }
        
        patched = advisory.get('patched_versions', '')
        return {
            'available': bool(patched and patched != '<0.0.0'),
            'version': patched,
            'breaking': False  # Can't determine without more info
        }
    
    def generate_report(self, output_format: str = 'text') -> str:
        """Generate vulnerability report"""
        if not self.vulnerabilities:
            self.analyze()
        
        if output_format == 'json':
            return json.dumps({
                'summary': self.summary,
                'vulnerabilities': self.vulnerabilities,
                'generated_at': datetime.now().isoformat(),
                'project_path': str(self.project_path),
                'package_manager': self.package_manager
            }, indent=2)
        
        # Text format
        lines = [
            "=" * 60,
            "SUPPLY CHAIN SECURITY AUDIT REPORT",
            "=" * 60,
            f"Project: {self.project_path}",
            f"Package Manager: {self.package_manager}",
            f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "",
            "SUMMARY",
            "-" * 40,
            f"  Critical: {self.summary['critical']}",
            f"  High:     {self.summary['high']}",
            f"  Medium:   {self.summary['medium']}",
            f"  Low:      {self.summary['low']}",
            "",
        ]
        
        if not self.vulnerabilities:
            lines.append("✅ No vulnerabilities found!")
            return '\n'.join(lines)
        
        lines.append("VULNERABILITIES (sorted by severity & exploitability)")
        lines.append("-" * 40)
        
        for vuln in self.vulnerabilities:
            severity_icon = {
                'critical': '🔴',
                'high': '🟠',
                'medium': '🟡',
                'low': '🟢'
            }.get(vuln['severity'].lower(), '⚪')
            
            dev_tag = ' [DEV]' if vuln['is_dev_dependency'] else ''
            fix_tag = ' [FIX AVAILABLE]' if vuln['fix_available'] else ''
            breaking_tag = ' ⚠️ BREAKING' if vuln['breaking_change'] else ''
            
            lines.extend([
                "",
                f"{severity_icon} {vuln['severity'].upper()}: {vuln['package']}{dev_tag}",
                f"   Title: {vuln['title']}",
                f"   Vulnerable: {vuln['vulnerable_versions']}",
                f"   Exploitability Score: {vuln['exploitability_score']:.1f}/10",
            ])
            
            if vuln['fix_available']:
                lines.append(f"   Fix: Upgrade to {vuln['fix_version']}{breaking_tag}")
            elif vuln['recommendation']:
                lines.append(f"   Recommendation: {vuln['recommendation']}")
            
            if vuln['url']:
                lines.append(f"   Reference: {vuln['url']}")
        
        # Action items
        lines.extend([
            "",
            "=" * 60,
            "RECOMMENDED ACTIONS",
            "=" * 60,
        ])
        
        critical_high = [v for v in self.vulnerabilities 
                        if v['severity'].lower() in ('critical', 'high')]
        
        if critical_high:
            lines.append("\n🚨 IMMEDIATE ACTION REQUIRED:")
            for vuln in critical_high:
                if vuln['fix_available']:
                    lines.append(f"   pnpm update {vuln['package']}")
                else:
                    lines.append(f"   Review {vuln['package']} - no automated fix available")
        
        fixable = [v for v in self.vulnerabilities if v['fix_available'] and not v['breaking_change']]
        if fixable:
            lines.append("\n📦 Safe to auto-fix (no breaking changes):")
            lines.append(f"   pnpm audit --fix")
        
        breaking = [v for v in self.vulnerabilities if v['breaking_change']]
        if breaking:
            lines.append("\n⚠️ Requires manual review (breaking changes):")
            for vuln in breaking:
                lines.append(f"   {vuln['package']}: {vuln['vulnerable_versions']} → {vuln['fix_version']}")
        
        return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(
        description='Analyze npm/pnpm dependencies for security vulnerabilities'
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
    
    analyzer = VulnerabilityAnalyzer(args.project_path)
    report = analyzer.generate_report(args.format)
    
    if args.output:
        Path(args.output).write_text(report)
        print(f"Report written to {args.output}")
    else:
        print(report)


if __name__ == '__main__':
    main()
