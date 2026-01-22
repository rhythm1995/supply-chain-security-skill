#!/usr/bin/env python3
"""
Supply Chain Security - SBOM Generator
Generate Software Bill of Materials in CycloneDX format
"""

import json
import subprocess
import sys
from pathlib import Path
from datetime import datetime
import argparse
import hashlib
import uuid


class SBOMGenerator:
    """Generate Software Bill of Materials for Node.js projects"""
    
    def __init__(self, project_path: str):
        self.project_path = Path(project_path)
        self.package_json = self._load_package_json()
        
    def _load_package_json(self) -> dict:
        """Load package.json from project"""
        pkg_path = self.project_path / 'package.json'
        if not pkg_path.exists():
            print(f"Error: No package.json found at {self.project_path}")
            sys.exit(1)
        
        with open(pkg_path) as f:
            return json.load(f)
    
    def _get_installed_packages(self) -> dict:
        """Get list of installed packages from node_modules"""
        packages = {}
        node_modules = self.project_path / 'node_modules'
        
        if not node_modules.exists():
            return packages
        
        # Read from pnpm-lock.yaml or package-lock.json
        lock_file = self.project_path / 'pnpm-lock.yaml'
        if lock_file.exists():
            packages = self._parse_pnpm_lock(lock_file)
        else:
            lock_file = self.project_path / 'package-lock.json'
            if lock_file.exists():
                packages = self._parse_npm_lock(lock_file)
        
        return packages
    
    def _parse_pnpm_lock(self, lock_path: Path) -> dict:
        """Parse pnpm-lock.yaml for package info"""
        packages = {}
        
        try:
            import yaml
            with open(lock_path) as f:
                lock_data = yaml.safe_load(f)
            
            # pnpm lockfile v6+ format
            pkg_data = lock_data.get('packages', {})
            for pkg_path, pkg_info in pkg_data.items():
                # Extract package name and version from path
                # Format: /package-name@version or /@scope/package-name@version
                if '@' in pkg_path:
                    parts = pkg_path.rsplit('@', 1)
                    name = parts[0].lstrip('/')
                    version = parts[1].split('(')[0]  # Remove peer dep suffix
                    
                    packages[name] = {
                        'version': version,
                        'integrity': pkg_info.get('resolution', {}).get('integrity', ''),
                        'dev': pkg_info.get('dev', False),
                    }
        except ImportError:
            print("Warning: PyYAML not installed, using basic parsing")
            # Basic parsing without yaml module
            pass
        except Exception as e:
            print(f"Warning: Could not parse pnpm-lock.yaml: {e}")
        
        return packages
    
    def _parse_npm_lock(self, lock_path: Path) -> dict:
        """Parse package-lock.json for package info"""
        packages = {}
        
        try:
            with open(lock_path) as f:
                lock_data = json.load(f)
            
            # npm lockfile v2/v3 format
            pkg_data = lock_data.get('packages', {})
            for pkg_path, pkg_info in pkg_data.items():
                if not pkg_path or pkg_path == '':
                    continue
                
                # Extract name from path (e.g., node_modules/lodash)
                name = pkg_path.replace('node_modules/', '')
                
                packages[name] = {
                    'version': pkg_info.get('version', ''),
                    'integrity': pkg_info.get('integrity', ''),
                    'dev': pkg_info.get('dev', False),
                }
        except Exception as e:
            print(f"Warning: Could not parse package-lock.json: {e}")
        
        return packages
    
    def generate_cyclonedx(self) -> dict:
        """Generate CycloneDX SBOM"""
        
        project_name = self.package_json.get('name', 'unknown')
        project_version = self.package_json.get('version', '0.0.0')
        
        # Generate unique identifiers
        serial_number = f"urn:uuid:{uuid.uuid4()}"
        
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": serial_number,
            "version": 1,
            "metadata": {
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "tools": [
                    {
                        "vendor": "supply-chain-security",
                        "name": "sbom-generator",
                        "version": "1.0.0"
                    }
                ],
                "component": {
                    "type": "application",
                    "bom-ref": f"pkg:npm/{project_name}@{project_version}",
                    "name": project_name,
                    "version": project_version,
                    "purl": f"pkg:npm/{project_name}@{project_version}"
                }
            },
            "components": []
        }
        
        # Add dependencies
        packages = self._get_installed_packages()
        
        # Also add from package.json if lockfile parsing failed
        if not packages:
            all_deps = {}
            all_deps.update(self.package_json.get('dependencies', {}))
            all_deps.update(self.package_json.get('devDependencies', {}))
            
            for name, version in all_deps.items():
                packages[name] = {
                    'version': version.lstrip('^~>=<'),
                    'integrity': '',
                    'dev': name in self.package_json.get('devDependencies', {})
                }
        
        for name, info in packages.items():
            version = info['version']
            
            # Create PURL (Package URL)
            if name.startswith('@'):
                # Scoped package
                purl = f"pkg:npm/{name.replace('/', '%2F')}@{version}"
            else:
                purl = f"pkg:npm/{name}@{version}"
            
            component = {
                "type": "library",
                "bom-ref": purl,
                "name": name,
                "version": version,
                "purl": purl,
            }
            
            # Add integrity hash if available
            if info.get('integrity'):
                integrity = info['integrity']
                if integrity.startswith('sha512-'):
                    component['hashes'] = [{
                        "alg": "SHA-512",
                        "content": integrity.replace('sha512-', '')
                    }]
                elif integrity.startswith('sha256-'):
                    component['hashes'] = [{
                        "alg": "SHA-256",
                        "content": integrity.replace('sha256-', '')
                    }]
            
            # Mark dev dependencies
            if info.get('dev'):
                component['scope'] = 'optional'
            else:
                component['scope'] = 'required'
            
            sbom['components'].append(component)
        
        return sbom
    
    def generate_spdx(self) -> dict:
        """Generate SPDX SBOM (simplified)"""
        
        project_name = self.package_json.get('name', 'unknown')
        project_version = self.package_json.get('version', '0.0.0')
        
        sbom = {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": f"{project_name}-sbom",
            "documentNamespace": f"https://example.com/sbom/{project_name}/{project_version}/{uuid.uuid4()}",
            "creationInfo": {
                "created": datetime.utcnow().isoformat() + "Z",
                "creators": ["Tool: supply-chain-security-sbom-generator-1.0.0"]
            },
            "packages": []
        }
        
        packages = self._get_installed_packages()
        
        for name, info in packages.items():
            version = info['version']
            spdx_id = f"SPDXRef-{name.replace('@', '').replace('/', '-')}"
            
            package = {
                "SPDXID": spdx_id,
                "name": name,
                "versionInfo": version,
                "downloadLocation": f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz",
                "filesAnalyzed": False,
            }
            
            sbom['packages'].append(package)
        
        return sbom
    
    def generate(self, format: str = 'cyclonedx') -> str:
        """Generate SBOM in specified format"""
        if format == 'spdx':
            sbom = self.generate_spdx()
        else:
            sbom = self.generate_cyclonedx()
        
        return json.dumps(sbom, indent=2)


def main():
    parser = argparse.ArgumentParser(
        description='Generate Software Bill of Materials (SBOM)'
    )
    parser.add_argument(
        'project_path',
        nargs='?',
        default='.',
        help='Path to the project directory (default: current directory)'
    )
    parser.add_argument(
        '--format', '-f',
        choices=['cyclonedx', 'spdx'],
        default='cyclonedx',
        help='SBOM format (default: cyclonedx)'
    )
    parser.add_argument(
        '--output', '-o',
        help='Output file path (default: stdout)'
    )
    
    args = parser.parse_args()
    
    generator = SBOMGenerator(args.project_path)
    sbom = generator.generate(args.format)
    
    if args.output:
        Path(args.output).write_text(sbom)
        print(f"SBOM written to {args.output}")
    else:
        print(sbom)


if __name__ == '__main__':
    main()
