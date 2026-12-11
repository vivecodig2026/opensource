#!/usr/bin/env python3
"""Validate inline CSP hashes and JavaScript syntax for the static catalog.

Uses only Python's standard library and a local Node executable. It does not
execute page scripts, contact GitHub, alter the catalog, or weaken its CSP.
HTML parsing normalizes CRLF/CR before hashing, as browsers do.
"""
import argparse
import base64
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


class CatalogParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.policies = []
        self.scripts = []
        self.current = None
        self.ids = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if 'id' in attrs:
            self.ids.append(attrs['id'])
        if tag.lower() == 'meta' and attrs.get('http-equiv', '').lower() == 'content-security-policy':
            self.policies.append(attrs.get('content', ''))
        if tag.lower() == 'script':
            self.current = {'attrs': attrs, 'content': ''}

    def handle_data(self, data):
        if self.current is not None:
            self.current['content'] += data

    def handle_endtag(self, tag):
        if tag.lower() == 'script' and self.current is not None:
            self.scripts.append(self.current)
            self.current = None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('file', nargs='?', default=str(Path(__file__).with_name('index.html')))
    args = parser.parse_args()
    path = Path(args.file).resolve()
    source = path.read_text(encoding='utf-8').replace('\r\n', '\n').replace('\r', '\n')
    doc = CatalogParser()
    doc.feed(source)
    errors = []
    if len(doc.policies) != 1:
        errors.append(f'Expected exactly one CSP meta; found {len(doc.policies)}.')
    policy = doc.policies[0] if doc.policies else ''
    directives = {parts[0]: parts[1:] for directive in policy.split(';') if (parts := directive.strip().split())}
    allowed = directives.get('script-src', directives.get('default-src', []))
    if "'unsafe-inline'" in allowed:
        errors.append('The script CSP was weakened with unsafe-inline.')
    if len(set(doc.ids)) != len(doc.ids):
        errors.append('Duplicate DOM IDs detected.')
    node = shutil.which('node')
    if not node:
        errors.append('Node executable missing; JavaScript syntax cannot be verified.')
    results = []
    with tempfile.TemporaryDirectory(prefix='catalog-validate-') as temp:
        for n, script in enumerate(doc.scripts):
            attrs, code = script['attrs'], script['content']
            if attrs.get('src'):
                errors.append(f'Script {n}: external script is unexpected in this catalog.')
                continue
            digest = base64.b64encode(hashlib.sha256(code.encode('utf-8')).digest()).decode('ascii')
            token = 'sha256-' + digest
            hash_ok = "'" + token + "'" in allowed
            if not hash_ok:
                errors.append(f'Script {n}: CSP does not allow its actual content hash {token}.')
            kind = attrs.get('type', '').strip().lower()
            result = {'index': n, 'id': attrs.get('id'), 'type': kind or 'javascript', 'hash': token, 'hash_allowed': hash_ok}
            if kind == 'application/json':
                try:
                    data = json.loads(code)
                    result['json_valid'] = True
                    if attrs.get('id') == 'siteConfig':
                        result['apps'] = len(data['apps'])
                        app_ids = [app['id'] for app in data['apps']]
                        if len(app_ids) != len(set(app_ids)):
                            errors.append('Duplicate application IDs in siteConfig.')
                except (ValueError, KeyError, TypeError) as exc:
                    errors.append(f'Script {n}: invalid catalog JSON: {exc}')
            elif kind in ('', 'text/javascript', 'application/javascript', 'module'):
                if node:
                    ext = '.mjs' if kind == 'module' else '.js'
                    output = Path(temp) / ('script-' + str(n) + ext)
                    output.write_text(code, encoding='utf-8')
                    checked = subprocess.run([node, '--check', str(output)], capture_output=True, text=True)
                    result['syntax_valid'] = checked.returncode == 0
                    if checked.returncode:
                        errors.append(f'Script {n}: {checked.stderr.strip()}')
            else:
                errors.append(f'Script {n}: unrecognized script type {kind}.')
            results.append(result)
    print(json.dumps({'file': str(path), 'valid': not errors, 'scripts': results, 'errors': errors,
                      'scope': 'Static CSP integrity, JSON and JavaScript syntax; not runtime/browser testing.'},
                     ensure_ascii=False, indent=2))
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main())
