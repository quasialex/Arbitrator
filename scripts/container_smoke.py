"""Exercise the actual packaged application with a disposable named volume.

Runs with Docker by default; set CONTAINER_ENGINE=podman for rootless Podman.
No production data, credentials, or persistent host paths are used.
"""
import argparse
import http.cookiejar
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser


class CsrfParser(HTMLParser):
    token = None

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == 'input' and values.get('name') == 'csrf_token':
            self.token = values.get('value')


def smoke(image):
    engine = os.environ.get('CONTAINER_ENGINE', 'docker')
    suffix = secrets.token_hex(6)
    volume = 'arbitrator-smoke-data-' + suffix
    name = 'arbitrator-smoke-' + suffix
    password = secrets.token_urlsafe(24)
    checks = []

    def cli(*args, stdin=None, check=True):
        return subprocess.run([engine, *args], input=stdin, text=True,
                              capture_output=True, check=check, timeout=180)

    def verify(condition, message):
        if not condition:
            raise RuntimeError(message)
        checks.append(message)
        print('PASS:', message, flush=True)

    def start():
        cli('run', '-d', '--name', name, '--read-only',
            '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=64m',
            '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
            '-p', '127.0.0.1::8001', '-v', volume + ':/data', image)
        binding = cli('port', name, '8001/tcp').stdout.strip()
        match = re.search(r'127\.0\.0\.1:(\d+)', binding)
        if not match:
            raise RuntimeError('Expected loopback-only published port')
        base = 'http://127.0.0.1:' + match.group(1)
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(base + '/health', timeout=3) as response:
                    if response.status == 200:
                        return base, json.load(response)
            except (OSError, urllib.error.URLError):
                time.sleep(1)
        raise RuntimeError('Container health endpoint did not become ready')

    def request(opener, base, path, values=None):
        data = urllib.parse.urlencode(values).encode() if values is not None else None
        headers = {'Origin': base} if data is not None else {}
        req = urllib.request.Request(base + path, data=data, headers=headers)
        with opener.open(req, timeout=30) as response:
            return response.geturl(), response.read().decode()

    def login(base):
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        _, landing = request(opener, base, '/admin/users')
        verify('name="password"' in landing, 'Unauthenticated account access redirects to login')
        url, html = request(opener, base, '/login', {'username': 'smoke-admin', 'password': password})
        verify(urllib.parse.urlparse(url).path == '/' and 'Security assessment intelligence' in html,
               'Bootstrapped administrator can authenticate')
        return opener

    def database_counts():
        code = ("from app.database import SessionLocal; from app.models import "
                "Assessment, Asset, Finding, Observation, GovernanceDecision, GovernanceWorkItem, UserAccount; "
                "from sqlalchemy import select, func; import json; "
                "s=SessionLocal(); "
                "print(json.dumps({m.__tablename__:s.scalar(select(func.count()).select_from(m)) "
                "for m in (Assessment, Asset, Finding, Observation, GovernanceDecision, GovernanceWorkItem, UserAccount)}))")
        return json.loads(cli('exec', name, 'python', '-c', code).stdout)

    try:
        cli('volume', 'create', volume)
        result = cli('run', '--rm', '-i', '-v', volume + ':/data', image,
                     'python', '-m', 'scripts.create_admin',
                     stdin='smoke-admin\nSmoke Administrator\nsmoke@example.test\n' + password + '\n' + password + '\n')
        verify('Administrator created: smoke-admin' in result.stdout, 'Interactive administrator bootstrap works')
        base, health = start()
        verify(health.get('status') == 'ok' and health.get('version') == '0.20.0',
               'Health endpoint reports release version')
        verify(cli('exec', name, 'python', '-c', 'import os; print(os.geteuid())').stdout.strip() == '10001',
               'Application runs as unprivileged UID 10001')
        opener = login(base)
        _, html = request(opener, base, '/admin/sample-data')
        parser = CsrfParser()
        parser.feed(html)
        verify(bool(parser.token), 'Sample loader exposes authenticated CSRF token')
        _, html = request(opener, base, '/admin/sample-data', {'csrf_token': parser.token})
        verify('Sample campaign loaded:' in html, 'Packaged fictional campaign loads via browser endpoint')
        _, accounts = request(opener, base, '/admin/users')
        verify(all(n in accounts for n in ('Avery Morgan', 'Jordan Reid', 'Sam Taylor'))
               and 'Assignment only' in accounts, 'Fictional users exist in canonical account directory')
        expected = {'assessments': 6, 'assets': 14, 'findings': 27, 'observations': 39,
                    'governance_decisions': 2, 'governance_work_items': 3, 'user_accounts': 4}
        counts = database_counts()
        verify(counts == expected, 'Packaged fixture counts match expected domain records')
        cli('rm', '-f', name)
        base, health = start()
        verify(health.get('status') == 'ok', 'New container starts against the original data volume')
        opener = login(base)
        verify(database_counts() == counts, 'All seeded records persist across container replacement')
        _, html = request(opener, base, '/admin/sample-data')
        verify('already present' in html, 'Recreated container does not duplicate sample records')
        cli('exec', name, 'python', '-m', 'scripts.verify_sqlite_backup',
            '--database', '/data/arbitrator.sqlite3')
        verify(True, 'SQLite backup and restore verification succeeds against persistent database')
        return {'result': 'passed', 'engine': engine, 'image': image, 'version': health['version'],
                'checks': checks, 'row_counts': counts}
    finally:
        # Never print bootstrap secrets or complete command inputs on error.
        cli('rm', '-f', name, check=False)
        cli('volume', 'rm', volume, check=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    result = smoke(args.image)
    if args.output:
        args.output.write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
