#!/usr/bin/env python3
"""Offline publisher checks with retained public upstream files and local Skopeo storage."""

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
EXPECTED = 'sha256:bb73ad00c5fcd87ae73fd699c102d7de07ffa761d6d1a1f4ac78ee945c1c3ce7'
REGISTRY = 'fixture.azurecr.io'
REF = f'{REGISTRY}/worca/coredns@{EXPECTED}'
ASSET = 'coredns_1.14.3_linux_arm64.tgz'
RELEASE = 'https://github.com/coredns/coredns/releases/download/v1.14.3'
URLS = {
    f'{RELEASE}/{ASSET}': ASSET,
    f'{RELEASE}/{ASSET}.sha256': f'{ASSET}.sha256',
    'https://raw.githubusercontent.com/coredns/coredns/17fceec6d93fd1dde5ba6888c363f131ff6d647f/LICENSE': 'LICENSE',
}

# Stub everything that would talk to a live service. Use real Skopeo for
# digest-preserving copy and raw read-back against a scratch directory.
STUB = r'''
import json, os, shutil, subprocess, sys
from pathlib import Path

name = Path(sys.argv[0]).name
args = sys.argv[1:]
def record(action):
    with open(os.environ['CALLS'], 'a') as log:
        print(action, file=log)

registry = 'fixture.azurecr.io'
if name == 'curl':
    record(name)
    assert args[:args.index('--output')] == [
        '--disable', '--fail', '--silent', '--show-error', '--location', '--proto',
        '=https', '--proto-redir', '=https', '--max-time', '120']
    dst = Path(args[-2])
    assert json.loads(os.environ['URLS'])[args[-1]] == dst.name
    shutil.copyfile(Path(os.environ['UPSTREAM']) / dst.name, dst)
elif name == 'az':
    record(name)
    assert args == ['acr', 'login', '--name', 'fixture', '--expose-token', '--query', 'accessToken', '-o', 'tsv']
    print('fixture-token')
elif args[0] == 'login':
    assert args[1] == '--authfile' and args[3:] == [
        '--username', '00000000-0000-0000-0000-000000000000', '--password-stdin', registry]
    assert sys.stdin.read() == 'fixture-token\n'
    record('login')
    Path(args[2]).write_text('fixture auth file')
else:
    record(args[0])
    assert Path(args[3 if args[0] == 'copy' else 2]).read_text() == 'fixture auth file'
    assert args[-1] == 'docker://' + os.environ['FIXTURE_REF']
    store = Path(os.environ['STORE'])
    skopeo = os.environ['REAL_SKOPEO']
    if args[0] == 'copy':
        assert args[1:3] == ['--preserve-digests', '--dest-authfile']
        assert args[-2] == 'oci:' + os.environ['RUNNER_TEMP'] + '/worca-resolver/oci:worca-coredns-1.14.3-arm64'
        store.mkdir(exist_ok=True)
        subprocess.run([skopeo, 'copy', '--preserve-digests', args[-2], f'dir:{store}'], check=True)
    else:
        assert args[0:2] == ['inspect', '--authfile'] and args[3] == '--raw'
        result = subprocess.check_output([skopeo, 'inspect', '--raw', f'dir:{store}'])
        sys.stdout.buffer.write(result + (b' ' if os.environ.get('INJECT_DRIFT') else b''))
'''


class PublisherTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scratch = tempfile.TemporaryDirectory(prefix='worca-resolver-test-')
        cls.addClassCleanup(scratch.cleanup)
        cls.root = Path(scratch.name)
        bin_dir = cls.root / 'bin'
        bin_dir.mkdir()
        for name in ['az', 'curl', 'skopeo']:
            path = bin_dir / name
            path.write_text(f'#!{sys.executable}\n' + STUB)
            path.chmod(0o700)
        (bin_dir / 'python3').symlink_to(sys.executable)
        (cls.root / 'home').mkdir()
        cls.env = {
            'PATH': f'{bin_dir}:/usr/bin:/bin', 'HOME': str(cls.root / 'home'),
            'REGISTRY': REGISTRY, 'PUBLISH_RESOLVER': 'true', 'GITHUB_ACTIONS': 'true',
            'GITHUB_EVENT_NAME': 'workflow_dispatch', 'GITHUB_REPOSITORY': 'vchavkov/worca',
            'GITHUB_REF': 'refs/heads/dev',
            'GITHUB_WORKFLOW_REF': 'vchavkov/worca/.github/workflows/aks-image.yml@refs/heads/dev',
            'UPSTREAM': str(UPSTREAM), 'URLS': json.dumps(URLS), 'FIXTURE_REF': REF,
            'REAL_SKOPEO': shutil.which('skopeo'),
        }
        cls.prepared = cls.root / 'prepared'
        cls.prepared.mkdir()
        calls = cls.prepared / 'calls'
        result = cls.invoke('prepare', RUNNER_TEMP=str(cls.prepared), CALLS=str(calls))
        if result.returncode or result.stdout.strip() != EXPECTED or calls.read_text().splitlines() != ['curl'] * 3:
            raise AssertionError(f'preparation did not reproduce the pin: {result}')

    @classmethod
    def invoke(cls, *args, **env):
        return subprocess.run(['bash', str(HERE / 'publish.sh'), *args],
                              env={**cls.env, **env}, capture_output=True, text=True, timeout=30)

    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(scratch.cleanup)
        self.runner = Path(scratch.name)
        self.calls = self.runner / 'calls'
        self.summary = self.runner / 'summary'
        self.store = self.runner / 'store'
        self.layout = self.runner / 'worca-resolver' / 'oci'

    def run_step(self, *args, **env):
        return self.invoke(*args, RUNNER_TEMP=str(self.runner), CALLS=str(self.calls),
                           GITHUB_STEP_SUMMARY=str(self.summary), STORE=str(self.store), **env)

    def copy_layout(self):
        shutil.copytree(self.prepared / 'worca-resolver' / 'oci', self.layout)

    def test_wrong_context_stops_before_external_tools(self):
        for key, value in {
            'GITHUB_ACTIONS': 'false', 'GITHUB_EVENT_NAME': 'push', 'GITHUB_REPOSITORY': 'other/worca',
            'GITHUB_REF': 'refs/heads/main', 'GITHUB_WORKFLOW_REF': 'other-workflow',
            'PUBLISH_RESOLVER': 'false', 'REGISTRY': 'fixture.azurecr.io/other',
        }.items():
            for step in ('prepare', 'publish'):
                with self.subTest(key=key, step=step):
                    result = self.run_step(step, **{key: value})
                    self.assertEqual(result.returncode, 1, result)
                    self.assertRegex(result.stderr, 'Not the opted-in|Invalid configured ACR')
        result = self.run_step('publish', 'docker://other.azurecr.io/worca/coredns:latest')
        self.assertIn('Expected only prepare or publish', result.stderr)
        self.assertFalse(self.calls.exists())

    def test_upstream_input_drift_does_not_create_layout(self):
        inputs = self.runner / 'inputs'
        inputs.mkdir()
        for name in URLS.values():
            path = inputs / name
            path.write_bytes(b'drifted upstream file')
            result = subprocess.run([sys.executable, '-I', str(HERE / 'build.py'), 'build', str(inputs),
                                     str(self.layout)], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 1, result)
            self.assertIn(f'digest mismatch: {name}', result.stderr)
            self.assertFalse(self.layout.exists())
            path.unlink()
            path.symlink_to(UPSTREAM / name)

    def test_corrupt_layer_stops_before_authentication(self):
        self.copy_layout()
        blobs = self.layout / 'blobs' / 'sha256'
        manifest = json.loads((blobs / EXPECTED.split(':')[1]).read_bytes())
        (blobs / manifest['layers'][0]['digest'].split(':')[1]).write_bytes(b'drifted layer')
        result = self.run_step('publish')
        self.assertEqual(result.returncode, 1, result)
        self.assertIn('digest mismatch', result.stderr)
        self.assertFalse(self.calls.exists())

    def test_publish_preserves_and_reports_exact_manifest(self):
        self.copy_layout()
        result = self.run_step('publish')
        self.assertEqual(result.returncode, 0, result)
        self.assertEqual(self.calls.read_text().splitlines(), ['az', 'login', 'copy', 'inspect'])
        stored = (self.store / 'manifest.json').read_bytes()
        self.assertEqual('sha256:' + hashlib.sha256(stored).hexdigest(), EXPECTED)
        self.assertEqual(self.summary.read_text(), f'Verified resolver: `{REF}`\n')
        self.assertFalse(list(self.runner.glob('worca-resolver-auth.*')))

    def test_mismatched_readback_fails_without_success_summary(self):
        self.copy_layout()
        result = self.run_step('publish', INJECT_DRIFT='1')
        self.assertEqual(result.returncode, 1, result)
        self.assertIn('ACR manifest read-back digest mismatch', result.stderr)
        self.assertEqual(self.calls.read_text().splitlines(), ['az', 'login', 'copy', 'inspect'])
        self.assertFalse(self.summary.exists())
        self.assertFalse(list(self.runner.glob('worca-resolver-auth.*')))


if __name__ == '__main__':
    if len(sys.argv) != 2 or not shutil.which('skopeo'):
        sys.exit('Usage: python3 -I test_publish.py UPSTREAM_DIR (requires Skopeo)')
    UPSTREAM = Path(sys.argv.pop()).resolve(strict=True)
    unittest.main(verbosity=2)
