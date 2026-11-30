"""Exercise the distribution checker against synthetic file trees only."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

CHECKER = Path(__file__).resolve().parents[1] / 'tools' / 'Test-DistributionManifest.ps1'


class DistributionManifestTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        manifest = {
            'runtime': ['src/*'], 'development': ['tests/*'], 'neverShip': ['out/*'],
            'forbiddenInRuntime': ['*.env', '*diagnostic-internal.json'], 'releaseBlockers': [],
        }
        (self.root / 'distribution-manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
        self.put('src/app.ps1', 'fixture')
        self.put('tests/test.txt', 'fixture')
        manifest['development'].append('distribution-manifest.json')
        (self.root / 'distribution-manifest.json').write_text(json.dumps(manifest), encoding='utf-8')

    def put(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding='utf-8')

    def check(self):
        return subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-File', str(CHECKER),
                               '-Root', str(self.root)], capture_output=True, text=True)

    def test_clean_tree(self):
        self.assertEqual(self.check().returncode, 0)

    def test_root_git_file_and_directory_are_administrative(self):
        self.put('.git', 'gitdir: example')
        self.assertEqual(self.check().returncode, 0)
        (self.root / '.git').unlink()
        self.put('.git/config', 'metadata')
        self.assertEqual(self.check().returncode, 0)

    def test_unclassified_and_private_runtime_files_still_fail(self):
        for name in ('private.txt', 'nested/.git/config', 'src/.git/config', 'src/secrets.env', 'src/diagnostic-internal.json'):
            with self.subTest(name=name):
                self.put(name, 'sensitive fixture')
                result = self.check()
                self.assertNotEqual(result.returncode, 0, result.stdout)
                (self.root / name).unlink()


if __name__ == '__main__':
    unittest.main()
