import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SYNC_SCRIPT = ROOT / 'scripts' / 'sync-docs-to-wiki.py'


class SyncDocsToWikiTest(unittest.TestCase):
    def test_home_and_sidebar_sources_generate_wiki_navigation(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            docs = root / 'docs'
            wiki = root / 'wiki'
            docs.mkdir()
            wiki.mkdir()
            (docs / 'home.md').write_text(
                '# Welcome\n\n[Guide](guide.md#intro)\n', encoding='utf-8')
            (docs / 'sidebar.md').write_text(
                '## Start\n\n- [Guide](guide)\n', encoding='utf-8')
            (docs / 'Home.md').write_text(
                '# Existing home-named page\n', encoding='utf-8')
            (docs / '_Sidebar.md').write_text(
                '# Existing sidebar-named page\n', encoding='utf-8')
            (docs / 'guide.md').write_text(
                '# Guide\n\n## Intro\n', encoding='utf-8')

            subprocess.run(
                [sys.executable, str(SYNC_SCRIPT), str(docs), str(wiki)],
                check=True,
                capture_output=True,
                text=True,
            )

            self.assertEqual(
                (wiki / 'Home.md').read_text(encoding='utf-8'),
                '# Welcome\n\n[Guide](guide#intro)\n',
            )
            self.assertEqual(
                (wiki / '_Sidebar.md').read_text(encoding='utf-8'),
                '## Start\n\n- [Guide](guide)\n',
            )
            self.assertIn('# Guide', (wiki / 'guide.md').read_text(encoding='utf-8'))
            self.assertTrue((wiki / 'Home-2.md').exists())
            self.assertTrue((wiki / '_Sidebar-2.md').exists())
            self.assertFalse((wiki / 'home.md.md').exists())
            self.assertFalse((wiki / 'sidebar.md.md').exists())


if __name__ == '__main__':
    unittest.main()
