from __future__ import annotations
import contextlib
import importlib.util
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


class InstallSkillCase(unittest.TestCase):
    def load(self):
        spec=importlib.util.spec_from_file_location('install_skill',Path(__file__).resolve().parents[1]/'hooks/install_skill.py')
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
    def test_both_entrypoints_reference_checkout(self):
        module=self.load()
        with tempfile.TemporaryDirectory() as d,patch.object(module.Path,'home',return_value=Path(d)),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(module.main(['--target','both']),0)
            for folder in ['.agents','.claude']:
                text=(Path(d)/folder/'skills/burp-analyze/SKILL.md').read_text()
                self.assertIn(str(Path(__file__).resolve().parents[1]/'SKILL.md'),text)
                self.assertIn('127.0.0.1:8888',text)
    def test_existing_entrypoint_is_preserved_without_force(self):
        module=self.load()
        with tempfile.TemporaryDirectory() as d,patch.object(module.Path,'home',return_value=Path(d)),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            dest=Path(d)/'.agents/skills/burp-analyze/SKILL.md';dest.parent.mkdir(parents=True);dest.write_text('existing')
            with self.assertRaises(SystemExit):module.main(['--target','both'])
            self.assertEqual(dest.read_text(),'existing')
            self.assertFalse((Path(d)/'.claude/skills/burp-analyze/SKILL.md').exists())
            self.assertEqual(module.main(['--target','both','--force']),0)
            self.assertNotEqual(dest.read_text(),'existing')

if __name__=='__main__':unittest.main()
