import unittest
from unittest.mock import patch
from pathlib import Path
from scripts.local_security_audit import fixture_profile, historical_fixture_profile

class Tests(unittest.TestCase):
    def test_labeled_fixture_in_function(self):
        src=b"def test_demo():\n    key = 'synthetic-placeholder'\n"
        self.assertEqual(fixture_profile(src,2),"fixture_shaped_literal_in_test")
    def test_labeled_module_fixture(self):
        self.assertEqual(fixture_profile(b"fixture = 'demo-fixture'\n",1),"fixture_shaped_literal_outside_test_function")
    def test_ambiguous_literals(self):
        self.assertEqual(fixture_profile(b"x = ('demo-a', 'example-b')\n",1),"multiple_or_no_literals")
    def test_not_proven(self):
        self.assertEqual(fixture_profile(b"x = 'opaque-value-for-test'\n",1),"literal_not_proven_synthetic")
    def test_bad_source(self):
        self.assertEqual(fixture_profile(b"def",1),"unclassified")
    def test_invalid_path_never_reads_git(self):
        with patch("scripts.local_security_audit.git") as git:
            self.assertEqual(historical_fixture_profile(Path("."),{"file":"tests/../x.py","commit":"a"*40,"rule":"generic-api-key","line":1}),"unclassified")
            git.assert_not_called()
    def test_source_bounded(self):
        with patch("scripts.local_security_audit.git",return_value=b"1048577\n") as git:
            self.assertEqual(historical_fixture_profile(Path("."),{"file":"tests/example.py","commit":"a"*40,"rule":"generic-api-key","line":1}),"unclassified")
            self.assertEqual(git.call_count,1)
    def test_exact_historical_profile_no_source_output(self):
        src=b"def test_local():\n    key='dummy-no-real-key'\n"
        with patch("scripts.local_security_audit.git",side_effect=[str(len(src)).encode(),src]):
            result=historical_fixture_profile(Path("."),{"file":"tests/example.py","commit":"a"*40,"rule":"generic-api-key","line":2})
            self.assertEqual(result,"fixture_shaped_literal_in_test")
            self.assertNotIn("dummy",result)

if __name__=="__main__":unittest.main()
