import tempfile
import unittest
from pathlib import Path
import verify_native_log_privacy as gate

class GateTests(unittest.TestCase):
    def fixture(self, root):
        for name, markers in gate.TARGETS.items():
            # Minimal safe fixture, with balanced native call expressions.
            text = "\n".join(m + (' 1);' if m.count(chr(34)) % 2 == 0 and m.endswith(',') else '", 1);' if m.count(chr(34)) % 2 else '') for m in markers)
            (root / name).write_text(text)

    def test_redacted_fixture(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.fixture(root)
            self.assertEqual(gate.check(root), [])

    def test_each_known_sensitive_argument(self):
        cases = [
            ('rn-completion.cpp', 'LOG_INFO("%s", ss.str().c_str());'),
            ('rn-completion.cpp', 'LOG_VERBOSE("%s", tokens_to_str(ctx,a,b).c_str());'),
            ('rn-completion.cpp', 'LOG_ERROR("%s", e.what());'),
            ('rn-mtmd.hpp', 'LOG_VERBOSE("%s", media_path.substr(0,50).c_str());'),
            ('rn-mtmd.hpp', 'LOG_INFO("%s", full_prompt.c_str());'),
            ('rn-mtmd.hpp', 'LOG_INFO("%s", hash.c_str());'),
            ('rn-mtmd.hpp', 'LOG_ERROR("%s", mmproj_path.c_str());'),
        ]
        for name, call in cases:
            with self.subTest(call=call), tempfile.TemporaryDirectory() as d:
                root = Path(d)
                self.fixture(root)
                with (root / name).open('a') as f:
                    f.write('\n' + call + '\n')
                self.assertTrue(any('sensitive log argument' in x for x in gate.check(root)))

    def test_missing_marker_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.fixture(root)
            (root / 'rn-mtmd.hpp').write_text('')
            self.assertTrue(gate.check(root))

    def test_parser_nested_balanced(self):
        self.assertEqual(list(gate.log_calls('LOG_INFO("x ) (", fn(1, 2));')),
                         ['LOG_INFO("x ) (", fn(1, 2))'])

    def test_unbalanced_rejected(self):
        with self.assertRaises(ValueError):
            list(gate.log_calls('LOG_INFO("x"'))

if __name__ == '__main__':
    unittest.main()
