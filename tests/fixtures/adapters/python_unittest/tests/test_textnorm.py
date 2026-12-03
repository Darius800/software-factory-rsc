import unittest

from textnorm import normalize


class NormalizeTests(unittest.TestCase):
    def test_trims_and_lowers(self):
        self.assertEqual(normalize("  HeLLo "), "hello")

    def test_rejects_non_string(self):
        with self.assertRaises(TypeError):
            normalize(5)
