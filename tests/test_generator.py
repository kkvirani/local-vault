"""Tests for CSPRNG password & offline diceware passphrase generation."""

from __future__ import annotations

import string
import unittest

from vault_core.generator import (
    estimate_entropy_bits,
    generate_passphrase,
    generate_password,
    strength_label,
)
from vault_core.wordlist import WORDLIST


class TestGenerator(unittest.TestCase):
    def test_wordlist_uniqueness(self):
        self.assertGreaterEqual(len(WORDLIST), 1000)
        self.assertEqual(len(WORDLIST), len(set(WORDLIST)))

    def test_random_password_guarantees_classes(self):
        for _ in range(25):
            pw = generate_password(length=20, upper=True, lower=True, digits=True, symbols=True)
            self.assertEqual(len(pw), 20)
            self.assertTrue(any(c in string.ascii_uppercase for c in pw))
            self.assertTrue(any(c in string.ascii_lowercase for c in pw))
            self.assertTrue(any(c in string.digits for c in pw))
            self.assertTrue(any(not c.isalnum() for c in pw))

    def test_exclude_ambiguous(self):
        pw = generate_password(length=64, exclude_ambiguous=True)
        for ch in "O0Il1|`'\"":
            self.assertNotIn(ch, pw)

    def test_passphrase_structure(self):
        phrase = generate_passphrase(words=5, separator="-", capitalize=True, include_number=True)
        parts = phrase.split("-")
        self.assertEqual(len(parts), 5)
        self.assertTrue(any(ch.isdigit() for ch in phrase))
        self.assertTrue(all(p[0].isupper() for p in parts))

    def test_entropy_estimator(self):
        weak = estimate_entropy_bits("abc")
        strong = estimate_entropy_bits(generate_password(length=20))
        self.assertEqual(strength_label(weak), "Weak")
        self.assertEqual(strength_label(strong), "Very Strong")


if __name__ == "__main__":
    unittest.main()
