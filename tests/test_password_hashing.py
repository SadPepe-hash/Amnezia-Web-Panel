"""Versioned PBKDF2 hashes: legacy hashes work and are upgraded on login."""
import hashlib
import secrets
import unittest

import app as panel


class PasswordHashTests(unittest.TestCase):
    def test_new_hash_uses_the_current_cost_and_verifies(self):
        stored = panel.hash_password('correct horse')
        self.assertEqual(stored.count('$'), 2)
        self.assertIn(f'${panel.PBKDF2_ITERATIONS}$', stored)
        self.assertTrue(panel.verify_password('correct horse', stored))
        self.assertFalse(panel.verify_password('wrong', stored))
        self.assertFalse(panel.password_needs_rehash(stored))

    def test_legacy_hash_still_verifies_and_needs_rehash(self):
        salt = secrets.token_hex(16)
        digest = hashlib.pbkdf2_hmac(
            'sha256', b'legacy', salt.encode(), panel.PBKDF2_LEGACY_ITERATIONS).hex()
        legacy = f'{salt}${digest}'
        self.assertTrue(panel.verify_password('legacy', legacy))
        self.assertTrue(panel.password_needs_rehash(legacy))

    def test_bad_hashes_are_rejected(self):
        for value in ('', 'x', 'a$b$c$d', 'salt$not-a-number$00',
                      'salt$0$00', 'salt$999999999$00', None):
            with self.subTest(value=value):
                self.assertFalse(panel.verify_password('pw', value))


if __name__ == '__main__':
    unittest.main()
