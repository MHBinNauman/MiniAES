import unittest

from mini_aes_square_attack import (
    MiniAES,
    generate_delta_set,
    recover_k4_nibble,
)


class TestMiniAESSquareAttack(unittest.TestCase):
    def test_round_trip_4_round_variant(self):
        key = int("1100000011100100", 2)
        plaintext = "1010001101010110"
        aes = MiniAES(key)

        ciphertext = aes.encrypt(plaintext)
        decrypted = aes.decrypt(ciphertext)

        self.assertEqual(decrypted, plaintext)

    def test_square_attack_candidates_include_real_k4_nibbles(self):
        key = int("1100000011100100", 2)
        aes = MiniAES(key)

        plaintexts = generate_delta_set(variable_nibble_pos=0, fixed_nibble_values=(0xA, 0xB, 0xC))
        ciphertexts = [aes.encrypt(pt) for pt in plaintexts]

        candidates = recover_k4_nibble(aes, ciphertexts)
        actual_k4_nibbles = [int(aes.K4[i:i + 4], 2) for i in range(0, 16, 4)]

        for idx in range(4):
            self.assertIn(actual_k4_nibbles[idx], candidates[idx])


if __name__ == "__main__":
    unittest.main()

