import unittest

from Mini_AES import MiniAES


class TestMiniAES2Round(unittest.TestCase):
    def test_reference_vector_encrypt(self):
        plaintext = "1110000011110111"
        key = int("1100000011100100", 2)
        aes = MiniAES(plaintext, key)

        aes.encrypt()

        self.assertEqual(aes.ciphertext, "1000100000010110")

    def test_round_trip_encrypt_decrypt(self):
        plaintext = "1110000011110111"
        key = int("1100000011100100", 2)
        aes = MiniAES(plaintext, key)

        aes.encrypt()
        aes.decrypt()

        self.assertEqual(aes.decrypted, plaintext)


if __name__ == "__main__":
    unittest.main()


