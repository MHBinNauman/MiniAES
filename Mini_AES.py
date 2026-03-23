class MiniAES:
    def __init__(self, plaintext, key):
        self.plaintext = plaintext  # Format: 16-bit binary string --- Plaintext, Key
        self.ciphertext = ""
        self.decrypted = ""
        self.__s_box = {
            0: '1110', 1: '0100', 2: '1101', 3: '0001',
            4: '0010', 5: '1111', 6: '1011', 7: '1000',
            8: '0011', 9: '1010', 10: '0110', 11: '1100',
            12: '0101', 13: '1001', 14: '0000', 15: '0111'
        }

        self.__inv_s_box = {
            0: '1110', 1: '0011', 2: '0100', 3: '1000',
            4: '0001', 5: '1100', 6: '1010', 7: '1111',
            8: '0111', 9: '1101', 10: '1001', 11: '0110',
            12: '1011', 13: '0010', 14: '0000', 15: '0101'
        }
        # implementing key schedule

        self.K1 = ''
        self.K2 = ''

        self.K0 = format(key, '016b')   # Initial key

        # Generate K1 and K2 as lists of nibbles, then join to form 16-bit strings
        k0_nibbles = [self.K0[i:i+4] for i in range(0, 16, 4)]

        k1_n0 = format(int(k0_nibbles[0], 2) ^ int(self.__subNibbles(int(k0_nibbles[3], 2)), 2) ^ 1, '04b')
        k1_n1 = format(int(k0_nibbles[1], 2) ^ int(k1_n0, 2), '04b')
        k1_n2 = format(int(k0_nibbles[2], 2) ^ int(k1_n1, 2), '04b')
        k1_n3 = format(int(k0_nibbles[3], 2) ^ int(k1_n2, 2), '04b')
        self.K1 = k1_n0 + k1_n1 + k1_n2 + k1_n3

        k1_nibbles = [self.K1[i:i+4] for i in range(0, 16, 4)]

        k2_n0 = format(int(k1_nibbles[0], 2) ^ int(self.__subNibbles(int(k1_nibbles[3], 2)), 2) ^ 2, '04b')
        k2_n1 = format(int(k1_nibbles[1], 2) ^ int(k2_n0, 2), '04b')
        k2_n2 = format(int(k1_nibbles[2], 2) ^ int(k2_n1, 2), '04b')
        k2_n3 = format(int(k1_nibbles[3], 2) ^ int(k2_n2, 2), '04b')
        self.K2 = k2_n0 + k2_n1 + k2_n2 + k2_n3
        print("Generated Keys:")
        print("K0: ", self.K0)
        print("K1: ", self.K1)
        print("K2: ", self.K2)

    def encrypt(self):
        # Key Addition
        self.ciphertext = self.__keyAddition(self.plaintext, self.K0)
        print("Ciphertext after key addition before Round 1: ", self.ciphertext)
        # Round 1
        self.__Round1()
        # Round 2
        self.__Round2()

    def decrypt(self):
        # Key Addition
        self.decrypted = self.__keyAddition(self.ciphertext, self.K2)
        print("Plaintext after key addition before Round 1 Inverse: ", self.decrypted)
        # Round 1 Inverse
        self.__Round1_inv()
        # Round 2 Inverse
        self.__Round2_inv()

    def __keyAddition(self, input, key):
        #XOR operation between input and key
        return format(int(input, 2) ^ int(key, 2), '016b')

    def __subNibbles(self, inputNibble : int):
        #subsitution using s-box
        return self.__s_box[inputNibble]

    def __subNibbles_inv(self, inputNibble : int):
        #inverse subsitution using inverse s-box
        return self.__inv_s_box[inputNibble]

    def __shiftRows(self):
        #row shifting operation
        self.ciphertext = self.ciphertext[0:4] + self.ciphertext[12:16] + self.ciphertext[8:12] + self.ciphertext[4:8]

    def __shiftRows_inv(self):
        #inverse row shifting operation
        self.decrypted = self.decrypted[0:4] +  self.decrypted[12:16] + self.decrypted[8:12] + self.decrypted[4:8]

    def __mixColumns(self):
        #split ciphertext into nibbles
        c_nibbles = [int(self.ciphertext[i:i + 4], 2) for i in range(0, 16, 4)]
        m = [0] * 4
        #multiply using LUTS
        LUT2 = ['0000', '0010', '0100', '0110', '1000', '1010', '1100', '1110',
                '0011', '0001', '0111', '0101', '1011', '1001', '1111', '1101']
        LUT3 = ['0000', '0011', '0110', '0101', '1100', '1111', '1010', '1001',
                '1011', '1000', '1101', '1110', '0111', '0100', '0001', '0010']

        # First column
        m[0] = int(LUT3[c_nibbles[0]], 2) ^ int(LUT2[c_nibbles[1]], 2)      #addition using bitwise XOR
        m[1] = int(LUT2[c_nibbles[0]], 2) ^ int(LUT3[c_nibbles[1]], 2)      #addition using bitwise XOR

        # Second column
        m[2] = int(LUT3[c_nibbles[2]], 2) ^ int(LUT2[c_nibbles[3]], 2)      #addition using bitwise XOR
        m[3] = int(LUT2[c_nibbles[2]], 2) ^ int(LUT3[c_nibbles[3]], 2)      #addition using bitwise XOR

        #concatenate nibbles into ciphertext
        ciphertext_n0 = format(m[0], '04b')
        ciphertext_n1 = format(m[1], '04b')
        ciphertext_n2 = format(m[2], '04b')
        ciphertext_n3 = format(m[3], '04b')
        self.ciphertext = ciphertext_n0 + ciphertext_n1 + ciphertext_n2 + ciphertext_n3

    def __mixColumns_inv(self):
        # split plaintext into nibbles
        d_nibbles = [int(self.decrypted[i:i + 4], 2) for i in range(0, 16, 4)]
        m = [0] * 4
        # multiply using LUTS
        LUT2 = ['0000', '0010', '0100', '0110', '1000', '1010', '1100', '1110',
                '0011', '0001', '0111', '0101', '1011', '1001', '1111', '1101']
        LUT3 = ['0000', '0011', '0110', '0101', '1100', '1111', '1010', '1001',
                '1011', '1000', '1101', '1110', '0111', '0100', '0001', '0010']

        # First column
        m[0] = int(LUT3[d_nibbles[0]], 2) ^ int(LUT2[d_nibbles[1]], 2)  # addition using bitwise XOR
        m[1] = int(LUT2[d_nibbles[0]], 2) ^ int(LUT3[d_nibbles[1]], 2)  # addition using bitwise XOR

        # Second column
        m[2] = int(LUT3[d_nibbles[2]], 2) ^ int(LUT2[d_nibbles[3]], 2)  # addition using bitwise XOR
        m[3] = int(LUT2[d_nibbles[2]], 2) ^ int(LUT3[d_nibbles[3]], 2)  # addition using bitwise XOR

        # concatenate nibbles into ciphertext
        decrypted_n0 = format(m[0], '04b')
        decrypted_n1 = format(m[1], '04b')
        decrypted_n2 = format(m[2], '04b')
        decrypted_n3 = format(m[3], '04b')
        self.decrypted = decrypted_n0 + decrypted_n1 + decrypted_n2 + decrypted_n3

    def __Round1(self):
        #nibble substitution
        ciphertext_n0= self.__subNibbles(int(self.ciphertext[0:4], 2))
        ciphertext_n1 = self.__subNibbles(int(self.ciphertext[4:8], 2))
        ciphertext_n2 = self.__subNibbles(int(self.ciphertext[8:12], 2))
        ciphertext_n3 = self.__subNibbles(int(self.ciphertext[12:16], 2))
        self.ciphertext = ciphertext_n0 + ciphertext_n1 + ciphertext_n2 + ciphertext_n3
        print("Ciphertext after nibble substitution in Round 1: ", self.ciphertext)
        #shift rows
        self.__shiftRows()
        print("Ciphertext after shift rows in Round 1: ", self.ciphertext)
        #mix columns
        self.__mixColumns()
        print("Ciphertext after mix columns in Round 1: ", self.ciphertext)
        #key addition
        self.ciphertext = self.__keyAddition(self.ciphertext, self.K1)
        print("Ciphertext after key addition in Round 1: ", self.ciphertext)

    def __Round2(self):
        #nibble substitution
        ciphertext_n0 = self.__subNibbles(int(self.ciphertext[0:4], 2))
        ciphertext_n1 = self.__subNibbles(int(self.ciphertext[4:8], 2))
        ciphertext_n2 = self.__subNibbles(int(self.ciphertext[8:12], 2))
        ciphertext_n3 = self.__subNibbles(int(self.ciphertext[12:16], 2))
        self.ciphertext = ciphertext_n0 + ciphertext_n1 + ciphertext_n2 + ciphertext_n3
        print("Ciphertext after nibble substitution in Round 2: ", self.ciphertext)
        #shift rows
        self.__shiftRows()
        print("Ciphertext after shift rows in Round 2: ", self.ciphertext)
        #key addition
        self.ciphertext = self.__keyAddition(self.ciphertext, self.K2)
        print("Ciphertext after key addition in Round 2: ", self.ciphertext)

    def __Round1_inv(self):
        # shift rows
        self.__shiftRows_inv()
        print("Plaintext after inverse shift rows in Round 1: ", self.decrypted)
        #inverse nibble substitution
        decrypted_n0 = self.__subNibbles_inv(int(self.decrypted[0:4], 2))
        decrypted_n1 = self.__subNibbles_inv(int(self.decrypted[4:8], 2))
        decrypted_n2 = self.__subNibbles_inv(int(self.decrypted[8:12], 2))
        decrypted_n3 = self.__subNibbles_inv(int(self.decrypted[12:16], 2))
        self.decrypted = decrypted_n0 + decrypted_n1 + decrypted_n2 + decrypted_n3
        print("Plaintext after inverse nibble substitution in Round 1: ", self.decrypted)
        #key addition
        self.decrypted = self.__keyAddition(self.decrypted, self.K1)
        print("Plaintext after key addition in Round 1: ", self.decrypted)

    def __Round2_inv(self):
        # mix columns
        self.__mixColumns_inv()
        print("Plaintext after inverse mix columns in Round 2: ", self.decrypted)
        # shift rows
        self.__shiftRows_inv()
        print("Plaintext after inverse shift rows in Round 2: ", self.decrypted)
        # inverse nibble substitution
        decrypted_n0 = self.__subNibbles_inv(int(self.decrypted[0:4], 2))
        decrypted_n1 = self.__subNibbles_inv(int(self.decrypted[4:8], 2))
        decrypted_n2 = self.__subNibbles_inv(int(self.decrypted[8:12], 2))
        decrypted_n3 = self.__subNibbles_inv(int(self.decrypted[12:16], 2))
        self.decrypted = decrypted_n0 + decrypted_n1 + decrypted_n2 + decrypted_n3
        print("Plaintext after inverse nibble substitution in Round 2: ", self.decrypted)
        # key addition
        self.decrypted = self.__keyAddition(self.decrypted, self.K0)
        print("Plaintext after key addition in Round 2: ", self.decrypted)

def main():
    # Example 16-bit plaintext and key
    plaintext = '1110000011110111'  # 16-bit binary string
    key = 0b1100000011100100        # 16-bit integer key

    # Initialize MiniAES with plaintext and key
    aes = MiniAES(plaintext, key)

    # Encrypt the plaintext
    aes.encrypt()

    # Print the resulting ciphertext
    print("Ciphertext:", aes.ciphertext)

    # Decrypt the ciphertext
    aes.decrypt()
    # Print the resulting plaintext
    print("Decrypted:", aes.decrypted)
    # Print the original plaintext for comparison
    print("Original Plaintext:", plaintext)

if __name__ == "__main__":
    main()
