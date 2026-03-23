import tkinter as tk
from tkinter import messagebox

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

    def encrypt(self):
        # Key Addition
        self.ciphertext = self.__keyAddition(self.plaintext, self.K0)
        # Round 1
        self.__Round1()
        # Round 2
        self.__Round2()

    def decrypt(self):
        # Key Addition
        self.decrypted = self.__keyAddition(self.ciphertext, self.K2)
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
        #shift rows
        self.__shiftRows()
        #mix columns
        self.__mixColumns()
        #key addition
        self.ciphertext = self.__keyAddition(self.ciphertext, self.K1)

    def __Round2(self):
        #nibble substitution
        ciphertext_n0 = self.__subNibbles(int(self.ciphertext[0:4], 2))
        ciphertext_n1 = self.__subNibbles(int(self.ciphertext[4:8], 2))
        ciphertext_n2 = self.__subNibbles(int(self.ciphertext[8:12], 2))
        ciphertext_n3 = self.__subNibbles(int(self.ciphertext[12:16], 2))
        self.ciphertext = ciphertext_n0 + ciphertext_n1 + ciphertext_n2 + ciphertext_n3
        #shift rows
        self.__shiftRows()
        #key addition
        self.ciphertext = self.__keyAddition(self.ciphertext, self.K2)

    def __Round1_inv(self):
        # shift rows
        self.__shiftRows_inv()
        #inverse nibble substitution
        decrypted_n0 = self.__subNibbles_inv(int(self.decrypted[0:4], 2))
        decrypted_n1 = self.__subNibbles_inv(int(self.decrypted[4:8], 2))
        decrypted_n2 = self.__subNibbles_inv(int(self.decrypted[8:12], 2))
        decrypted_n3 = self.__subNibbles_inv(int(self.decrypted[12:16], 2))
        self.decrypted = decrypted_n0 + decrypted_n1 + decrypted_n2 + decrypted_n3
        #key addition
        self.decrypted = self.__keyAddition(self.decrypted, self.K1)

    def __Round2_inv(self):
        # mix columns
        self.__mixColumns_inv()
        # shift rows
        self.__shiftRows_inv()
        # inverse nibble substitution
        decrypted_n0 = self.__subNibbles_inv(int(self.decrypted[0:4], 2))
        decrypted_n1 = self.__subNibbles_inv(int(self.decrypted[4:8], 2))
        decrypted_n2 = self.__subNibbles_inv(int(self.decrypted[8:12], 2))
        decrypted_n3 = self.__subNibbles_inv(int(self.decrypted[12:16], 2))
        self.decrypted = decrypted_n0 + decrypted_n1 + decrypted_n2 + decrypted_n3
        # key addition
        self.decrypted = self.__keyAddition(self.decrypted, self.K0)

class MiniAESGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("MiniAES Encryption/Decryption")

        # Plaintext input
        self.plaintext_label = tk.Label(root, text="Plaintext (16-bit binary):")
        self.plaintext_label.pack()
        self.plaintext_entry = tk.Entry(root, width=40)
        self.plaintext_entry.pack()

        # Key input
        self.key_label = tk.Label(root, text="Key (16-bit binary):")
        self.key_label.pack()
        self.key_entry = tk.Entry(root, width=20)
        self.key_entry.pack()

        # Encrypt button
        self.encrypt_button = tk.Button(root, text="Encrypt", command=self.encrypt)
        self.encrypt_button.pack()

        # Ciphertext display
        self.ciphertext_label = tk.Label(root, text="Ciphertext:")
        self.ciphertext_label.pack()
        self.ciphertext_display = tk.Label(root, text="", bg="lightgray", width=20)
        self.ciphertext_display.pack()

        # Decrypt button
        self.decrypt_button = tk.Button(root, text="Decrypt", command=self.decrypt)
        self.decrypt_button.pack()

        # Decrypted display
        self.decrypted_label = tk.Label(root, text="Decrypted:")
        self.decrypted_label.pack()
        self.decrypted_display = tk.Label(root, text="", bg="lightgray", width=20)
        self.decrypted_display.pack()

        # Clear button
        self.clear_button = tk.Button(root, text="Clear", command=self.clear)
        self.clear_button.pack()

        self.aes = None

    def encrypt(self):
        plaintext = self.plaintext_entry.get()
        key_str = self.key_entry.get()

        if len(plaintext) != 16 or not all(c in '01' for c in plaintext):
            messagebox.showerror("Error", "Plaintext must be a 16-bit binary string.")
            return

        if len(key_str) != 16 or not all(c in '01' for c in key_str):
            messagebox.showerror("Error", "Key must be a 16-bit binary string.")
            return

        key = int(key_str, 2)
        self.aes = MiniAES(plaintext, key)
        self.aes.encrypt()
        self.ciphertext_display.config(text=self.aes.ciphertext)

    def decrypt(self):
        if self.aes is None or self.aes.ciphertext == "":
            messagebox.showerror("Error", "Please encrypt first.")
            return

        self.aes.decrypt()
        self.decrypted_display.config(text=self.aes.decrypted)

    def clear(self):
        self.plaintext_entry.delete(0, tk.END)
        self.key_entry.delete(0, tk.END)
        self.ciphertext_display.config(text="")
        self.decrypted_display.config(text="")
        self.aes = None

def main():
    root = tk.Tk()
    gui = MiniAESGUI(root)
    root.mainloop()

if __name__ == "__main__":
    main()
