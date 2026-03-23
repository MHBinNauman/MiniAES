import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
from typing import List, Tuple


class MiniAES:
    """A tiny 16-bit, 4-round AES-like cipher for learning (encrypt/decrypt + key schedule)."""

    def __init__(self, key: int):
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

        self.K0 = format(key, '016b')
        self.K1, self.K2, self.K3, self.K4 = self.__generate_round_keys()

    def __generate_round_keys(self) -> Tuple[str, str, str, str]:
        k0_nibbles = [int(self.K0[i:i + 4], 2) for i in range(0, 16, 4)]

        k1_n0 = k0_nibbles[0] ^ int(self.__subNibbles(k0_nibbles[3]), 2) ^ 1
        k1_n1 = k0_nibbles[1] ^ k1_n0
        k1_n2 = k0_nibbles[2] ^ k1_n1
        k1_n3 = k0_nibbles[3] ^ k1_n2
        K1 = ''.join(format(n, '04b') for n in [k1_n0, k1_n1, k1_n2, k1_n3])

        k1_nibbles = [int(K1[i:i + 4], 2) for i in range(0, 16, 4)]
        k2_n0 = k1_nibbles[0] ^ int(self.__subNibbles(k1_nibbles[3]), 2) ^ 2
        k2_n1 = k1_nibbles[1] ^ k2_n0
        k2_n2 = k1_nibbles[2] ^ k2_n1
        k2_n3 = k1_nibbles[3] ^ k2_n2
        K2 = ''.join(format(n, '04b') for n in [k2_n0, k2_n1, k2_n2, k2_n3])

        k2_nibbles = [int(K2[i:i + 4], 2) for i in range(0, 16, 4)]
        k3_n0 = k2_nibbles[0] ^ int(self.__subNibbles(k2_nibbles[3]), 2) ^ 4
        k3_n1 = k2_nibbles[1] ^ k3_n0
        k3_n2 = k2_nibbles[2] ^ k3_n1
        k3_n3 = k2_nibbles[3] ^ k3_n2
        K3 = ''.join(format(n, '04b') for n in [k3_n0, k3_n1, k3_n2, k3_n3])

        k3_nibbles = [int(K3[i:i + 4], 2) for i in range(0, 16, 4)]
        k4_n0 = k3_nibbles[0] ^ int(self.__subNibbles(k3_nibbles[3]), 2) ^ 8
        k4_n1 = k3_nibbles[1] ^ k4_n0
        k4_n2 = k3_nibbles[2] ^ k4_n1
        k4_n3 = k3_nibbles[3] ^ k4_n2
        K4 = ''.join(format(n, '04b') for n in [k4_n0, k4_n1, k4_n2, k4_n3])

        return K1, K2, K3, K4

    def __keyAddition(self, input_bits: str, key_bits: str) -> str:
        return format(int(input_bits, 2) ^ int(key_bits, 2), '016b')

    def __subNibbles(self, nibble_val: int) -> str:
        return self.__s_box[nibble_val]

    def __invSubNibbles(self, nibble_val: int) -> str:
        return self.__inv_s_box[nibble_val]

    def _apply_sbox_to_state(self, state16: str) -> str:
        return ''.join(self.__subNibbles(int(state16[i:i + 4], 2)) for i in range(0, 16, 4))

    def _apply_inv_sbox_to_state(self, state16: str) -> str:
        return ''.join(self.__invSubNibbles(int(state16[i:i + 4], 2)) for i in range(0, 16, 4))

    def _shiftrows(self, state16: str) -> str:
        return state16[0:4] + state16[12:16] + state16[8:12] + state16[4:8]

    def _mixcolumns(self, state16: str) -> str:
        c_nibbles = [int(state16[i:i + 4], 2) for i in range(0, 16, 4)]
        LUT2 = [0, 2, 4, 6, 8, 10, 12, 14, 3, 1, 7, 5, 11, 9, 15, 13]
        LUT3 = [0, 3, 6, 5, 12, 15, 10, 9, 11, 8, 13, 14, 7, 4, 1, 2]

        m = [0] * 4
        m[0] = LUT3[c_nibbles[0]] ^ LUT2[c_nibbles[1]]
        m[1] = LUT2[c_nibbles[0]] ^ LUT3[c_nibbles[1]]
        m[2] = LUT3[c_nibbles[2]] ^ LUT2[c_nibbles[3]]
        m[3] = LUT2[c_nibbles[2]] ^ LUT3[c_nibbles[3]]
        return ''.join(format(x, '04b') for x in m)

    _mixcolumns_inv = _mixcolumns

    def encrypt(self, plaintext: str) -> str:
        state = self.__keyAddition(plaintext, self.K0)

        for round_key in [self.K1, self.K2, self.K3]:
            state = self._apply_sbox_to_state(state)
            state = self._shiftrows(state)
            state = self._mixcolumns(state)
            state = self.__keyAddition(state, round_key)

        state = self._apply_sbox_to_state(state)
        state = self._shiftrows(state)
        state = self.__keyAddition(state, self.K4)

        return state

    def decrypt(self, ciphertext: str) -> str:
        state = self.__keyAddition(ciphertext, self.K4)
        state = self._shiftrows(state)
        state = self._apply_inv_sbox_to_state(state)

        for round_key in [self.K3, self.K2, self.K1]:
            state = self.__keyAddition(state, round_key)
            state = self._mixcolumns_inv(state)
            state = self._shiftrows(state)
            state = self._apply_inv_sbox_to_state(state)

        state = self.__keyAddition(state, self.K0)
        return state


def generate_delta_set(variable_nibble_pos: int, fixed_nibble_values: Tuple[int, int, int]) -> List[str]:
    plaintexts = []
    fixed_vals_cycle = iter(fixed_nibble_values)

    for varying_value in range(16):
        nibbles_for_this_plaintext = [0, 0, 0, 0]
        for i in range(4):
            if i == variable_nibble_pos:
                nibbles_for_this_plaintext[i] = varying_value
            else:
                nibbles_for_this_plaintext[i] = next(fixed_vals_cycle)
        fixed_vals_cycle = iter(fixed_nibble_values)
        plaintexts.append(''.join(format(n, '04b') for n in nibbles_for_this_plaintext))
    return plaintexts


def partial_decrypt_round4_inverse(aes_instance: MiniAES, ciphertext: str, guessed_k4_nibble: str) -> str:
    state_after_xor_k4 = format(int(ciphertext, 2) ^ int(guessed_k4_nibble, 2), '016b')
    state_after_inv_shiftrows = aes_instance._shiftrows(state_after_xor_k4)
    state_after_inv_sbox = aes_instance._apply_inv_sbox_to_state(state_after_inv_shiftrows)
    return state_after_inv_sbox


def recover_k4_nibble(aes_instance: MiniAES, ciphertexts_from_delta_set: List[str]) -> List[List[int]]:
    candidates_per_k4_nibble_pos: List[List[int]] = [[] for _ in range(4)]

    for k4_nibble_pos_to_guess in range(4):
        for guessed_value in range(16):
            temp_k4_guess = ['0000'] * 4
            temp_k4_guess[k4_nibble_pos_to_guess] = format(guessed_value, '04b')
            full_guessed_k4_str = ''.join(temp_k4_guess)

            r_states_collection: List[str] = [
                partial_decrypt_round4_inverse(aes_instance, ct, full_guessed_k4_str)
                for ct in ciphertexts_from_delta_set
            ]

            xor_sum_per_nibble_in_r_states = [0, 0, 0, 0]
            for r_state in r_states_collection:
                for nibble_index in range(4):
                    nibble_val = int(r_state[nibble_index * 4:(nibble_index + 1) * 4], 2)
                    xor_sum_per_nibble_in_r_states[nibble_index] ^= nibble_val

            if any(xor_sum == 0 for xor_sum in xor_sum_per_nibble_in_r_states):
                candidates_per_k4_nibble_pos[k4_nibble_pos_to_guess].append(guessed_value)

        candidates_per_k4_nibble_pos[k4_nibble_pos_to_guess].sort()

    return candidates_per_k4_nibble_pos


def intersect_candidate_lists(list1: List[List[int]], list2: List[List[int]]) -> List[List[int]]:
    intersected_candidates = []
    for nibble_pos in range(4):
        common_candidates = sorted(list(set(list1[nibble_pos]) & set(list2[nibble_pos])))
        intersected_candidates.append(common_candidates)
    return intersected_candidates


class SquareAttackGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Mini-AES Square Attack")
        self.root.geometry("950x750")
        
        # Main container
        main_frame = ttk.Frame(root, padding=10)
        main_frame.pack(fill='both', expand=True)
        
        # Title
        title = ttk.Label(main_frame, text="Mini-AES Square Attack Demo", 
                         font=('Arial', 16, 'bold'))
        title.pack(pady=10)
        
        # Configuration frame
        config_frame = ttk.LabelFrame(main_frame, text="Attack Configuration", padding=15)
        config_frame.pack(fill='x', padx=10, pady=10)
        
        # Master Key
        key_frame = ttk.Frame(config_frame)
        key_frame.pack(fill='x', pady=5)
        ttk.Label(key_frame, text="Master Key (16-bit binary or decimal):", 
                 width=35).pack(side='left')
        self.key_entry = ttk.Entry(key_frame, width=30)
        self.key_entry.insert(0, "1100000011100100")
        self.key_entry.pack(side='left', padx=5)
        
        # Variable Nibble Position
        var_frame = ttk.Frame(config_frame)
        var_frame.pack(fill='x', pady=5)
        ttk.Label(var_frame, text="Variable Nibble Position (0-3):", 
                 width=35).pack(side='left')
        self.var_nibble_entry = ttk.Entry(var_frame, width=30)
        self.var_nibble_entry.insert(0, "0")
        self.var_nibble_entry.pack(side='left', padx=5)
        
        # Fixed Nibbles Set 1
        set1_frame = ttk.Frame(config_frame)
        set1_frame.pack(fill='x', pady=5)
        ttk.Label(set1_frame, text="Fixed Nibbles Set 1 (hex, e.g., A,B,C):", 
                 width=35).pack(side='left')
        self.fixed_set1_entry = ttk.Entry(set1_frame, width=30)
        self.fixed_set1_entry.insert(0, "A,B,C")
        self.fixed_set1_entry.pack(side='left', padx=5)
        
        # Fixed Nibbles Set 2
        set2_frame = ttk.Frame(config_frame)
        set2_frame.pack(fill='x', pady=5)
        ttk.Label(set2_frame, text="Fixed Nibbles Set 2 (hex, e.g., 1,2,3):", 
                 width=35).pack(side='left')
        self.fixed_set2_entry = ttk.Entry(set2_frame, width=30)
        self.fixed_set2_entry.insert(0, "1,2,3")
        self.fixed_set2_entry.pack(side='left', padx=5)
        
        # Button frame
        button_frame = ttk.Frame(config_frame)
        button_frame.pack(pady=15)
        
        ttk.Button(button_frame, text="Run Square Attack", 
                  command=self.run_attack, width=20).pack(side='left', padx=5)
        ttk.Button(button_frame, text="Clear Results", 
                  command=self.clear_results, width=20).pack(side='left', padx=5)
        
        # Results frame
        results_frame = ttk.LabelFrame(main_frame, text="Attack Results", padding=10)
        results_frame.pack(fill='both', expand=True, padx=10, pady=10)
        
        # Add scrolled text with better formatting
        self.results_text = scrolledtext.ScrolledText(results_frame, 
                                                      height=30, 
                                                      width=110,
                                                      font=('Courier', 9),
                                                      wrap=tk.WORD)
        self.results_text.pack(fill='both', expand=True)
        
        # Configure text tags for colored output
        self.results_text.tag_configure('header', font=('Courier', 10, 'bold'))
        self.results_text.tag_configure('success', foreground='green', font=('Courier', 9, 'bold'))
        self.results_text.tag_configure('failure', foreground='red', font=('Courier', 9, 'bold'))
        self.results_text.tag_configure('info', foreground='blue')
        self.results_text.tag_configure('key', foreground='purple', font=('Courier', 9, 'bold'))
    
    def clear_results(self):
        self.results_text.delete(1.0, tk.END)
    
    def log(self, text, tag=None):
        if tag:
            self.results_text.insert(tk.END, text, tag)
        else:
            self.results_text.insert(tk.END, text)
        self.results_text.see(tk.END)
        self.root.update_idletasks()
    
    def run_attack(self):
        try:
            # Clear previous results
            self.clear_results()
            
            # Parse inputs
            key_str = self.key_entry.get().strip()
            if all(c in '01' for c in key_str):
                key = int(key_str, 2)
            else:
                key = int(key_str)
            
            if key < 0 or key > 65535:
                raise ValueError("Key must be a 16-bit value (0-65535)")
            
            var_pos = int(self.var_nibble_entry.get().strip())
            if var_pos not in [0, 1, 2, 3]:
                raise ValueError("Variable nibble position must be 0-3")
            
            fixed_set1_str = self.fixed_set1_entry.get().strip()
            fixed_set1 = tuple(int(x.strip(), 16) for x in fixed_set1_str.split(','))
            if len(fixed_set1) != 3:
                raise ValueError("Fixed set 1 must have exactly 3 nibbles")
            
            fixed_set2_str = self.fixed_set2_entry.get().strip()
            fixed_set2 = tuple(int(x.strip(), 16) for x in fixed_set2_str.split(','))
            if len(fixed_set2) != 3:
                raise ValueError("Fixed set 2 must have exactly 3 nibbles")
            
            # Start attack
            self.log("═" * 80 + "\n", 'header')
            self.log("       MINI-AES SQUARE ATTACK DEMONSTRATION\n", 'header')
            self.log("═" * 80 + "\n\n", 'header')
            
            # Initialize AES
            aes = MiniAES(key)
            actual_k4_nibbles = [int(aes.K4[i:i + 4], 2) for i in range(0, 16, 4)]
            
            self.log(f"Master Key (K0):         {aes.K0} (decimal: {key})\n", 'info')
            self.log(f"Target Round Key (K4):   {aes.K4}\n", 'key')
            self.log(f"Target K4 Nibbles:       {actual_k4_nibbles}\n\n", 'key')
            
            self.log("Configuration:\n", 'header')
            self.log(f"  • Variable Nibble Position: {var_pos}\n")
            self.log(f"  • Fixed Nibbles Set 1: {list(fixed_set1)}\n")
            self.log(f"  • Fixed Nibbles Set 2: {list(fixed_set2)}\n\n")
            
            # Generate Delta Set 1
            self.log("─" * 80 + "\n")
            self.log("Step 1: Generating Delta Set 1...\n", 'header')
            plaintexts_set1 = generate_delta_set(var_pos, fixed_set1)
            self.log(f"  ✓ Generated {len(plaintexts_set1)} plaintexts\n")
            self.log("  ✓ Encrypting plaintexts...\n")
            ciphertexts_set1 = [aes.encrypt(ptext) for ptext in plaintexts_set1]
            self.log(f"  ✓ Obtained {len(ciphertexts_set1)} ciphertexts\n\n")
            
            # Generate Delta Set 2
            self.log("Step 2: Generating Delta Set 2...\n", 'header')
            plaintexts_set2 = generate_delta_set(var_pos, fixed_set2)
            self.log(f"  ✓ Generated {len(plaintexts_set2)} plaintexts\n")
            self.log("  ✓ Encrypting plaintexts...\n")
            ciphertexts_set2 = [aes.encrypt(ptext) for ptext in plaintexts_set2]
            self.log(f"  ✓ Obtained {len(ciphertexts_set2)} ciphertexts\n\n")
            
            # Attack on Set 1
            self.log("─" * 80 + "\n")
            self.log("Step 3: Running Square Attack on Delta Set 1...\n", 'header')
            self.log("  Testing all 16 possible values for each K4 nibble...\n")
            candidates_set1 = recover_k4_nibble(aes, ciphertexts_set1)
            self.log("\n  Results from Set 1:\n", 'info')
            for i, c in enumerate(candidates_set1):
                match = "✓" if actual_k4_nibbles[i] in c else "✗"
                self.log(f"    {match} K4 Nibble {i}: {c} ({len(c)} candidates)\n")
            
            # Attack on Set 2
            self.log("\n")
            self.log("Step 4: Running Square Attack on Delta Set 2...\n", 'header')
            self.log("  Testing all 16 possible values for each K4 nibble...\n")
            candidates_set2 = recover_k4_nibble(aes, ciphertexts_set2)
            self.log("\n  Results from Set 2:\n", 'info')
            for i, c in enumerate(candidates_set2):
                match = "✓" if actual_k4_nibbles[i] in c else "✗"
                self.log(f"    {match} K4 Nibble {i}: {c} ({len(c)} candidates)\n")
            
            # Intersection
            self.log("\n" + "─" * 80 + "\n")
            self.log("Step 5: Intersecting Candidates (Removing False Positives)...\n", 'header')
            final_candidates = intersect_candidate_lists(candidates_set1, candidates_set2)
            self.log("\n  Final Candidates:\n", 'info')
            for i, c in enumerate(final_candidates):
                match = "✓" if actual_k4_nibbles[i] in c else "✗"
                self.log(f"    {match} K4 Nibble {i}: {c} ({len(c)} candidate(s))\n")
            
            # Final verdict
            attack_succeeded = all(actual_k4_nibbles[i] in final_candidates[i] for i in range(4))
            
            self.log("\n" + "═" * 80 + "\n")
            if attack_succeeded:
                self.log("✓ ATTACK SUCCESSFUL!\n", 'success')
                self.log("  All K4 nibbles were successfully recovered!\n", 'success')
                recovered_k4 = ''.join(format(final_candidates[i][0] if len(final_candidates[i]) == 1 
                                              else actual_k4_nibbles[i], '04b') for i in range(4))
                self.log(f"  Recovered K4: {recovered_k4}\n", 'success')
            else:
                self.log("✗ ATTACK FAILED\n", 'failure')
                self.log("  Some K4 nibbles were not recovered.\n", 'failure')
            
            self.log("═" * 80 + "\n")
            
        except Exception as e:
            messagebox.showerror("Error", f"Attack failed: {str(e)}")
            self.log(f"\n✗ Error: {str(e)}\n", 'failure')


if __name__ == "__main__":
    root = tk.Tk()
    app = SquareAttackGUI(root)
    root.mainloop()