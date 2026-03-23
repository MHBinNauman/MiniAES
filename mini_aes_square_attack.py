from typing import List, Tuple

class MiniAES:
    """A tiny 16-bit, 4-round AES-like cipher for learning (encrypt/decrypt + key schedule)."""

    def __init__(self, key: int):
        # S-box: Our lookup table for scrambling nibbles
        self.__s_box = {
            0: '1110', 1: '0100', 2: '1101', 3: '0001',
            4: '0010', 5: '1111', 6: '1011', 7: '1000',
            8: '0011', 9: '1010', 10: '0110', 11: '1100',
            12: '0101', 13: '1001', 14: '0000', 15: '0111'
        }
        # Inverse S-box for unscrambling
        self.__inv_s_box = {
            0: '1110', 1: '0011', 2: '0100', 3: '1000',
            4: '0001', 5: '1100', 6: '1010', 7: '1111',
            8: '0111', 9: '1101', 10: '1001', 11: '0110',
            12: '1011', 13: '0010', 14: '0000', 15: '0101'
        }

        self.K0 = format(key, '016b')  # Master key as a 16-bit string
        self.K1, self.K2, self.K3, self.K4 = self.__generate_round_keys()  # All our round keys

    def __generate_round_keys(self) -> Tuple[str, str, str, str, str]:
        """Makes K1, K2, K3, K4 from the master key."""
        k0_nibbles = [int(self.K0[i:i + 4], 2) for i in range(0, 16, 4)]

        # Building K1, K2, K3, K4 - each uses a S-box output from the previous key's last nibble, plus a round constant.
        # This creates a "chain" of keys.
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
        """XORs the data with a round key."""
        return format(int(input_bits, 2) ^ int(key_bits, 2), '016b')

    def __subNibbles(self, nibble_val: int) -> str:
        """Looks up a 4-bit nibble in the S-box."""
        return self.__s_box[nibble_val]

    def __invSubNibbles(self, nibble_val: int) -> str:
        """Looks up a 4-bit nibble in the inverse S-box."""
        return self.__inv_s_box[nibble_val]

    def _apply_sbox_to_state(self, state16: str) -> str:
        """Applies S-box to each 4-bit part of the state."""
        return ''.join(self.__subNibbles(int(state16[i:i + 4], 2)) for i in range(0, 16, 4))

    def _apply_inv_sbox_to_state(self, state16: str) -> str:
        """Applies inverse S-box to each 4-bit part of the state."""
        return ''.join(self.__invSubNibbles(int(state16[i:i + 4], 2)) for i in range(0, 16, 4))

    def _shiftrows(self, state16: str) -> str:
        """Jumbles the nibbles around (like AES ShiftRows)."""
        return state16[0:4] + state16[12:16] + state16[8:12] + state16[4:8]

    def _mixcolumns(self, state16: str) -> str:
        """Mixes up columns using multiplication in a finite field."""
        c_nibbles = [int(state16[i:i + 4], 2) for i in range(0, 16, 4)]
        LUT2 = [0, 2, 4, 6, 8, 10, 12, 14, 3, 1, 7, 5, 11, 9, 15, 13]
        LUT3 = [0, 3, 6, 5, 12, 15, 10, 9, 11, 8, 13, 14, 7, 4, 1, 2]

        m = [0] * 4
        m[0] = LUT3[c_nibbles[0]] ^ LUT2[c_nibbles[1]]
        m[1] = LUT2[c_nibbles[0]] ^ LUT3[c_nibbles[1]]
        m[2] = LUT3[c_nibbles[2]] ^ LUT2[c_nibbles[3]]
        m[3] = LUT2[c_nibbles[2]] ^ LUT3[c_nibbles[3]]
        return ''.join(format(x, '04b') for x in m)

    _mixcolumns_inv = _mixcolumns # MixColumns is its own inverse here

    def encrypt(self, plaintext: str) -> str:
        """Encrypts a 16-bit plaintext over 4 rounds."""
        state = self.__keyAddition(plaintext, self.K0)

        # Round 1, 2, 3: SubBytes -> ShiftRows -> MixColumns -> AddRoundKey
        for round_key in [self.K1, self.K2, self.K3]:
            state = self._apply_sbox_to_state(state)
            state = self._shiftrows(state)
            state = self._mixcolumns(state)
            state = self.__keyAddition(state, round_key)

        # Final Round (4): SubBytes -> ShiftRows -> AddRoundKey (no MixColumns)
        state = self._apply_sbox_to_state(state)
        state = self._shiftrows(state)
        state = self.__keyAddition(state, self.K4)

        return state

    def decrypt(self, ciphertext: str) -> str:
        """Decrypts a 16-bit ciphertext over 4 rounds."""
        # Inverse of Round 4
        state = self.__keyAddition(ciphertext, self.K4)
        state = self._shiftrows(state)
        state = self._apply_inv_sbox_to_state(state)

        # Inverse of Round 3, 2, 1: Inverse AddRoundKey -> Inverse MixColumns -> Inverse ShiftRows -> Inverse SubBytes
        for round_key in [self.K3, self.K2, self.K1]:
            state = self.__keyAddition(state, round_key)
            state = self._mixcolumns_inv(state)
            state = self._shiftrows(state)
            state = self._apply_inv_sbox_to_state(state)

        # Inverse of initial Key Addition
        state = self.__keyAddition(state, self.K0)
        return state


# --- Square Attack Implementation ---

def generate_delta_set(variable_nibble_pos: int, fixed_nibble_values: Tuple[int, int, int]) -> List[str]:
    """Creates 16 plaintexts where one nibble varies (0-15) and others are fixed."""
    plaintexts = []
    # Make sure we reset our fixed values for each plaintext
    fixed_vals_cycle = iter(fixed_nibble_values)

    for varying_value in range(16):
        nibbles_for_this_plaintext = [0, 0, 0, 0]
        for i in range(4):
            if i == variable_nibble_pos:
                nibbles_for_this_plaintext[i] = varying_value
            else:
                nibbles_for_this_plaintext[i] = next(fixed_vals_cycle)
        fixed_vals_cycle = iter(fixed_nibble_values) # Reset for the next plaintext
        plaintexts.append(''.join(format(n, '04b') for n in nibbles_for_this_plaintext))
    return plaintexts


def partial_decrypt_round4_inverse(aes_instance: MiniAES, ciphertext: str, guessed_k4_nibble: str) -> str:
    """Partially reverses the final (4th) round using a guessed K4 nibble."""
    # We're undoing the last AddRoundKey, then ShiftRows, then SubBytes.
    state_after_xor_k4 = format(int(ciphertext, 2) ^ int(guessed_k4_nibble, 2), '016b')
    state_after_inv_shiftrows = aes_instance._shiftrows(state_after_xor_k4)
    state_after_inv_sbox = aes_instance._apply_inv_sbox_to_state(state_after_inv_shiftrows)
    return state_after_inv_sbox


def recover_k4_nibble(aes_instance: MiniAES, ciphertexts_from_delta_set: List[str]) -> List[List[int]]:
    """Tries all 16 possible values for each K4 nibble to find candidates that create a 'balanced' set."""
    candidates_per_k4_nibble_pos: List[List[int]] = [[] for _ in range(4)]

    for k4_nibble_pos_to_guess in range(4): # For each K4 nibble (0, 1, 2, 3)
        for guessed_value in range(16): # Try all 16 possible 4-bit values
            temp_k4_guess = ['0000'] * 4
            # We're only testing ONE nibble of K4 at a time. The other nibbles are effectively "masked"
            # for the XOR sum property of this attack.
            temp_k4_guess[k4_nibble_pos_to_guess] = format(guessed_value, '04b')
            full_guessed_k4_str = ''.join(temp_k4_guess)

            # Apply our partial decryption to all ciphertexts in the delta set
            r_states_collection: List[str] = [
                partial_decrypt_round4_inverse(aes_instance, ct, full_guessed_k4_str)
                for ct in ciphertexts_from_delta_set
            ]

            xor_sum_per_nibble_in_r_states = [0, 0, 0, 0]
            # Calculate the XOR sum of each nibble across all these partially decrypted states.
            for r_state in r_states_collection:
                for nibble_index in range(4):
                    nibble_val = int(r_state[nibble_index * 4:(nibble_index + 1) * 4], 2)
                    xor_sum_per_nibble_in_r_states[nibble_index] ^= nibble_val

            # If any nibble position XORs to zero, our guessed K4 nibble is a candidate!
            if any(xor_sum == 0 for xor_sum in xor_sum_per_nibble_in_r_states):
                candidates_per_k4_nibble_pos[k4_nibble_pos_to_guess].append(guessed_value)

        candidates_per_k4_nibble_pos[k4_nibble_pos_to_guess].sort()

    return candidates_per_k4_nibble_pos


def intersect_candidate_lists(list1: List[List[int]], list2: List[List[int]]) -> List[List[int]]:
    """Finds the common candidates between two sets of results (removes false positives)."""
    intersected_candidates = []
    for nibble_pos in range(4):
        common_candidates = sorted(list(set(list1[nibble_pos]) & set(list2[nibble_pos])))
        intersected_candidates.append(common_candidates)
    return intersected_candidates


# --- Demo ---
def run_square_attack_demo_4_rounds():
    print("--- Mini-AES Square Attack Demo (4 Rounds) ---")
    print("Goal: Recover K4 nibbles using two delta-sets for verification.")

    vary_plain_nibble_pos = 0  # We'll make this plaintext nibble change
    fixed_plain_nibbles_set1 = (0xA, 0xB, 0xC) # The other plaintext nibbles for the first test
    fixed_plain_nibbles_set2 = (0x1, 0x2, 0x3) # The other plaintext nibbles for the second test

    secret_master_key = 0b1100000011100100

    plaintexts_set1 = generate_delta_set(vary_plain_nibble_pos, fixed_plain_nibbles_set1)
    ciphertexts_set1 = [MiniAES(secret_master_key).encrypt(ptext) for ptext in plaintexts_set1]

    plaintexts_set2 = generate_delta_set(vary_plain_nibble_pos, fixed_plain_nibbles_set2)
    ciphertexts_set2 = [MiniAES(secret_master_key).encrypt(ptext) for ptext in plaintexts_set2]

    # Get the real K4 to check our attack against
    aes_reference = MiniAES(secret_master_key)
    actual_k4_nibbles = [int(aes_reference.K4[i:i + 4], 2) for i in range(0, 16, 4)]
    print(f"\nActual K4 nibbles (secret for the attack): {actual_k4_nibbles}")

    print("\n--- Running Attack on Delta Set 1 ---")
    candidates_from_set1 = recover_k4_nibble(aes_reference, ciphertexts_set1)
    for i, c in enumerate(candidates_from_set1):
        print(f"  K4 Nibble {i} candidates: {c}")

    print("\n--- Running Attack on Delta Set 2 ---")
    candidates_from_set2 = recover_k4_nibble(aes_reference, ciphertexts_set2)
    for i, c in enumerate(candidates_from_set2):
        print(f"  K4 Nibble {i} candidates: {c}")

    print("\n--- Intersecting Candidates ---")
    final_candidates = intersect_candidate_lists(candidates_from_set1, candidates_from_set2)
    for i, c in enumerate(final_candidates):
        print(f"  Final K4 Nibble {i} candidates: {c}")

    attack_succeeded = all(actual_k4_nibbles[i] in final_candidates[i] for i in range(4))

    print(f"\nSquare Attack Success: {attack_succeeded}")
    if attack_succeeded:
        print("All actual K4 nibbles were found in the intersection.")
    else:
        print("Some K4 nibbles were not found. The attack didn't fully succeed this time. :(")


if __name__ == "__main__":
    run_square_attack_demo_4_rounds()