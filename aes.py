"""AES (FIPS-197) written from scratch. No cryptographic libraries are used."""


class AES:
    """Encrypts or decrypts one 16-byte AES block; supports 128/192/256-bit keys."""

    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("Key must contain 16, 24, or 32 bytes.")
        self.s_box = self._create_s_box()
        self.inv_s_box = [0] * 256
        for number, value in enumerate(self.s_box):
            self.inv_s_box[value] = number
        self.rounds = len(key) // 4 + 6
        self.round_keys = self._expand_key(key)

    def encrypt_block(self, plaintext: bytes) -> bytes:
        """Encrypt exactly one 16-byte block."""
        return self._crypt(plaintext, encrypt=True)

    def decrypt_block(self, ciphertext: bytes) -> bytes:
        """Decrypt exactly one 16-byte block."""
        return self._crypt(ciphertext, encrypt=False)

    def _crypt(self, block: bytes, encrypt: bool) -> bytes:
        if len(block) != 16:
            raise ValueError("AES operates on exactly one 16-byte block.")
        state = list(block)
        self._add_round_key(state, 0 if encrypt else self.rounds)
        for round_number in range(1, self.rounds):
            self._sub_bytes(state, encrypt)
            self._shift_rows(state, encrypt)
            # In the inverse cipher, AddRoundKey must precede InvMixColumns.
            # XOR does not commute with the linear column transformation.
            if encrypt:
                self._mix_columns(state, True)
                self._add_round_key(state, round_number)
            else:
                self._add_round_key(state, self.rounds - round_number)
                self._mix_columns(state, False)
        self._sub_bytes(state, encrypt)
        self._shift_rows(state, encrypt)
        self._add_round_key(state, self.rounds if encrypt else 0)
        return bytes(state)

    def _expand_key(self, key: bytes) -> list[int]:
        # Each round key contains 16 bytes. The key schedule is FIPS-197 section 5.2.
        key_bytes = list(key)
        expanded = key_bytes + [0] * (16 * (self.rounds + 1) - len(key_bytes))
        rcon = 1
        for position in range(len(key_bytes), len(expanded), 4):
            word = expanded[position - 4:position]
            if position % len(key_bytes) == 0:
                word = self._sub_word(word[1:] + word[:1])
                word[0] ^= rcon
                rcon = self._xtime(rcon)
            elif len(key_bytes) == 32 and position % len(key_bytes) == 16:
                word = self._sub_word(word)
            for offset in range(4):
                expanded[position + offset] = expanded[position + offset - len(key_bytes)] ^ word[offset]
        return expanded

    def _add_round_key(self, state: list[int], round_number: int) -> None:
        start = round_number * 16
        for index in range(16):
            state[index] ^= self.round_keys[start + index]

    def _sub_bytes(self, state: list[int], encrypt: bool) -> None:
        box = self.s_box if encrypt else self.inv_s_box
        for index in range(16):
            state[index] = box[state[index]]

    def _shift_rows(self, state: list[int], encrypt: bool) -> None:
        # AES state is column-major: byte index is column * 4 + row.
        original = state[:]
        for row in range(4):
            shift = row if encrypt else 4 - row
            for column in range(4):
                state[column * 4 + row] = original[((column + shift) % 4) * 4 + row]

    def _mix_columns(self, state: list[int], encrypt: bool) -> None:
        for column in range(4):
            index = column * 4
            a, b, c, d = state[index:index + 4]
            if encrypt:
                values = (self._mul(a, 2) ^ self._mul(b, 3) ^ c ^ d,
                          a ^ self._mul(b, 2) ^ self._mul(c, 3) ^ d,
                          a ^ b ^ self._mul(c, 2) ^ self._mul(d, 3),
                          self._mul(a, 3) ^ b ^ c ^ self._mul(d, 2))
            else:
                values = (self._mul(a, 14) ^ self._mul(b, 11) ^ self._mul(c, 13) ^ self._mul(d, 9),
                          self._mul(a, 9) ^ self._mul(b, 14) ^ self._mul(c, 11) ^ self._mul(d, 13),
                          self._mul(a, 13) ^ self._mul(b, 9) ^ self._mul(c, 14) ^ self._mul(d, 11),
                          self._mul(a, 11) ^ self._mul(b, 13) ^ self._mul(c, 9) ^ self._mul(d, 14))
            state[index:index + 4] = values

    def _sub_word(self, word: list[int]) -> list[int]:
        return [self.s_box[value] for value in word]

    @staticmethod
    def _xtime(value: int) -> int:
        return ((value << 1) ^ (0x11B if value & 0x80 else 0)) & 0xFF

    @classmethod
    def _mul(cls, left: int, right: int) -> int:
        """Multiply in GF(2^8), reduced by x^8+x^4+x^3+x+1 (0x11B)."""
        product = 0
        while right:
            if right & 1:
                product ^= left
            left = cls._xtime(left)
            right >>= 1
        return product

    @classmethod
    def _power(cls, value: int, exponent: int) -> int:
        result = 1
        while exponent:
            if exponent & 1:
                result = cls._mul(result, value)
            value = cls._mul(value, value)
            exponent >>= 1
        return result

    @staticmethod
    def _rotl8(value: int, amount: int) -> int:
        return ((value << amount) | (value >> (8 - amount))) & 0xFF

    @classmethod
    def _create_s_box(cls) -> list[int]:
        # Multiplicative inverse followed by the AES affine transformation.
        box = []
        for value in range(256):
            inverse = 0 if value == 0 else cls._power(value, 254)
            box.append(inverse ^ cls._rotl8(inverse, 1) ^ cls._rotl8(inverse, 2)
                       ^ cls._rotl8(inverse, 3) ^ cls._rotl8(inverse, 4) ^ 0x63)
        return box
