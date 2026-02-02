import gf256
from Crypto.Cipher import AES


def ROTL8(x: int) -> int:
    return ((x << 1) | (x >> 7)) & 0xFF


def generator_sbox():
    gf = gf256.GF256()

    sbox = [0] * 256
    sbox[0] = 0x63
    for i in range(1, 256):
        val = gf.new_polynomial(i)
        val = val.inv()
        val = val.value

        xformed = val
        for _ in range(4):
            val = ROTL8(val)
            xformed = xformed ^ val
        xformed = xformed ^ 0x63
        sbox[i] = xformed
    return sbox


def inverse_sbox(sbox):
    inverse_sbox = [0] * 256
    for i in range(256):
        inverse_sbox[sbox[i]] = i
    return inverse_sbox


class State:
    def __init__(self, input: bytes):
        self.column_count = len(input) // 4
        self.row_count = 4

        self._state = list(input)

    def s(self, r: int, c: int) -> int:
        assert 0 <= r < self.row_count and 0 <= c < self.column_count, (
            "Invalid row or column index"
        )
        return self._state[r + c * self.row_count]

    def set_s(self, r: int, c: int, value: int):
        assert 0 <= r < self.row_count and 0 <= c < self.column_count, (
            "Invalid row or column index"
        )
        self._state[r + c * self.row_count] = value

    def r(self, r: int) -> list[int]:
        assert 0 <= r < self.row_count, "Invalid row index"
        return [self.s(r, c) for c in range(self.column_count)]

    def set_r(self, r: int, values: list[int]):
        assert 0 <= r < self.row_count and len(values) == self.column_count, (
            "Invalid row index or values length"
        )
        for c in range(self.column_count):
            self.set_s(r, c, values[c])

    def c(self, c: int) -> list[int]:
        assert 0 <= c < self.column_count, "Invalid column index"
        return [self.s(r, c) for r in range(self.row_count)]

    def w(self, c: int) -> list[int]:
        return self.c(c)

    def set_c(self, c: int, values: list[int]):
        assert 0 <= c < self.column_count and len(values) == self.row_count, (
            "Invalid column index or values length"
        )
        for r in range(self.row_count):
            self.set_s(r, c, values[r])

    def set_w(self, c: int, values: list[int]):
        self.set_c(c, values)

    def output(self) -> bytes:
        return bytes(self._state)

    def show(self):
        print("=" * 60)
        for i in range(self.row_count):
            for j in range(self.column_count):
                print("{:02x}".format(self.s(i, j)), end=" ")
            print()
        print("=" * 60)


# the constants for rijndael
class RijndaelConstants:
    def __init__(self):
        self.sbox = generator_sbox()
        self.inv_sbox = inverse_sbox(self.sbox)
        self.num_rounds_matrix = self.gen_num_rounds_matrix()
        # self.mix_col_polynomials = [2, 1, 1, 3]
        # self.inv_mix_col_polynomials = [0xE, 0x9, 0xD, 0xB]

        self.mix_col_polynomials = [0x4, 0x2, 0x6, 0x1]
        self.inv_mix_col_polynomials = [0xE, 0xD, 0xC, 0xE]
    
    def gen_num_rounds_matrix(self):
        matrix = [[0] * 5 for _ in range(5)]
        for i in range(5):
            for j in range(5):
                if i == 0 or j == 0:
                    matrix[i][j] = i + j + 10
                else:
                    matrix[i][j] = max(matrix[0][j], matrix[i][0])
        return matrix

    def num_rounds(self, key_size: int, block_size: int) -> int:
        return self.num_rounds_matrix[key_size - 4][block_size - 4]


class Rijndael:
    def __init__(self, key: bytes, block_size: int = 16):
        assert len(key) % 4 == 0 and 16 <= len(key) <= 32, "key size error"
        assert block_size % 4 == 0 and 16 <= block_size <= 32, "block size error"
        self.constants = RijndaelConstants()

        self.key = list(key)
        self.Nk = len(key) // 4
        self.Nb = block_size // 4

        self.Nr = self.constants.num_rounds(self.Nk, self.Nb)

        self.gf = gf256.GF256()
        self.mix_col_polynomials = self.constants.mix_col_polynomials
        self.inv_mix_col_polynomials = self.constants.inv_mix_col_polynomials

        self.round_keys, self.inv_round_keys = self.key_schedule()

    def encrypt(self, data: bytes) -> bytes:
        assert len(data) == self.Nb * 4, "Data size must be Nb * 4 bytes"
        state = State(data)
        self.add_round_key(state, self.round_keys[0])
        # state.show()

        for i in range(1, self.Nr):
            self.sub_bytes(state)
            # state.show()
            self.shift_rows(state)
            # state.show()
            self.mix_columns(state)
            # state.show()
            self.add_round_key(state, self.round_keys[i])
            # state.show()
            
        self.sub_bytes(state)
        # state.show()
        self.shift_rows(state)
        # state.show()
        self.add_round_key(state, self.round_keys[self.Nr])
        # state.show()
        return state.output()

    def decrypt(self, data: bytes) -> bytes:
        assert len(data) == self.Nb * 4, "Data size must be Nb * 4 bytes"
        state = State(data)

        self.add_round_key(state, self.inv_round_keys[0])
        for i in range(1, self.Nr):
            self.inv_sub_bytes(state)
            self.inv_shift_rows(state)
            self.inv_mix_columns(state)
            self.add_round_key(state, self.inv_round_keys[i])

        self.inv_sub_bytes(state)
        self.inv_shift_rows(state)
        self.add_round_key(state, self.inv_round_keys[self.Nr])
        return state.output()

    def sub_word(self, word: list[int]) -> list[int]:
        return [self.constants.sbox[word[i]] for i in range(len(word))]

    def rot_word(self, word: list[int]) -> list[int]:
        return word[1:] + [word[0]]

    def xor_word(self, word1: list[int], word2: list[int]) -> list[int]:
        return [word1[i] ^ word2[i] for i in range(len(word1))]

    def rcon_iter(self) -> int:
        rcon = self.gf.new_polynomial(0x01)
        mul = self.gf.new_polynomial(0x02)
        while True:
            yield [rcon.value, 0, 0, 0]
            rcon = rcon * mul

    def key_schedule(self) -> list[int]:
        key_count = self.Nb * (self.Nr + 1)
        w = []

        for i in range(self.Nk):
            w.append(self.key[i * 4 : (i + 1) * 4])

        rcon_iter = self.rcon_iter()
        for i in range(self.Nk, key_count):
            temp = w[i - 1]
            if i % self.Nk == 0:
                temp = self.sub_word(self.rot_word(temp))
                temp = self.xor_word(temp, next(rcon_iter))
            elif self.Nk > 6 and i % self.Nk == 4:
                temp = self.sub_word(temp)
            temp = self.xor_word(temp, w[i - self.Nk])
            w.append(temp)

        # change the w to a list of bytes format to easy add round key
        iter_w = iter(w)
        round_keys = []
        for i in range(self.Nr + 1):
            round_key = []
            for _ in range(self.Nb):
                round_key += next(iter_w)
            round_keys.append(round_key)

        inv_round_keys = round_keys[::-1]  # reverse the round keys first
        for i in range(1, self.Nr):
            inv_round_key_state = State(inv_round_keys[i])
            self.inv_mix_columns(inv_round_key_state)
            inv_round_keys[i] = inv_round_key_state.output()
        return round_keys, inv_round_keys

    def sub_bytes(self, state: State):
        for i in range(self.Nb * 4):
            state._state[i] = self.constants.sbox[state._state[i]]

    def inv_sub_bytes(self, state: State):
        for i in range(self.Nb * 4):
            state._state[i] = self.constants.inv_sbox[state._state[i]]

    def shift_rows(self, state: State):
        for i in range(4):
            row = state.r(i)
            for j in range(self.Nb):
                shift_count = i
                if self.Nb >= 7 and i == 3:
                    shift_count = 4
                if self.Nb == 8 and i == 2:
                    shift_count = 3
                state.set_s(i, j, row[(j - shift_count) % self.Nb])

    def inv_shift_rows(self, state: State):
        for i in range(4):
            row = state.r(i)
            for j in range(self.Nb):
                shift_count = i
                if self.Nb >= 7 and i == 3:
                    shift_count = 4
                if self.Nb == 8 and i == 2:
                    shift_count = 3
                state.set_s(i, j, row[(j + shift_count) % self.Nb])

    def polynomial_multiply(self, a: list[int], b: list[int]) -> list[int]:
        assert len(a) == len(b) == 4, "a and b must be 4 elements"
        a_gf = [self.gf.new_polynomial(a[i]) for i in range(len(a))]
        b_gf = [self.gf.new_polynomial(b[i]) for i in range(len(b))]
        d_gf = [None] * 4

        d_gf[0] = (
            a_gf[0] * b_gf[0]
            + a_gf[3] * b_gf[1]
            + a_gf[2] * b_gf[2]
            + a_gf[1] * b_gf[3]
        )
        d_gf[1] = (
            a_gf[1] * b_gf[0]
            + a_gf[0] * b_gf[1]
            + a_gf[3] * b_gf[2]
            + a_gf[2] * b_gf[3]
        )
        d_gf[2] = (
            a_gf[2] * b_gf[0]
            + a_gf[1] * b_gf[1]
            + a_gf[0] * b_gf[2]
            + a_gf[3] * b_gf[3]
        )
        d_gf[3] = (
            a_gf[3] * b_gf[0]
            + a_gf[2] * b_gf[1]
            + a_gf[1] * b_gf[2]
            + a_gf[0] * b_gf[3]
        )

        return [d_gf[i].value for i in range(len(d_gf))]

    def mix_columns(self, state: State):
        for i in range(self.Nb):
            column = state.c(i)
            mixed_column = self.polynomial_multiply(self.mix_col_polynomials, column)
            state.set_c(i, mixed_column)

    def inv_mix_columns(self, state: State):
        for i in range(self.Nb):
            column = state.c(i)
            mixed_column = self.polynomial_multiply(
                self.inv_mix_col_polynomials, column
            )
            state.set_c(i, mixed_column)

    def add_round_key(self, state: State, round_key: list[int]):
        for i in range(self.Nb * 4):
            state._state[i] ^= round_key[i]


class Pkcs5Padding:
    def __init__(self, block_size: int):
        self.block_size = block_size
        
    def pad(self, data: bytes) -> bytes:
        padding_length = self.block_size - len(data) % self.block_size
        return data + bytes([padding_length] * padding_length)
        
    def verify_unpad(self, data: bytes) -> bytes:
        padding_length = data[-1]
        
        if padding_length > self.block_size or padding_length == 0:
            raise ValueError("Invalid padding length")
        
        for i in range(padding_length):
            if data[-padding_length + i] != padding_length:
                raise ValueError("Invalid padding")
        
        return data[:-padding_length]
            
class RijndaelCBC:
    def __init__(self, key: bytes, iv):
        self.block_size = len(iv)
        self.rijndael = Rijndael(key, block_size=self.block_size)
        self.iv = iv

    def xor_block(self, block1: bytes, block2: bytes) -> bytes:
        return bytes([block1[i] ^ block2[i] for i in range(len(block1))])

    def encrypt(self, data: bytes) -> bytes:
        assert len(data) % self.block_size == 0, "Data size must be a multiple of block size"
        
        encrypted_data = bytes()
        for i in range(0, len(data), self.block_size):
            block = data[i:i + self.block_size]
            block = self.xor_block(block, self.iv)
            block = self.rijndael.decrypt(block)
            self.iv = block
            encrypted_data += block
        return encrypted_data
        
    def decrypt(self, data: bytes) -> bytes:
        assert len(data) % self.block_size == 0, "Data size must be a multiple of block size"
        
        decrypted_data = bytes()
        for i in range(0, len(data), self.block_size):
            cipher_block = data[i:i + self.block_size]
            block = self.rijndael.encrypt(cipher_block)
            block = self.xor_block(block, self.iv)
            self.iv = cipher_block
            decrypted_data += block
        return decrypted_data

def test_rijndael_aes():
    import random

    key_sizes = list(range(4, 9))
    key_size = random.choice(key_sizes) * 4

    block_sizes = list(range(4, 9))
    block_size = random.choice(block_sizes) * 4

    input_size = random.randint(100, 1000)

    key = bytes([random.randint(0, 255) for _ in range(key_size)])
    iv = bytes([random.randint(0, 255) for _ in range(block_size)])
    input = bytes([random.randint(0, 255) for _ in range(input_size)])

    rijndael_enc = RijndaelCBC(key, iv)
    rijndael_dec = RijndaelCBC(key, iv)
    
    padding = Pkcs5Padding(block_size)
    padding_input = padding.pad(input)
    result = rijndael_enc.encrypt(padding_input)
    result2 = rijndael_dec.decrypt(result)
    result3 = padding.verify_unpad(result2)
    assert result3 == input
    # print(f"Test {i} passed")

def show_256_array(array):
    print("=" * 60)
    
    # 打印表头
    print("     ", end="")
    for j in range(16):
        print(f" {j:X} ", end="")
    print("\n" + "-" * 60)
    
    # 打印逆元表
    for i in range(16):
        print(f" {i:X}x |", end="")
        for j in range(16):
            idx = i * 16 + j
            print(f"{array[idx]:02X} ", end="")
        print()

'''
1. 本原多项式变化。同时改变了生成元G
MOD_poly 0x18D,  # x⁸+x⁷+x³+x²+1
g = 4

2. 修改列混合使用的多项式系数
['0x04', '0x02', '0x06', '0x01'] ['0x0E', '0x0D', '0x0C', '0x0E']    5+11

3.行移位的方向变化

'''