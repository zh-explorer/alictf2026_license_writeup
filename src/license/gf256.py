from typing import Self

# MOD_POLY = 0x11B
MOD_POLY = 0x18D
GENERATOR = 0x04

class FiniteField:
    def __init__(self, polynomial: int, mod_poly) -> None:
        self.polynomial = polynomial
        self.mod_poly = mod_poly
        self.mod_polyl_masked = self.mod_poly & 0xff
    
    def add(self, other: Self) -> Self:
        return FiniteField(self.polynomial ^ other.polynomial, self.mod_poly)
    
    def __add__(self, other: Self) -> Self:
        return self.add(other)
    
    def __sub__(self, other: Self) -> Self:
        return self.add(other)
    
    def xtimes(self) -> Self:
        new_polynomial = self.polynomial << 1
        if new_polynomial & 0x100:
            new_polynomial &= 0xff
            new_polynomial ^= self.mod_polyl_masked
        return FiniteField(new_polynomial, self.mod_poly)
    
    def __mul__(self, other: Self) -> Self:
        result = FiniteField(0, self.mod_poly)
        x = FiniteField(self.polynomial, self.mod_poly)
        other_poly = other.polynomial
        for _ in range(8):
            if other_poly & 1:
                result = result.add(x)
            x = x.xtimes()
            other_poly >>= 1
        return result



class GF256:
    def __init__(self, mod_poly= MOD_POLY, generator=GENERATOR) -> Self:
        self.mod_poly = mod_poly
        self.generator = generator
        
        self.build_table()
        
    def build_table(self):
        self.exp_table = [0] * 256
        self.log_table = [0] * 256
        
        val = 1
        for i in range(255):
            self.exp_table[i] = val
            self.log_table[val] = i
            
            val_gf = FiniteField(val, self.mod_poly)
            generator_gf = FiniteField(self.generator, self.mod_poly)
            val_gf = val_gf * generator_gf
            val = val_gf.polynomial
        self.exp_table[255] = self.exp_table[0]
        
        
        self.inv_table = [0] * 256
        for a in range(1, 256):
            self.inv_table[a] = self.exp_table[255 - self.log_table[a]]
    
    def new_polynomial(self, polynomial: int) -> 'GF256Polynomial':
        assert polynomial < 256
        return GF256Polynomial(polynomial, self)

    def add(self, a: int, b: int) -> int:
        return a ^ b
    
    def mul(self, a: int, b: int) -> int:
        if a == 0 or b == 0:
            return 0
        return self.exp_table[(self.log_table[a] + self.log_table[b]) % 255]

    def inv(self, a: int) -> int:
        return self.inv_table[a]
    
    def div(self, a: int, b: int) -> int:
        if b == 0:
            raise ValueError("除数不能为0")
        if a == 0:
            return 0
        return self.exp_table[(self.log_table[a] - self.log_table[b]) % 255]

    def pow(self, a: int, n: int) -> int:
        if a == 0:
            return 0 if n > 0 else 1
        return self.exp_table[(self.log_table[a] * n) % 255]

class GF256Polynomial:
    def __init__(self, polynomial: int, gf: 'GF256') -> None:
        self.polynomial = polynomial
        self.gf = gf
    
    @property
    def value(self) -> int:
        return self.polynomial

    def add(self, other) -> Self:
        if isinstance(other, int):
            val = self.gf.add(self.value, other)
        elif isinstance(other, GF256Polynomial):
            val = self.gf.add(self.value, other.value)
        return self.gf.new_polynomial(val)

    def mul(self, other) -> Self:
        if isinstance(other, int):
            val = self.gf.mul(self.value, other)
        elif isinstance(other, GF256Polynomial):
            val = self.gf.mul(self.value, other.value)
        return self.gf.new_polynomial(val)

    def __add__(self, other) -> Self:
        return self.add(other)
    
    def __sub__(self, other) -> Self:
        return self.add(other)
    
    def __mul__(self, other) -> Self:
        return self.mul(other)
    
    def inv(self) -> Self:
        val = self.gf.inv(self.value)
        return self.gf.new_polynomial(val)

    def div(self, other) -> Self:
        if isinstance(other, int):
            val = self.gf.div(self.value, other)
        elif isinstance(other, GF256Polynomial):
            val = self.gf.div(self.value, other.value)
        return self.gf.new_polynomial(val)
    
    def __truediv__(self, other) -> Self:
        return self.div(other)
    
    def __pow__(self, n: int) -> Self:
        return self.gf.pow(self.value, n)
    
if __name__ == "__main__":
    
    gf = GF256()
    a = gf.new_polynomial(0x57)
    b = gf.new_polynomial(0x83)
    c = a + b
    print(hex(c.value))
    # assert c.value == 0xd4
    
    a = gf.new_polynomial(0x57)
    b = gf.new_polynomial(0x83)
    c = a * b
    print(hex(c.value))
    # assert c.value == 0xc1
    
    a = gf.new_polynomial(0x57)
    b = gf.new_polynomial(0x13)
    c = a * b
    print(hex(c.value))
    # assert c.value == 0xfe

    d = c / b
    print(hex(d.value))
    # assert d.value == 0x57
    
    
    print("=" * 60)
    print("GF(2^8) 逆元表 (约化多项式: x^8+x^4+x^3+x+1)")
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
            print(f"{gf.inv(idx):02X} ", end="")
            # print(f"{gf.log_table[idx]:02X} ", end="")
        print()