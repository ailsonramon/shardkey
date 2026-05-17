"""
Testes para xtea.py — Cifra XTEA e camada de difusão

Propriedades verificadas:
  - xtea_decrypt(xtea_encrypt(v0, v1)) = (v0, v1)   ← round-trip
  - diffuse/undiffuse são inversos exatos             ← round-trip no buffer
  - field_undiffuse(field_diffuse(x)) = x            ← round-trip no campo
  - difusão muda o valor (não é identidade)
  - graus abaixo de 64 retornam x inalterado
"""

import sys
sys.path.insert(0, "/home/ubuntu/segredo-compartilhado/threshold")

from shardkey.xtea import (
    xtea_encrypt, xtea_decrypt,
    diffuse, undiffuse,
    field_diffuse, field_undiffuse,
    int_to_bytes, bytes_to_int,
    _u32,
)

# ── Auxiliares de teste ───────────────────────────────────────────────────────

def rand_int(bits: int) -> int:
    """Gera inteiro pseudoaleatório de `bits` bits (determinístico para testes)."""
    # Usa LCG simples para evitar dependência do módulo secrets aqui
    v = 0x123456789ABCDEF
    result = 0
    for _ in range(bits):
        v = (v * 6364136223846793005 + 1442695040888963407) & ((1 << 64) - 1)
        result = (result << 1) | (v >> 63)
    return result & ((1 << bits) - 1)

# ── Testes de xtea_encrypt / xtea_decrypt ────────────────────────────────────

def test_xtea_round_trip_zero():
    v0, v1 = xtea_encrypt(0, 0)
    r0, r1 = xtea_decrypt(v0, v1)
    assert (r0, r1) == (0, 0), f"round-trip zero falhou: ({hex(r0)}, {hex(r1)})"

def test_xtea_round_trip_um():
    v0, v1 = xtea_encrypt(1, 0)
    r0, r1 = xtea_decrypt(v0, v1)
    assert (r0, r1) == (1, 0)

def test_xtea_round_trip_varios():
    pares = [(0xDEADBEEF, 0xCAFEBABE), (0x12345678, 0x9ABCDEF0),
             (0xFFFFFFFF, 0xFFFFFFFF), (0x00000001, 0x80000000)]
    for v0, v1 in pares:
        e0, e1 = xtea_encrypt(v0, v1)
        d0, d1 = xtea_decrypt(e0, e1)
        assert (d0, d1) == (v0, v1), f"round-trip falhou para ({hex(v0)}, {hex(v1)})"

def test_xtea_muda_valor():
    # xtea_encrypt não deve ser a identidade (exceto por acaso)
    v0, v1 = 0x12345678, 0x9ABCDEF0
    e0, e1 = xtea_encrypt(v0, v1)
    assert (e0, e1) != (v0, v1)

def test_xtea_saida_em_32_bits():
    # Saída deve caber em 32 bits
    for v0, v1 in [(0xFFFFFFFF, 0xFFFFFFFF), (0xDEADBEEF, 0xCAFEBABE)]:
        e0, e1 = xtea_encrypt(v0, v1)
        assert 0 <= e0 <= 0xFFFFFFFF
        assert 0 <= e1 <= 0xFFFFFFFF

# ── Testes de diffuse / undiffuse ────────────────────────────────────────────

def test_diffuse_round_trip_8_bytes():
    original = bytearray(b'\xDE\xAD\xBE\xEF\xCA\xFE\xBA\xBE')
    buf = bytearray(original)
    diffuse(buf)
    undiffuse(buf)
    assert buf == original, "round-trip diffuse/undiffuse de 8 bytes falhou"

def test_diffuse_round_trip_16_bytes():
    original = bytearray(range(16))
    buf = bytearray(original)
    diffuse(buf)
    undiffuse(buf)
    assert buf == original

def test_diffuse_round_trip_32_bytes():
    original = bytearray(i * 7 % 256 for i in range(32))
    buf = bytearray(original)
    diffuse(buf)
    undiffuse(buf)
    assert buf == original

def test_diffuse_muda_buffer():
    original = bytearray(b'\x01' * 8)
    buf = bytearray(original)
    diffuse(buf)
    assert buf != original, "diffuse não alterou o buffer"

def test_diffuse_efeito_avalanche():
    # Alterar 1 bit no input deve mudar muitos bits no output (avalanche)
    buf_a = bytearray(b'\x00' * 16)
    buf_b = bytearray(b'\x00' * 16)
    buf_b[0] ^= 1   # flipa 1 bit

    diffuse(buf_a)
    diffuse(buf_b)

    # Conta bits diferentes
    bits_diferentes = sum(
        bin(a ^ b).count('1') for a, b in zip(buf_a, buf_b)
    )
    # Com boa difusão, esperamos pelo menos 30% dos bits diferentes
    total_bits = 16 * 8
    assert bits_diferentes > total_bits * 0.3, (
        f"Pouca difusão: apenas {bits_diferentes}/{total_bits} bits mudaram"
    )

# ── Testes de int_to_bytes / bytes_to_int ────────────────────────────────────

def test_conversao_round_trip():
    for x in [0, 1, 0xFF, 0xDEADBEEF, (1 << 64) - 1]:
        n_bytes = max(1, (x.bit_length() + 7) // 8)
        assert bytes_to_int(int_to_bytes(x, n_bytes)) == x

def test_conversao_big_endian():
    # 0x01020304 em big-endian = bytes [01, 02, 03, 04]
    buf = int_to_bytes(0x01020304, 4)
    assert list(buf) == [0x01, 0x02, 0x03, 0x04]

# ── Testes de field_diffuse / field_undiffuse ─────────────────────────────────

def test_field_diffuse_round_trip_grau_64():
    x = 0xDEADBEEFCAFEBABE   # 64-bit
    assert field_undiffuse(field_diffuse(x, 64), 64) == x

def test_field_diffuse_round_trip_grau_128():
    x = rand_int(128)
    assert field_undiffuse(field_diffuse(x, 128), 128) == x

def test_field_diffuse_round_trip_grau_256():
    x = rand_int(256)
    assert field_undiffuse(field_diffuse(x, 256), 256) == x

def test_field_diffuse_round_trip_grau_1024():
    x = rand_int(1024)
    assert field_undiffuse(field_diffuse(x, 1024), 1024) == x

def test_field_diffuse_abaixo_64_retorna_x():
    # Graus < 64 não têm difusão — retorna x intacto
    x = 0xAB
    assert field_diffuse(x, 8)  == x
    assert field_diffuse(x, 32) == x
    assert field_diffuse(x, 56) == x

def test_field_diffuse_muda_valor():
    x = 0x0123456789ABCDEF0123456789ABCDEF   # 128-bit
    assert field_diffuse(x, 128) != x

# ── Execução direta ───────────────────────────────────────────────────────────

if __name__ == "__main__":
    testes = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passou = 0
    falhou = 0
    for fn in testes:
        try:
            fn()
            print(f"  OK  {fn.__name__}")
            passou += 1
        except AssertionError as e:
            print(f"FAIL  {fn.__name__}: {e}")
            falhou += 1
        except Exception as e:
            print(f"ERR   {fn.__name__}: {type(e).__name__}: {e}")
            falhou += 1
    print(f"\n{passou} passou, {falhou} falhou.")
