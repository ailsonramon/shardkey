"""
Testes para share.py e entropy.py
"""

import sys
sys.path.insert(0, "/home/ubuntu/segredo-compartilhado/threshold")

from shardkey.share import encode_part, decode_part, validate_parts, Part
from shardkey.entropy import random_bits, random_field_element, random_coefficients, random_below

# ── Testes de encode_part ─────────────────────────────────────────────────────

def test_encode_formato_completo():
    s = encode_part(3, 10, 0xDEADBEEF, 32, label="cofre")
    assert s == "cofre-03/10-DEADBEEF"

def test_encode_sem_label():
    s = encode_part(1, 5, 0xAB, 8, label=None)
    assert s == "1/5-AB"

def test_encode_hex_zero_preenchido():
    # valor 0 em campo de 64 bits → 16 dígitos hex
    s = encode_part(1, 3, 0, 64, label=None)
    assert s.endswith("-" + "0" * 16)

def test_encode_largura_index():
    # total=100 → índice com 3 dígitos
    s = encode_part(5, 100, 0xAB, 8)
    assert "005/100" in s

# ── Testes de decode_part ─────────────────────────────────────────────────────

def test_decode_formato_completo():
    p = decode_part("cofre-03/10-DEADBEEF")
    assert p.label == "cofre"
    assert p.index == 3
    assert p.total == 10
    assert p.value == 0xDEADBEEF
    assert p.degree == 32

def test_decode_sem_label():
    p = decode_part("01/05-AB")
    assert p.label is None
    assert p.index == 1
    assert p.total == 5
    assert p.value == 0xAB
    assert p.degree == 8

def test_decode_formato_minimo():
    p = decode_part("3-DEADBEEF")
    assert p.label is None
    assert p.index == 3
    assert p.total is None
    assert p.value == 0xDEADBEEF

def test_decode_case_insensitive_hex():
    p1 = decode_part("1/3-deadbeef")
    p2 = decode_part("1/3-DEADBEEF")
    assert p1.value == p2.value

def test_decode_grau_invalido_levanta():
    # 3 dígitos hex → 12 bits → não é múltiplo de 8? 12 = 8+4, é múltiplo de 4 mas não de 8
    # Na verdade 12/4=3 nibbles → degree=12, que NÃO é válido (não é múltiplo de 8... wait 12%8=4≠0)
    try:
        decode_part("1/3-FFF")   # 3 hex dígitos → degree=12 (inválido)
        assert False, "Deveria levantar ValueError"
    except ValueError:
        pass

def test_decode_formato_invalido_levanta():
    try:
        decode_part("isso-nao-e-uma-parte-valida-xyz")
        assert False, "Deveria levantar ValueError"
    except ValueError:
        pass

# ── Round-trip encode/decode ──────────────────────────────────────────────────

def test_round_trip_completo():
    original = encode_part(7, 10, 0xCAFEBABE0123, 48, label="teste")
    p = decode_part(original)
    assert p.index == 7
    assert p.total == 10
    assert p.value == 0xCAFEBABE0123
    assert p.degree == 48
    assert p.label == "teste"

def test_round_trip_sem_label():
    original = encode_part(2, 5, 0xFF00FF00, 32)
    p = decode_part(original)
    assert p.index == 2
    assert p.value == 0xFF00FF00

def test_hex_value_property():
    p = Part(index=1, value=0xAB, degree=8, total=3, label=None)
    assert p.hex_value == "AB"

# ── Testes de validate_parts ──────────────────────────────────────────────────

def test_validate_graus_misturados_levanta():
    p1 = decode_part("1/3-DEADBEEF")       # degree=32
    p2 = decode_part("2/3-DEADBEEFCAFE")   # degree=48
    try:
        validate_parts([p1, p2])
        assert False
    except ValueError:
        pass

def test_validate_indice_duplicado_levanta():
    p1 = decode_part("1/3-DEADBEEF")
    p2 = decode_part("1/3-CAFEBABE")   # mesmo índice
    try:
        validate_parts([p1, p2])
        assert False
    except ValueError:
        pass

def test_validate_ok_retorna_grau():
    p1 = decode_part("1/3-DEADBEEF")
    p2 = decode_part("2/3-CAFEBABE")
    grau = validate_parts([p1, p2])
    assert grau == 32

# ── Testes de entropy.py ──────────────────────────────────────────────────────

def test_random_bits_tamanho():
    for bits in [8, 64, 128, 256, 1024]:
        r = random_bits(bits)
        assert 0 <= r < (1 << bits), f"random_bits({bits}) fora do intervalo"

def test_random_field_element_no_campo():
    for degree in [8, 64, 128]:
        r = random_field_element(degree)
        assert 0 <= r < (1 << degree)

def test_random_coefficients_quantidade():
    coefs = random_coefficients(5, 64)
    assert len(coefs) == 5

def test_random_below_intervalo():
    for n in [2, 7, 100, 7776]:
        for _ in range(20):
            r = random_below(n)
            assert 0 <= r < n, f"random_below({n}) = {r}"

def test_random_below_sem_vies():
    """Teste estatístico grosseiro: distribuição deve ser aproximadamente uniforme."""
    n = 6
    counts = [0] * n
    amostras = 6000
    for _ in range(amostras):
        counts[random_below(n)] += 1
    # Cada bin deve ter entre 60% e 140% do esperado (1000 amostras por bin)
    esperado = amostras / n
    for i, c in enumerate(counts):
        assert 0.6 * esperado <= c <= 1.4 * esperado, (
            f"Possível viés em random_below({n}): bin {i} = {c}, esperado ≈{esperado:.0f}"
        )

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
