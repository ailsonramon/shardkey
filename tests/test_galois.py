"""
Testes para galois.py — Corpo de Galois GF(2ⁿ)

Vetores de teste:
  - GF(2⁸) com π(x) = x⁸+x⁴+x³+x+1 (0x11B) — campo do AES, bem estudado
  - Propriedades algébricas (comutatividade, associatividade, distributividade)
  - Inversão: a ⊗ a⁻¹ = 1 para múltiplos valores
  - Casos de borda: grau mínimo (8) e máximo (1024)
"""

import sys
sys.path.insert(0, "/home/ubuntu/segredo-compartilhado/threshold")

from shardkey.galois import (
    poly_deg, degree_valid, irred_poly,
    gf_add, gf_mul, gf_inv, gf_reduce,
    MAX_DEGREE,
)

# ── Constantes do GF(2⁸) do AES ─────────────────────────────────────────────
# π(x) = x⁸ + x⁴ + x³ + x + 1  →  0x11B  =  0b1_0001_1011
AES_DEG  = 8
AES_POLY = irred_poly(8)   # deve ser 0x11B

# ── Testes de poly_deg ───────────────────────────────────────────────────────

def test_poly_deg_zero():
    assert poly_deg(0) == -1, "grau(0) deve ser -1"

def test_poly_deg_um():
    assert poly_deg(1) == 0, "grau(1) = 0  (polinômio constante)"

def test_poly_deg_x_cubico():
    # 0b1011 = x³ + x + 1 → grau 3
    assert poly_deg(0b1011) == 3

def test_poly_deg_potencia_de_dois():
    # 1 << k = xᵏ → grau k
    for k in range(0, 20):
        assert poly_deg(1 << k) == k

# ── Testes de degree_valid ───────────────────────────────────────────────────

def test_degree_valid_limites():
    assert degree_valid(8)    == True
    assert degree_valid(1024) == True
    assert degree_valid(7)    == False   # abaixo do mínimo
    assert degree_valid(1025) == False   # acima do máximo

def test_degree_valid_multiplos():
    assert degree_valid(64)  == True
    assert degree_valid(128) == True
    assert degree_valid(65)  == False   # não é múltiplo de 8
    assert degree_valid(100) == False   # não é múltiplo de 8

# ── Testes de irred_poly ─────────────────────────────────────────────────────

def test_irred_poly_aes():
    # O polinômio do AES para GF(2⁸) é 0x11B
    assert AES_POLY == 0x11B, f"Esperado 0x11B, obtido {hex(AES_POLY)}"

def test_irred_poly_grau_correto():
    # irred_poly(n) deve ter grau exatamente n
    for n in [8, 16, 32, 64, 128, 256, 512, 1024]:
        p = irred_poly(n)
        assert poly_deg(p) == n, f"grau(π({n})) = {poly_deg(p)}, esperado {n}"

def test_irred_poly_bit_zero_ligado():
    # Todos os polinômios irredutíveis da tabela têm o termo constante 1
    for n in range(8, MAX_DEGREE + 1, 8):
        assert irred_poly(n) & 1 == 1, f"π({n}) não tem termo constante"

# ── Testes de gf_add ─────────────────────────────────────────────────────────

def test_gf_add_identidade():
    # a ⊕ 0 = a
    for a in [0, 1, 0x53, 0xFF, 0xABCD]:
        assert gf_add(a, 0) == a

def test_gf_add_auto_inverso():
    # a ⊕ a = 0  (todo elemento é seu próprio inverso aditivo em GF(2))
    for a in [0, 1, 0x53, 0xFF, 0xABCD]:
        assert gf_add(a, a) == 0

def test_gf_add_comutatividade():
    assert gf_add(0x53, 0xCA) == gf_add(0xCA, 0x53)

def test_gf_add_associatividade():
    a, b, c = 0x12, 0x34, 0x56
    assert gf_add(gf_add(a, b), c) == gf_add(a, gf_add(b, c))

# ── Testes de gf_mul ─────────────────────────────────────────────────────────

def test_gf_mul_por_zero():
    for a in [1, 0x53, 0xCA]:
        assert gf_mul(a, 0, AES_DEG, AES_POLY) == 0
        assert gf_mul(0, a, AES_DEG, AES_POLY) == 0

def test_gf_mul_por_um():
    # a ⊗ 1 = a
    for a in [0x53, 0xCA, 0x01, 0xFF]:
        assert gf_mul(a, 1, AES_DEG, AES_POLY) == a
        assert gf_mul(1, a, AES_DEG, AES_POLY) == a

def test_gf_mul_comutatividade():
    a, b = 0x53, 0xCA
    assert gf_mul(a, b, AES_DEG, AES_POLY) == gf_mul(b, a, AES_DEG, AES_POLY)

def test_gf_mul_associatividade():
    a, b, c = 0x53, 0xCA, 0x4F
    ab_c = gf_mul(gf_mul(a, b, AES_DEG, AES_POLY), c, AES_DEG, AES_POLY)
    a_bc = gf_mul(a, gf_mul(b, c, AES_DEG, AES_POLY), AES_DEG, AES_POLY)
    assert ab_c == a_bc

def test_gf_mul_distributividade():
    # a ⊗ (b ⊕ c) = (a ⊗ b) ⊕ (a ⊗ c)
    a, b, c = 0x53, 0xCA, 0x4F
    esq = gf_mul(a, gf_add(b, c), AES_DEG, AES_POLY)
    dir = gf_add(
        gf_mul(a, b, AES_DEG, AES_POLY),
        gf_mul(a, c, AES_DEG, AES_POLY)
    )
    assert esq == dir

def test_gf_mul_resultado_nao_transborda():
    # resultado deve ter grau < n
    n = AES_DEG
    irred = AES_POLY
    for a in [0x53, 0xCA, 0xFF, 0xAB]:
        for b in [0x53, 0xCA, 0xFF, 0x12]:
            r = gf_mul(a, b, n, irred)
            assert r < (1 << n), f"{hex(a)} * {hex(b)} = {hex(r)} transbordou GF(2^{n})"

def test_gf_mul_par_conhecido_aes():
    # No campo AES: 0x53 · 0xCA = 0x01 (são inversos)
    resultado = gf_mul(0x53, 0xCA, AES_DEG, AES_POLY)
    assert resultado == 0x01, f"0x53 · 0xCA = {hex(resultado)}, esperado 0x01"

# ── Testes de gf_inv ─────────────────────────────────────────────────────────

def test_gf_inv_por_definicao():
    # a ⊗ a⁻¹ = 1 para todo a ≠ 0
    n, irred = AES_DEG, AES_POLY
    for a in [0x01, 0x02, 0x53, 0xCA, 0xFF, 0x80, 0x1F]:
        inv_a = gf_inv(a, n, irred)
        produto = gf_mul(a, inv_a, n, irred)
        assert produto == 1, f"gf_inv({hex(a)}) = {hex(inv_a)}, mas {hex(a)} · {hex(inv_a)} = {hex(produto)} ≠ 1"

def test_gf_inv_de_um():
    # 1⁻¹ = 1
    assert gf_inv(1, AES_DEG, AES_POLY) == 1

def test_gf_inv_involucao():
    # (a⁻¹)⁻¹ = a
    n, irred = AES_DEG, AES_POLY
    for a in [0x53, 0xCA, 0xFF, 0x80]:
        assert gf_inv(gf_inv(a, n, irred), n, irred) == a

def test_gf_inv_zero_levanta_erro():
    try:
        gf_inv(0, AES_DEG, AES_POLY)
        assert False, "Deveria ter levantado ValueError"
    except ValueError:
        pass

def test_gf_inv_par_conhecido_aes():
    # 0x53 e 0xCA são inversos no campo AES
    assert gf_inv(0x53, AES_DEG, AES_POLY) == 0xCA
    assert gf_inv(0xCA, AES_DEG, AES_POLY) == 0x53

def test_gf_inv_todos_nao_zero_gf8():
    # Todos os 255 elementos não-zero de GF(2⁸) devem ter inverso válido
    n, irred = AES_DEG, AES_POLY
    for a in range(1, 1 << n):
        inv_a = gf_inv(a, n, irred)
        assert gf_mul(a, inv_a, n, irred) == 1

# ── Testes com graus maiores ──────────────────────────────────────────────────

def test_gf_operacoes_grau_128():
    n = 128
    irred = irred_poly(n)
    a = (1 << 64) | 0xDEADBEEF   # elemento de 65 bits < 2^128
    b = (1 << 32) | 0xCAFEBABE

    # inverso deve satisfazer a ⊗ a⁻¹ = 1
    inv_a = gf_inv(a, n, irred)
    assert gf_mul(a, inv_a, n, irred) == 1

def test_gf_operacoes_grau_256():
    n = 256
    irred = irred_poly(n)
    a = (1 << 128) | (1 << 64) | 0xFF
    inv_a = gf_inv(a, n, irred)
    assert gf_mul(a, inv_a, n, irred) == 1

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
