"""
Testes para shamir.py — Esquema de limiar de Shamir

Propriedades verificadas:
  - Qualquer t partes de N recuperam o segredo correto
  - Todos os subconjuntos de t partes dão o mesmo segredo
  - Partes duplicadas levantam ValueError
  - Partes insuficientes levantam ValueError
  - Funciona para segredos 0, máximo e valores intermediários
  - Funciona nos esquemas (2,3), (3,5), (5,10), (4,7)
  - Funciona em múltiplos campos GF(2ⁿ)
"""

import sys, itertools
sys.path.insert(0, "/home/ubuntu/segredo-compartilhado/threshold")

from shardkey.galois import irred_poly
from shardkey.shamir import poly_eval, gf_pow, make_shares, recover_secret, lagrange_at_zero

# ── Configurações de campo para testes ───────────────────────────────────────

CAMPOS = [
    (8,   irred_poly(8)),
    (64,  irred_poly(64)),
    (128, irred_poly(128)),
    (256, irred_poly(256)),
]

def coefs_fixos(t: int, n: int) -> list[int]:
    """Gera t−1 coeficientes determinísticos para testes (não criptográficos)."""
    mask = (1 << n) - 1
    a, b = 0xDEAD & mask, 0xBEEF & mask
    result = []
    for _ in range(t - 1):
        a, b = b, (a * 6364136 + b * 1442695) & mask
        result.append(a if a else 1)   # evita coeficiente zero
    return result

# ── Testes de gf_pow ──────────────────────────────────────────────────────────

def test_gf_pow_exp_zero():
    n, irred = 8, irred_poly(8)
    for base in [0, 1, 0x53, 0xFF]:
        assert gf_pow(base, 0, n, irred) == 1

def test_gf_pow_exp_um():
    n, irred = 8, irred_poly(8)
    for base in [1, 0x53, 0xCA, 0xFF]:
        assert gf_pow(base, 1, n, irred) == base

def test_gf_pow_quadrado():
    from shardkey.galois import gf_mul
    n, irred = 8, irred_poly(8)
    for base in [0x02, 0x53, 0xCA]:
        assert gf_pow(base, 2, n, irred) == gf_mul(base, base, n, irred)

def test_gf_pow_resultado_no_campo():
    n, irred = 8, irred_poly(8)
    for base in [0x53, 0xCA, 0xFF]:
        for exp in [2, 3, 5, 10]:
            r = gf_pow(base, exp, n, irred)
            assert 0 <= r < (1 << n)

# ── Testes de poly_eval ───────────────────────────────────────────────────────

def test_poly_eval_linear():
    """Para t=2: P(x) = c₀ + c₁·x + x²"""
    from shardkey.galois import gf_mul, gf_add
    n, irred = 64, irred_poly(64)
    c0, c1 = 0x42, 0xFF
    # P(3) = c0 XOR c1*3 XOR 3²
    xi = 3
    esperado = gf_add(gf_add(c0, gf_mul(c1, xi, n, irred)), gf_pow(xi, 2, n, irred))
    assert poly_eval([c0, c1], xi, n, irred) == esperado

def test_poly_eval_segredo_em_x1_sem_coefs():
    """Para t=1 (limiar 1), poly_eval([s], x) = s XOR x (termo implícito x¹)."""
    n, irred = 64, irred_poly(64)
    # Não testamos t=1 na prática (requer t≥2), mas verificamos a fórmula
    s = 0xDEADBEEF
    xi = 5
    # poly_eval([s], 5) deve ser s XOR 5 (pois acc=x, sem iteração, retorna x XOR c0)
    from shardkey.galois import gf_add
    assert poly_eval([s], xi, n, irred) == gf_add(s, xi)

# ── Testes de make_shares ─────────────────────────────────────────────────────

def test_make_shares_quantidade_correta():
    n, irred = 64, irred_poly(64)
    shares = make_shares(0xDEAD, 3, 7, n, irred, coefs_fixos(3, n))
    assert len(shares) == 7

def test_make_shares_indices_de_1_a_N():
    n, irred = 64, irred_poly(64)
    N = 5
    shares = make_shares(0xDEAD, 3, N, n, irred, coefs_fixos(3, n))
    assert [i for i, _ in shares] == list(range(1, N + 1))

def test_make_shares_coeficientes_insuficientes_levanta():
    n, irred = 64, irred_poly(64)
    try:
        make_shares(0xDEAD, 3, 5, n, irred, [1])   # precisa de t-1=2
        assert False, "Deveria ter levantado ValueError"
    except ValueError:
        pass

def test_make_shares_n_menor_que_t_levanta():
    n, irred = 64, irred_poly(64)
    try:
        make_shares(0xDEAD, 5, 3, n, irred, coefs_fixos(5, n))   # N < t
        assert False, "Deveria ter levantado ValueError"
    except ValueError:
        pass

# ── Testes de recover_secret ──────────────────────────────────────────────────

def _verifica_esquema(segredo: int, t: int, N: int, n: int, irred: int):
    """Round-trip completo: divide e verifica recuperação em todos os subconjuntos de t."""
    rand_c = coefs_fixos(t, n)
    todas = make_shares(segredo, t, N, n, irred, rand_c)
    for subset in itertools.combinations(todas, t):
        recuperado = recover_secret(list(subset), t, n, irred)
        assert recuperado == segredo, (
            f"Esquema ({t},{N}) GF(2^{n}): "
            f"segredo={hex(segredo)}, recuperado={hex(recuperado)}"
        )

def test_esquema_2_de_3_gf8():
    _verifica_esquema(0x42, 2, 3, 8, irred_poly(8))

def test_esquema_3_de_5_gf64():
    _verifica_esquema(0xDEADBEEFCAFEBABE, 3, 5, 64, irred_poly(64))

def test_esquema_5_de_10_gf128():
    _verifica_esquema(
        0xDEADBEEFCAFEBABE0123456789ABCDEF,
        5, 10, 128, irred_poly(128)
    )

def test_esquema_4_de_7_gf256():
    _verifica_esquema(
        (1 << 128) | 0xCAFEBABE,
        4, 7, 256, irred_poly(256)
    )

def test_segredo_zero():
    _verifica_esquema(0, 2, 3, 64, irred_poly(64))

def test_segredo_um():
    _verifica_esquema(1, 2, 3, 64, irred_poly(64))

def test_segredo_maximo_gf8():
    _verifica_esquema(0xFF, 2, 3, 8, irred_poly(8))

def test_segredo_maximo_gf64():
    _verifica_esquema((1 << 64) - 1, 3, 5, 64, irred_poly(64))

def test_todos_subconjuntos_dao_mesmo_segredo():
    """Subconjuntos diferentes de t partes devem recuperar o mesmo segredo."""
    n, irred = 64, irred_poly(64)
    segredo = 0x1234567890ABCDEF
    t, N = 3, 6
    todas = make_shares(segredo, t, N, n, irred, coefs_fixos(t, n))

    resultados = set()
    for subset in itertools.combinations(todas, t):
        r = recover_secret(list(subset), t, n, irred)
        resultados.add(r)

    assert len(resultados) == 1, (
        f"Subconjuntos deram segredos diferentes: {[hex(r) for r in resultados]}"
    )
    assert resultados.pop() == segredo

def test_partes_duplicadas_levanta():
    n, irred = 64, irred_poly(64)
    shares = make_shares(0x42, 2, 3, n, irred, coefs_fixos(2, n))
    try:
        recover_secret([shares[0], shares[0]], 2, n, irred)
        assert False, "Deveria ter levantado ValueError"
    except ValueError:
        pass

def test_partes_insuficientes_levanta():
    n, irred = 64, irred_poly(64)
    shares = make_shares(0x42, 3, 5, n, irred, coefs_fixos(3, n))
    try:
        recover_secret(shares[:2], 3, n, irred)   # só 2 de 3 necessárias
        assert False, "Deveria ter levantado ValueError"
    except ValueError:
        pass

def test_todos_campos():
    """Verifica round-trip em todos os campos configurados."""
    for n, irred in CAMPOS:
        segredo = (1 << (n // 2)) | 0xAB
        _verifica_esquema(segredo, 2, 3, n, irred)

def test_qualquer_t_de_N_partes():
    """t partes de N sempre recuperam, mas NÃO menos de t."""
    n, irred = 64, irred_poly(64)
    segredo = 0xC0FFEE
    t, N = 4, 8
    todas = make_shares(segredo, t, N, n, irred, coefs_fixos(t, n))

    # t partes: deve funcionar
    assert recover_secret(todas[:t], t, n, irred) == segredo
    # N partes: também deve funcionar (usa apenas as t primeiras)
    assert recover_secret(todas, t, n, irred) == segredo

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
