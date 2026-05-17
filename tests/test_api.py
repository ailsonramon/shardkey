"""
Testes para __init__.py — API pública de alto nível
"""

import sys
sys.path.insert(0, "/home/ubuntu/segredo-compartilhado/threshold")

from shardkey import (
    split_secret, combine_secret,
    split_secret_diffused, combine_secret_diffused,
    ShamirError,
)


# ── split_secret / combine_secret ─────────────────────────────────────────────

def test_round_trip_basico():
    segredo = b"12345678"   # 8 bytes = 64 bits
    partes = split_secret(segredo, t=2, n=3)
    recuperado = combine_secret(partes[:2], t=2)
    assert recuperado == segredo

def test_round_trip_3_de_5():
    segredo = b"A" * 16    # 128 bits
    partes = split_secret(segredo, t=3, n=5)
    assert len(partes) == 5
    for subset_indices in [(0,1,2), (1,2,3), (0,2,4)]:
        subset = [partes[i] for i in subset_indices]
        assert combine_secret(subset, t=3) == segredo

def test_round_trip_com_label():
    segredo = b"cofre___"
    partes = split_secret(segredo, t=2, n=3, label="meu_cofre")
    assert all("meu_cofre" in p for p in partes)
    recuperado = combine_secret(partes[:2], t=2)
    assert recuperado == segredo

def test_partes_suficientes_mas_nao_todas():
    segredo = b"X" * 8
    partes = split_secret(segredo, t=3, n=7)
    # Usa exatamente t partes de posições variadas
    assert combine_secret(partes[1:4], t=3) == segredo

def test_limiar_invalido_levanta():
    try:
        split_secret(b"12345678", t=1, n=3)
        assert False, "Deveria levantar ShamirError"
    except ShamirError:
        pass

def test_n_menor_que_t_levanta():
    try:
        split_secret(b"12345678", t=4, n=3)
        assert False, "Deveria levantar ShamirError"
    except ShamirError:
        pass

def test_partes_insuficientes_levanta():
    partes = split_secret(b"12345678", t=3, n=5)
    try:
        combine_secret(partes[:2], t=3)
        assert False, "Deveria levantar ShamirError"
    except ShamirError:
        pass

def test_parte_corrompida_levanta():
    partes = split_secret(b"12345678", t=2, n=3)
    corrompidas = [partes[0], "isso-nao-e-valido-xyz"]
    try:
        combine_secret(corrompidas, t=2)
        assert False, "Deveria levantar ShamirError"
    except ShamirError:
        pass

def test_segredo_tamanho_invalido_levanta():
    try:
        split_secret(b"123", t=2, n=3)   # 3 bytes = 24 bits — válido
        # Na verdade 24 é múltiplo de 8, mas vamos testar tamanho zero
    except Exception:
        pass
    try:
        split_secret(b"", t=2, n=3)
        assert False, "Deveria levantar ShamirError"
    except ShamirError:
        pass


# ── split_secret_diffused / combine_secret_diffused ───────────────────────────

def test_round_trip_diffused():
    segredo = b"A" * 8    # 64 bits — mínimo para difusão
    partes = split_secret_diffused(segredo, t=2, n=3)
    recuperado = combine_secret_diffused(partes[:2], t=2)
    assert recuperado == segredo

def test_diffused_partes_diferem_do_normal():
    segredo = b"B" * 8
    partes_normal   = split_secret(segredo, t=2, n=3)
    partes_diffused = split_secret_diffused(segredo, t=2, n=3)
    # Os valores hex devem ser diferentes (difusão altera os dados)
    assert partes_normal[0] != partes_diffused[0]

def test_round_trip_diffused_128bits():
    segredo = b"C" * 16   # 128 bits
    partes = split_secret_diffused(segredo, t=3, n=5)
    recuperado = combine_secret_diffused(partes[0:3], t=3)
    assert recuperado == segredo


# ── Edge cases ────────────────────────────────────────────────────────────────

def test_t_igual_n():
    """Quando t=n, todas as partes são necessárias."""
    segredo = b"X" * 8
    partes = split_secret(segredo, t=3, n=3)
    assert combine_secret(partes, t=3) == segredo

def test_t_maximo():
    """Esquema (10,10) — todas as partes obrigatórias."""
    segredo = b"Y" * 8
    partes = split_secret(segredo, t=10, n=10)
    assert combine_secret(partes, t=10) == segredo

def test_segredo_proximo_max_degree():
    """Segredo de 128 bytes (1024 bits = MAX_DEGREE)."""
    from shardkey.galois import MAX_DEGREE
    n_bytes = MAX_DEGREE // 8
    segredo = bytes(range(256))[:n_bytes]
    partes = split_secret(segredo, t=2, n=3)
    assert combine_secret(partes[:2], t=2) == segredo

def test_segredo_acima_max_degree_levanta():
    """Segredo maior que MAX_DEGREE deve ser rejeitado."""
    from shardkey.galois import MAX_DEGREE
    segredo = b"X" * (MAX_DEGREE // 8 + 8)   # 8 bytes acima do limite
    try:
        split_secret(segredo, t=2, n=3)
        assert False, "Deveria levantar ShamirError"
    except ShamirError:
        pass

def test_label_com_hifens_internos_round_trip():
    """Label com hífens deve sobreviver ao round-trip (heurística regex)."""
    partes = split_secret(b"12345678", t=2, n=3, label="meu-cofre")
    assert all("meu-cofre" in p for p in partes)
    assert combine_secret(partes[:2], t=2) == b"12345678"

def test_n_grande():
    """Esquema (3, 50) — n grande, formatação de índices preservada."""
    segredo = b"12345678"
    partes = split_secret(segredo, t=3, n=50)
    assert len(partes) == 50
    # Verifica largura de índices (50 → 2 dígitos)
    assert "01/50" in partes[0]
    assert "50/50" in partes[-1]
    assert combine_secret(partes[10:13], t=3) == segredo

def test_partes_repetidas_explicitamente_levanta():
    """Duas cópias da mesma parte são detectadas como duplicata."""
    partes = split_secret(b"12345678", t=2, n=3)
    try:
        combine_secret([partes[0], partes[0]], t=2)
        assert False, "Deveria levantar ShamirError"
    except ShamirError:
        pass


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
