"""
Testes para pgp.py

Nota: testes de encrypt/decrypt real requerem chave GPG no keyring local.
Aqui testamos o que é possível sem estado externo: disponibilidade, validação
de parâmetros, e comportamento de erro esperado.
"""

import sys
sys.path.insert(0, "/home/ubuntu/segredo-compartilhado/threshold")

from shardkey.pgp import gpg_available, encrypt_part, decrypt_part, encrypt_parts_to_recipients


# ── gpg_available ─────────────────────────────────────────────────────────────

def test_gpg_available_retorna_bool():
    result = gpg_available()
    assert isinstance(result, bool)

def test_gpg_instalado():
    assert gpg_available(), "gpg não encontrado — necessário para testes PGP"


# ── encrypt_parts_to_recipients — validação de parâmetros ────────────────────

def test_encrypt_parts_tamanhos_diferentes_levanta():
    try:
        encrypt_parts_to_recipients(["parte1", "parte2"], ["dest@a.com"])
        assert False, "Deveria levantar ValueError"
    except ValueError:
        pass

def test_encrypt_parts_lista_vazia_ok():
    result = encrypt_parts_to_recipients([], [])
    assert result == []


# ── encrypt_part — destinatário inexistente ───────────────────────────────────

def test_encrypt_destinatario_desconhecido_levanta():
    if not gpg_available():
        return
    try:
        encrypt_part(b"teste", "ninguem@inexistente.invalid")
        assert False, "Deveria levantar ValueError ou RuntimeError"
    except (ValueError, RuntimeError):
        pass   # comportamento esperado: chave não encontrada


# ── decrypt_part — dados inválidos ────────────────────────────────────────────

def test_decrypt_dados_invalidos_levanta():
    if not gpg_available():
        return
    try:
        decrypt_part(b"isso nao e pgp")
        assert False, "Deveria levantar RuntimeError"
    except RuntimeError:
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
