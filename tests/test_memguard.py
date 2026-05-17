"""
Testes para memguard.py
"""

import sys
sys.path.insert(0, "/home/ubuntu/segredo-compartilhado/threshold")

from shardkey.memguard import lock_memory, wipe_bytearray, wipe_str_list


# ── lock_memory ───────────────────────────────────────────────────────────────

def test_lock_memory_retorna_bool():
    result = lock_memory()
    assert isinstance(result, bool)

def test_lock_memory_nao_levanta():
    try:
        lock_memory()
    except Exception as e:
        assert False, f"lock_memory() levantou exceção inesperada: {e}"


# ── wipe_bytearray ────────────────────────────────────────────────────────────

def test_wipe_bytearray_zeros():
    buf = bytearray(b"\xDE\xAD\xBE\xEF" * 4)
    wipe_bytearray(buf)
    assert all(b == 0 for b in buf), "Esperado todos os bytes zero após wipe"

def test_wipe_bytearray_tamanho_preservado():
    buf = bytearray(16)
    buf[:] = b"\xFF" * 16
    wipe_bytearray(buf)
    assert len(buf) == 16

def test_wipe_bytearray_vazio():
    buf = bytearray()
    wipe_bytearray(buf)   # não deve levantar

def test_wipe_bytearray_grande():
    buf = bytearray(os.urandom(1024))
    wipe_bytearray(buf)
    assert buf == bytearray(1024)


# ── wipe_str_list ─────────────────────────────────────────────────────────────

def test_wipe_str_list_substitui():
    strings = ["senha123", "outra"]
    wipe_str_list(strings)
    assert all(s == " " * len(s) for s in strings)

def test_wipe_str_list_vazia():
    wipe_str_list([])   # não deve levantar


# ── silent_input não é testado aqui ──────────────────────────────────────────
# Requer TTY interativo; verificado manualmente.


# ── Execução direta ───────────────────────────────────────────────────────────

import os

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
