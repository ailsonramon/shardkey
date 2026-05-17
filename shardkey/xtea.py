"""
xtea.py — Cifra de bloco XTEA e camada de difusão

XTEA (eXtended Tiny Encryption Algorithm) é uma cifra de bloco de 64 bits
baseada numa rede de Feistel com 64 meias-rodadas (32 rodadas completas).
Constante de ouro: δ = ⌊(√5 − 1)/2 · 2³²⌋ = 0x9E3779B9

A camada de difusão aplica XTEA em janelas deslizantes sobrepostas,
garantindo que qualquer bit do segredo influencie todos os bits do resultado.
Isso impede que um observador das partes deduza o comprimento do segredo.

Referência matemática:
    Rodada de Feistel:
        v₀ ← v₀ + ((v₁ ≪ 4 ⊕ v₁ ≫ 5) + v₁) ⊕ (sum + K[sum & 3])
    No nosso caso as chaves K são todas zero (sem chave secreta —
    o objetivo é difusão, não confidencialidade por si só).
"""

import struct

# ── Constantes XTEA ───────────────────────────────────────────────────────────
_DELTA      = 0x9E3779B9   # ⌊(√5 − 1)/2 · 2³²⌋ — constante de ouro 32-bit
_ROUNDS     = 32           # 32 rodadas completas (64 meias-rodadas)
_MASK32     = 0xFFFFFFFF   # máscara para manter inteiros em 32 bits

# Número de passagens deslizantes por byte de segurança
# Valor 40 garante difusão completa mesmo para campos pequenos
_PASSES_PER_BYTE = 40


# ── Auxiliares de inteiro 32 bits ─────────────────────────────────────────────

def _u32(v: int) -> int:
    """Trunca v para 32 bits sem sinal (simula overflow de uint32_t em C)."""
    return v & _MASK32


def _u32_add(a: int, b: int) -> int:
    """Soma módulo 2³² (adição de uint32_t)."""
    return (a + b) & _MASK32


def _u32_sub(a: int, b: int) -> int:
    """Subtração módulo 2³² (subtração de uint32_t)."""
    return (a - b) & _MASK32


# ── Cifra XTEA ────────────────────────────────────────────────────────────────

def xtea_encrypt(v0: int, v1: int) -> tuple[int, int]:
    """Cifra XTEA: encripta um bloco de 64 bits (v0, v1) com 32 rodadas.

    Rede de Feistel:
        sum ← 0
        para cada rodada:
            v0 += ((v1 << 4) ⊕ (v1 >> 5) + v1) ⊕ sum
            sum += δ
            v1 += ((v0 << 4) ⊕ (v0 >> 5) + v0) ⊕ sum
    Tudo módulo 2³².
    """
    v0, v1 = _u32(v0), _u32(v1)
    s = 0
    for _ in range(_ROUNDS):
        v0 = _u32_add(v0, _u32((_u32(v1 << 4) ^ (v1 >> 5)) + v1) ^ s)
        s  = _u32_add(s, _DELTA)
        v1 = _u32_add(v1, _u32((_u32(v0 << 4) ^ (v0 >> 5)) + v0) ^ s)
    return v0, v1


def xtea_decrypt(v0: int, v1: int) -> tuple[int, int]:
    """Decifra XTEA: inverte as 32 rodadas de xtea_encrypt.

    Rodadas são aplicadas em ordem reversa com sum decrementado:
        sum ← δ × 32
        para cada rodada (reversa):
            v1 -= ((v0 << 4) ⊕ (v0 >> 5) + v0) ⊕ sum
            sum -= δ
            v0 -= ((v1 << 4) ⊕ (v1 >> 5) + v1) ⊕ sum
    """
    v0, v1 = _u32(v0), _u32(v1)
    s = _u32(_DELTA * _ROUNDS)   # soma acumulada final
    for _ in range(_ROUNDS):
        v1 = _u32_sub(v1, _u32((_u32(v0 << 4) ^ (v0 >> 5)) + v0) ^ s)
        s  = _u32_sub(s, _DELTA)
        v0 = _u32_sub(v0, _u32((_u32(v1 << 4) ^ (v1 >> 5)) + v1) ^ s)
    return v0, v1


# ── Difusão por janela deslizante ─────────────────────────────────────────────

def _apply_to_window(buf: bytearray, pos: int, encrypt: bool) -> None:
    """Aplica XTEA a uma janela circular de 8 bytes começando em pos.

    Lê 8 bytes em posições (pos, pos+1, ..., pos+7) mod len(buf),
    aplica xtea_encrypt ou xtea_decrypt, e escreve de volta.

    A leitura/escrita circular garante que a difusão "envolva" o buffer.
    """
    n = len(buf)
    # Lê dois inteiros uint32 da janela circular
    def read_u32(offset: int) -> int:
        return struct.unpack(">I", bytes(
            buf[(pos + offset + k) % n] for k in range(4)
        ))[0]

    def write_u32(offset: int, val: int) -> None:
        b = struct.pack(">I", val)
        for k in range(4):
            buf[(pos + offset + k) % n] = b[k]

    v0, v1 = read_u32(0), read_u32(4)
    v0, v1 = xtea_encrypt(v0, v1) if encrypt else xtea_decrypt(v0, v1)
    write_u32(0, v0)
    write_u32(4, v1)


def diffuse(data: bytearray) -> None:
    """Aplica a camada de difusão XTEA ao buffer data (in-place).

    Percorre o buffer em passos de 2 bytes, _PASSES_PER_BYTE × len(data)
    vezes no total. Cada passagem cifra uma janela de 8 bytes.
    Após difusão, qualquer bit do input afeta todos os bits do output.
    """
    n = len(data)
    total_steps = _PASSES_PER_BYTE * n
    for step in range(0, total_steps, 2):
        _apply_to_window(data, step % n, encrypt=True)


def undiffuse(data: bytearray) -> None:
    """Inverte a camada de difusão (reverso exato de diffuse).

    Percorre as janelas em ordem inversa, decifrando cada uma.
    """
    n = len(data)
    total_steps = _PASSES_PER_BYTE * n
    for step in range(total_steps - 2, -1, -2):
        _apply_to_window(data, step % n, encrypt=False)


# ── Conversão campo ↔ bytes ───────────────────────────────────────────────────

def int_to_bytes(x: int, n_bytes: int) -> bytearray:
    """Converte inteiro x para bytearray de n_bytes bytes (big-endian)."""
    return bytearray(x.to_bytes(n_bytes, "big"))


def bytes_to_int(data: bytearray) -> int:
    """Converte bytearray para inteiro (big-endian)."""
    return int.from_bytes(data, "big")


# ── API principal: difusão de elemento do campo ───────────────────────────────

def field_diffuse(x: int, degree: int) -> int:
    """Aplica difusão XTEA ao elemento x de GF(2^degree).

    Converte x para bytes, aplica diffuse(), converte de volta.
    Requer degree ≥ 64 (mínimo para que o XTEA seja eficaz).
    Retorna x inalterado com aviso se degree < 64.
    """
    if degree < 64:
        return x   # difusão não eficaz em campos muito pequenos
    n_bytes = degree // 8
    buf = int_to_bytes(x, n_bytes)
    diffuse(buf)
    return bytes_to_int(buf)


def field_undiffuse(x: int, degree: int) -> int:
    """Inverte a difusão XTEA do elemento x de GF(2^degree).

    Inverso exato de field_diffuse: field_undiffuse(field_diffuse(x)) = x.
    """
    if degree < 64:
        return x
    n_bytes = degree // 8
    buf = int_to_bytes(x, n_bytes)
    undiffuse(buf)
    return bytes_to_int(buf)
