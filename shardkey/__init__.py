"""
shardkey — Divisão de segredos pelo esquema de limiar de Shamir sobre GF(2^n)

API pública de alto nível:

    split_secret(secret_bytes, t, n)          → list[str]   (partes codificadas)
    combine_secret(encoded_parts, t)          → bytes        (segredo recuperado)
    split_secret_diffused(secret_bytes, t, n) → list[str]   (com difusão XTEA)
    combine_secret_diffused(encoded_parts, t) → bytes        (desfaz difusão)

Exemplo:
    from shardkey import split_secret, combine_secret

    partes = split_secret(b"minha_senha_secreta", t=3, n=5)
    segredo = combine_secret(partes[:3], t=3)
    assert segredo == b"minha_senha_secreta"
"""

from __future__ import annotations

from .galois import irred_poly, degree_valid, MAX_DEGREE
from .entropy import random_coefficients
from .shamir import make_shares, recover_secret
from .share import encode_part, decode_part, validate_parts, secret_to_bytes
from .xtea import field_diffuse, field_undiffuse


__all__ = [
    "split_secret",
    "combine_secret",
    "split_secret_diffused",
    "combine_secret_diffused",
    "ShamirError",
]


class ShamirError(ValueError):
    """Exceção base para erros do esquema de limiar."""


# ── Conversão bytes ↔ inteiro de campo ────────────────────────────────────────

def _bytes_to_field(data: bytes) -> tuple[int, int]:
    """Converte bytes para (inteiro, grau). Valida grau."""
    degree = len(data) * 8
    if not degree_valid(degree):
        raise ShamirError(
            f"Tamanho do segredo ({len(data)} bytes = {degree} bits) inválido. "
            f"Deve ser múltiplo de 8 entre 8 e {MAX_DEGREE} bits."
        )
    return int.from_bytes(data, "big"), degree


# ── API pública ───────────────────────────────────────────────────────────────

def split_secret(
    secret_bytes: bytes,
    t: int,
    n: int,
    label: str | None = None,
) -> list[str]:
    """Divide `secret_bytes` em N partes codificadas; t são suficientes para reconstruir.

    Parâmetros:
        secret_bytes : segredo como bytes (tamanho múltiplo de 8 bits, ≤ MAX_DEGREE//8)
        t            : limiar mínimo de partes para recuperação (≥ 2)
        n            : total de partes a gerar (≥ t)
        label        : rótulo opcional para identificar o conjunto de partes

    Retorna lista de N strings no formato canônico "[label-]index/total-HEXVALUE".
    Levanta ShamirError em caso de parâmetros inválidos.
    """
    if t < 2:
        raise ShamirError(f"Limiar t={t} inválido; deve ser ≥ 2.")
    if n < t:
        raise ShamirError(f"Total n={n} deve ser ≥ limiar t={t}.")

    secret, degree = _bytes_to_field(secret_bytes)
    irred = irred_poly(degree)
    coeffs = random_coefficients(t - 1, degree)
    raw_shares = make_shares(secret, t, n, degree, irred, coeffs)

    return [encode_part(i, n, v, degree, label=label) for i, v in raw_shares]


def combine_secret(
    encoded_parts: list[str],
    t: int,
) -> bytes:
    """Reconstrói o segredo a partir de t ou mais partes codificadas.

    Parâmetros:
        encoded_parts : lista de strings de partes (formato canônico)
        t             : limiar do esquema usado na divisão

    Retorna o segredo original como bytes.
    Levanta ShamirError em caso de inconsistência ou partes insuficientes.
    """
    if len(encoded_parts) < t:
        raise ShamirError(
            f"Partes insuficientes: {len(encoded_parts)} fornecidas, {t} necessárias."
        )

    try:
        parts = [decode_part(p) for p in encoded_parts]
        degree = validate_parts(parts)
    except ValueError as e:
        raise ShamirError(str(e)) from e

    irred = irred_poly(degree)
    raw_shares = [(p.index, p.value) for p in parts]

    try:
        secret = recover_secret(raw_shares, t, degree, irred)
    except ValueError as e:
        raise ShamirError(str(e)) from e

    return secret_to_bytes(secret, degree)


def split_secret_diffused(
    secret_bytes: bytes,
    t: int,
    n: int,
    label: str | None = None,
) -> list[str]:
    """Igual a split_secret, mas aplica difusão XTEA ao segredo antes de dividir.

    A difusão impede que o comprimento do segredo seja inferido pelas partes.
    Requer combine_secret_diffused para reconstrução correta.
    Grau mínimo para difusão: 64 bits.
    """
    secret, degree = _bytes_to_field(secret_bytes)
    secret_d = field_diffuse(secret, degree)
    data_d = secret_to_bytes(secret_d, degree)
    return split_secret(data_d, t, n, label=label)


def combine_secret_diffused(
    encoded_parts: list[str],
    t: int,
) -> bytes:
    """Reconstrói e desfaz a difusão XTEA aplicada por split_secret_diffused."""
    data = combine_secret(encoded_parts, t)
    degree = len(data) * 8
    secret_d = int.from_bytes(data, "big")
    secret = field_undiffuse(secret_d, degree)
    return secret_to_bytes(secret, degree)
