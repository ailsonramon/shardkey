"""
entropy.py — Fonte de aleatoriedade criptograficamente segura

Usa o módulo `secrets` da stdlib Python (≥3.6), que lê de /dev/urandom
(Linux/macOS) ou CryptGenRandom (Windows). Garante distribuição uniforme
sem viés de módulo.

Diferença do código C de referência:
  C: usa /dev/random diretamente (bloqueia quando entropia esgota)
  Python: usa secrets (equivale a /dev/urandom, não bloqueia)
  Para uso interativo, /dev/urandom é suficientemente seguro.
"""

import secrets


def random_bits(n_bits: int) -> int:
    """Gera um inteiro aleatório de exatamente n_bits bits.

    Lê n_bits//8 bytes de entropia e converte para inteiro big-endian.
    n_bits deve ser múltiplo de 8 (garantido pelos graus válidos do campo).

    O valor retornado está em [0, 2^n_bits).
    """
    n_bytes = n_bits // 8
    return int.from_bytes(secrets.token_bytes(n_bytes), "big")


def random_field_element(degree: int) -> int:
    """Gera um elemento aleatório de GF(2^degree).

    Retorna um inteiro em [0, 2^degree) com distribuição uniforme.
    Usado para gerar os coeficientes aleatórios do polinômio de Shamir.
    """
    return random_bits(degree)


def random_coefficients(count: int, degree: int) -> list[int]:
    """Gera `count` coeficientes aleatórios para o polinômio de Shamir.

    Cada coeficiente é um elemento independente e uniforme de GF(2^degree).
    Corresponde a [c₁, c₂, …, c_{t-1}] na divisão do segredo.
    """
    return [random_field_element(degree) for _ in range(count)]


def random_below(n: int) -> int:
    """Gera inteiro uniformemente aleatório em [0, n) sem viés de módulo.

    Usa `secrets.randbelow()` que aplica rejeição amostral:
    - Gera candidato aleatório
    - Rejeita se fora do maior múltiplo de n que cabe em k bits
    - Garante distribuição exatamente uniforme

    Corrige o bug do código C: `cprng_short() % dictsize` tem viés
    porque 65536 não é múltiplo de dictsize na maioria dos casos.
    """
    return secrets.randbelow(n)
