"""
shamir.py — Esquema de limiar de Shamir sobre GF(2ⁿ)

Dado um segredo s ∈ GF(2ⁿ), o esquema (t, N) funciona assim:

  DIVISÃO:
    Construa o polinômio:
        P(x) = s + c₁x + c₂x² + ⋯ + c_{t-1}·x^{t-1} + xᵗ

    onde c₁, …, c_{t-1} são aleatórios e o termo xᵗ é implícito (coef. = 1).
    As N partes são:  share_i = (i,  P(i))  para i = 1, …, N.

  RECUPERAÇÃO (Interpolação de Lagrange em x=0):
    Dado t pares (xᵢ, yᵢ):
        1. Remova o termo implícito:  yᵢ' = yᵢ ⊕ xᵢᵗ
        2. Aplique Lagrange:
               s = P(0) = Σᵢ yᵢ' · Lᵢ(0)
           onde  Lᵢ(0) = Π_{j≠i} xⱼ · [Π_{j≠i} (xᵢ ⊕ xⱼ)]⁻¹
    A soma é em GF(2ⁿ) (adição = XOR).

Toda a aritmética usa galois.py (gf_add, gf_mul, gf_inv).
"""

from .galois import gf_add, gf_mul, gf_inv


# ────────────────────────────────────────────────────────────────────────────
# Funções auxiliares
# ────────────────────────────────────────────────────────────────────────────

def gf_pow(base: int, exp: int, n: int, irred: int) -> int:
    """Exponenciação em GF(2ⁿ): base^exp por multiplicação repetida.

    Usa o método de exponenciação rápida (quadrado-e-multiplica).
    Complexidade: O(log exp) multiplicações de campo.

        base^0 = 1  (em qualquer corpo, por convenção)
    """
    if exp == 0:
        return 1
    result = 1
    b = base
    e = exp
    while e:
        if e & 1:
            result = gf_mul(result, b, n, irred)
        b = gf_mul(b, b, n, irred)   # b ← b²
        e >>= 1
    return result


def _lagrange_basis_at_zero(
    i: int,
    points: list[tuple[int, int]],
    n: int,
    irred: int,
) -> int:
    """Calcula o i-ésimo polinômio de base de Lagrange avaliado em x=0.

        Lᵢ(0) = Π_{j≠i} (0 − xⱼ) / (xᵢ − xⱼ)

    Em GF(2): 0 − x = x  e  xᵢ − xⱼ = xᵢ ⊕ xⱼ
    Portanto:
        Lᵢ(0) = Π_{j≠i} xⱼ  ·  [Π_{j≠i} (xᵢ ⊕ xⱼ)]⁻¹

    Levanta ValueError se dois pontos tiverem o mesmo x (degenera o denominador).
    """
    xi = points[i][0]
    num = 1   # numerador:   Π_{j≠i} xⱼ
    den = 1   # denominador: Π_{j≠i} (xᵢ ⊕ xⱼ)

    for j, (xj, _) in enumerate(points):
        if j == i:
            continue
        diff = gf_add(xi, xj)
        if diff == 0:
            raise ValueError(
                f"Dois pontos com mesmo índice x={xi} detectados "
                "(parte duplicada ou índice repetido)."
            )
        num = gf_mul(num, xj, n, irred)
        den = gf_mul(den, diff, n, irred)

    return gf_mul(num, gf_inv(den, n, irred), n, irred)


# ────────────────────────────────────────────────────────────────────────────
# Avaliação do polinômio — Método de Horner
# ────────────────────────────────────────────────────────────────────────────

def poly_eval(coeffs: list[int], x: int, n: int, irred: int) -> int:
    """Avalia P(x) pelo método de Horner em GF(2ⁿ).

    O polinômio avaliado é:
        P(x) = coeffs[0] + coeffs[1]·x + ⋯ + coeffs[t-1]·x^{t-1} + xᵗ

    O termo xᵗ (coeficiente 1) é IMPLÍCITO — Horner começa com acc = x,
    o que equivale a iniciar o acúmulo com o coeficiente líder igual a 1.

    Reorganizando por Horner:
        P(x) = c₀ + x·(c₁ + x·(c₂ + ⋯ + x·(c_{t-1} + x)⋯))

    Parâmetros:
        coeffs : [c₀, c₁, …, c_{t-1}]  onde c₀ = segredo
        x      : ponto de avaliação (≥ 1 para partes válidas)
        n      : grau do campo GF(2ⁿ)
        irred  : polinômio irredutível

    Retorna P(x) ∈ GF(2ⁿ).
    """
    # Horner começa com x (coeficiente líder implícito = 1, grau = t)
    acc = x
    for c in reversed(coeffs[1:]):          # percorre c_{t-1}, c_{t-2}, …, c₁
        acc = gf_mul(gf_add(acc, c), x, n, irred)
    return gf_add(acc, coeffs[0])           # adiciona c₀ (o segredo)


# ────────────────────────────────────────────────────────────────────────────
# Divisão do segredo em partes
# ────────────────────────────────────────────────────────────────────────────

def make_shares(
    secret: int,
    threshold: int,
    n_shares: int,
    n: int,
    irred: int,
    rand_coeffs: list[int],
) -> list[tuple[int, int]]:
    """Divide o segredo em n_shares partes usando o esquema (threshold, n_shares).

    Constrói o polinômio P com:
        coeffs = [secret, rand_coeffs[0], rand_coeffs[1], …, rand_coeffs[t-2]]
    e avalia P(i) para i = 1, …, n_shares.

    Parâmetros:
        secret      : inteiro em GF(2ⁿ), o segredo a proteger
        threshold   : t mínimo de partes para recuperar o segredo
        n_shares    : N total de partes a gerar (N ≥ t)
        n           : grau do campo GF(2ⁿ)
        irred       : polinômio irredutível
        rand_coeffs : t−1 coeficientes aleatórios [c₁, …, c_{t-1}]

    Retorna lista de N tuplas (índice, valor_da_parte).
    """
    if len(rand_coeffs) != threshold - 1:
        raise ValueError(
            f"Necessário exatamente {threshold - 1} coeficiente(s) aleatório(s), "
            f"recebido {len(rand_coeffs)}."
        )
    if n_shares < threshold:
        raise ValueError(
            f"n_shares ({n_shares}) deve ser ≥ threshold ({threshold})."
        )

    coeffs = [secret] + rand_coeffs   # P(x) = secret + c₁x + ⋯ + c_{t-1}x^{t-1} + xᵗ

    return [(i, poly_eval(coeffs, i, n, irred)) for i in range(1, n_shares + 1)]


# ────────────────────────────────────────────────────────────────────────────
# Interpolação de Lagrange em x = 0 (recuperação do segredo)
# ────────────────────────────────────────────────────────────────────────────

def lagrange_at_zero(
    points: list[tuple[int, int]],
    n: int,
    irred: int,
) -> int:
    """Recupera P(0) por interpolação de Lagrange em GF(2ⁿ).

    Dado t pontos (xᵢ, yᵢ) de um polinômio de grau ≤ t−1:

        P(0) = Σᵢ yᵢ · Lᵢ(0)

    onde Lᵢ(0) é o i-ésimo polinômio de base de Lagrange em x=0.

    Parâmetros:
        points : lista de t tuplas (xᵢ, yᵢ) — pontos já ajustados (sem xᵢᵗ)
        n      : grau do campo
        irred  : polinômio irredutível

    Retorna P(0) ∈ GF(2ⁿ).
    """
    result = 0
    for i, (_, yi) in enumerate(points):
        li = _lagrange_basis_at_zero(i, points, n, irred)
        result = gf_add(result, gf_mul(yi, li, n, irred))
    return result


# ────────────────────────────────────────────────────────────────────────────
# Recuperação do segredo a partir das partes
# ────────────────────────────────────────────────────────────────────────────

def recover_secret(
    shares: list[tuple[int, int]],
    threshold: int,
    n: int,
    irred: int,
) -> int:
    """Recupera o segredo a partir de exatamente threshold partes.

    Passos:
        1. Verifica consistência das partes (quantidade e índices únicos).
        2. Remove o termo implícito xᵢᵗ de cada parte:
               yᵢ' = yᵢ ⊕ xᵢᵗ
           (desfaz o coeficiente líder implícito do polinômio de divisão)
        3. Aplica interpolação de Lagrange em x=0 sobre (xᵢ, yᵢ').
        4. O resultado é s = P(0) = o segredo.

    Levanta ValueError se as partes forem insuficientes ou inconsistentes.
    """
    if len(shares) < threshold:
        raise ValueError(
            f"Partes insuficientes: {len(shares)} fornecidas, "
            f"{threshold} necessárias."
        )

    used = shares[:threshold]

    # Verifica índices duplicados
    indices = [xi for xi, _ in used]
    if len(set(indices)) != len(indices):
        raise ValueError("Parte duplicada detectada (mesmo índice usado duas vezes).")

    # Ajuste: remove o termo xᵢᵗ de cada parte
    # P(xᵢ) = s + c₁xᵢ + ⋯ + c_{t-1}xᵢ^{t-1} + xᵢᵗ
    # yᵢ' = P(xᵢ) ⊕ xᵢᵗ  = s + c₁xᵢ + ⋯ + c_{t-1}xᵢ^{t-1}  (grau t-1)
    adjusted = [
        (xi, gf_add(yi, gf_pow(xi, threshold, n, irred)))
        for xi, yi in used
    ]

    # Lagrange em x=0 sobre os pontos ajustados → P'(0) = s
    return lagrange_at_zero(adjusted, n, irred)
