"""
galois.py — Corpo de Galois GF(2ⁿ)

Um corpo de Galois GF(2ⁿ) contém 2ⁿ elementos. Cada elemento é um
polinômio de grau < n com coeficientes em {0, 1} (aritmética módulo 2).

Representação interna: inteiro Python onde o bit i é o coeficiente de xⁱ.

    Exemplo: 0b1011  →  x³ + x + 1   (bits 3, 1, 0 ligados)

Operações fundamentais:
    Adição       :  a ⊕ b   =  a XOR b          (coeficientes mod 2)
    Multiplicação:  a ⊗ b   =  a · b mod π(x)   (produto polinomial reduzido)
    Inversão     :  a⁻¹     via MDC extendido de Euclides sobre GF(2)

Módulos válidos: n ∈ {8, 16, 24, …, 1024}
"""

# ────────────────────────────────────────────────────────────────────────────
# Tabela de polinômios irredutíveis sobre GF(2)
#
# Para grau n, o polinômio irredutível é:
#
#   π(x) = xⁿ + x^c₀ + x^c₁ + x^c₂ + 1
#
# onde [c₀, c₁, c₂] = IRRED_TABLE[ 3·(n//8 − 1) : 3·(n//8 − 1) + 3 ]
#
# Cobre n ∈ {8, 16, …, 1024} → 128 entradas × 3 coeficientes = 384 valores
# ────────────────────────────────────────────────────────────────────────────
IRRED_TABLE = (
    4,3,1,  5,3,1,  4,3,1,  7,3,2,  5,4,3,  5,3,2,  7,4,2,  4,3,1,
    10,9,3, 9,4,2,  7,6,2,  10,9,6, 4,3,1,  5,4,3,  4,3,1,  7,2,1,
    5,3,2,  7,4,2,  6,3,2,  5,3,2,  15,3,2, 11,3,2, 9,8,7,  7,2,1,
    5,3,2,  9,3,1,  7,3,1,  9,8,3,  9,4,2,  8,5,3,  15,14,10, 10,5,2,
    9,6,2,  9,3,2,  9,5,2,  11,10,1, 7,3,2, 11,2,1, 9,7,4,  4,3,1,
    8,3,1,  7,4,1,  7,2,1,  13,11,6, 5,3,2, 7,3,2,  8,7,5,  12,3,2,
    13,10,6, 5,3,2, 5,3,2,  9,5,2,  9,7,2,  13,4,3, 4,3,1,  11,6,4,
    18,9,6, 19,18,13, 11,3,2, 15,9,6, 4,3,1, 16,5,2, 15,14,6, 8,5,2,
    15,11,2, 11,6,2, 7,5,3, 8,3,1,  19,16,9, 11,9,6, 15,7,6, 13,4,3,
    14,13,3, 13,6,3, 9,5,2, 19,13,6, 19,10,3, 11,6,5, 9,2,1, 14,3,2,
    13,3,1, 7,5,4,  11,9,8, 11,6,5, 23,16,9, 19,14,6, 23,10,2, 8,3,2,
    5,4,3,  9,6,4,  4,3,2,  13,8,6, 13,11,1, 13,10,3, 11,6,5, 19,17,4,
    15,14,7, 13,9,6, 9,7,3, 9,7,1,  14,3,2, 11,8,2,  11,6,4, 13,5,2,
    11,5,1, 11,4,1, 19,10,3, 21,10,6, 13,3,1, 15,7,5, 19,18,10, 7,5,3,
    12,7,2, 7,5,1,  14,9,6, 10,3,2, 15,13,12, 12,11,9, 16,9,7, 12,9,3,
    9,5,2,  17,10,6, 24,9,3, 17,15,13, 5,4,3, 19,17,8, 15,6,3, 19,6,1,
)

# Grau máximo suportado (bits de segurança máximos)
MAX_DEGREE: int = 1024


# ────────────────────────────────────────────────────────────────────────────
# Funções auxiliares — constroem as operações do campo
# ────────────────────────────────────────────────────────────────────────────

def poly_deg(p: int) -> int:
    """Retorna o grau do polinômio p.

    O grau é a posição do bit mais significativo.
    Por convenção, grau(0) = -1.

        p = 0b1011  →  grau = 3   (x³ + x + 1)
        p = 0b0001  →  grau = 0   (1)
        p = 0       →  grau = -1  (polinômio nulo)
    """
    return p.bit_length() - 1


def degree_valid(n: int) -> bool:
    """Retorna True se n é um grau válido para GF(2ⁿ).

    Restrição: n deve ser múltiplo de 8 no intervalo [8, 1024].
    Isso garante que os elementos cabem em bytes inteiros.
    """
    return 8 <= n <= MAX_DEGREE and n % 8 == 0


def irred_poly(n: int) -> int:
    """Retorna o polinômio irredutível π(x) para GF(2ⁿ) como inteiro.

    π(x) = xⁿ + x^c₀ + x^c₁ + x^c₂ + 1

    Um polinômio irredutível não pode ser fatorado em GF(2),
    garantindo que GF(2ⁿ) seja um corpo (todo não-zero tem inverso).

    Levanta ValueError se n não for válido.
    """
    if not degree_valid(n):
        raise ValueError(
            f"Grau inválido: {n}. Deve ser múltiplo de 8 entre 8 e {MAX_DEGREE}."
        )
    base = 3 * (n // 8 - 1)
    c0, c1, c2 = IRRED_TABLE[base], IRRED_TABLE[base + 1], IRRED_TABLE[base + 2]
    return (1 << n) | (1 << c0) | (1 << c1) | (1 << c2) | 1


def gf_reduce(p: int, irred: int, n: int) -> int:
    """Reduz o polinômio p módulo irred em GF(2ⁿ).

    Enquanto grau(p) >= n, subtrai (= XOR em GF(2))
    a versão deslocada de irred que elimina o termo de maior grau.

        p mod π(x):  enquanto grau(p) ≥ n,  p ^= π(x) << (grau(p) - n)
    """
    while poly_deg(p) >= n:
        shift = poly_deg(p) - n
        p ^= irred << shift
    return p


# ────────────────────────────────────────────────────────────────────────────
# Operações fundamentais do corpo GF(2ⁿ)
# ────────────────────────────────────────────────────────────────────────────

def gf_add(a: int, b: int) -> int:
    """Adição em GF(2ⁿ): a ⊕ b.

    Em GF(2), 1 + 1 = 0, então adição de polinômios é XOR bit a bit.
    Independe do grau n — válido para qualquer GF(2ⁿ).

        (x² + 1) + (x² + x) = x + 1   →   0b101 ^ 0b110 = 0b011
    """
    return a ^ b


def gf_mul(a: int, b: int, n: int, irred: int) -> int:
    """Multiplicação em GF(2ⁿ): a ⊗ b mod π(x).

    Algoritmo: multiplicação por deslocamento (shift-and-accumulate).

    Itera sobre cada bit bᵢ de b. Quando bᵢ = 1, acumula a·xⁱ em z.
    A cada passo, a é multiplicado por x (deslocamento de 1 bit)
    e reduzido mod π(x) se o grau ultrapassar n-1.

    Complexidade: O(n) iterações, cada uma com ≤ 3 operações de bit.

        Invariante:  após a iteração i,   z = a · (b mod xⁱ)  em GF(2ⁿ)
    """
    z = 0
    overflow = 1 << n      # bit que indica transbordamento de grau

    for _ in range(n):
        if b & 1:           # bit menos significativo de b está ligado?
            z ^= a          # acumula: z ← z + a·xⁱ
        b >>= 1             # avança para o próximo bit de b
        a <<= 1             # a ← a · x (desloca)
        if a & overflow:    # grau(a) atingiu n: reduz mod π(x)
            a ^= irred

    return z


def gf_inv(a: int, n: int, irred: int) -> int:
    """Inverso multiplicativo em GF(2ⁿ): encontra a⁻¹ tal que a ⊗ a⁻¹ = 1.

    Algoritmo: MDC extendido de Euclides adaptado para polinômios sobre GF(2).

    Mantém dois restos (r₀, r₁) e dois coeficientes (s₀, s₁) tais que:
        r₀ = a · s₀  (mod π)
        r₁ = a · s₁  (mod π)

    A cada passo, elimina o termo de maior grau de r₀ usando r₁.
    Quando r₀ = 1, s₀ é o inverso de a.

    Como π(x) é irredutível, MDC(a, π) = 1 para todo a ≠ 0,
    garantindo que o inverso sempre existe.

    Levanta ValueError se a = 0 (zero não tem inverso em nenhum corpo).
    """
    if a == 0:
        raise ValueError("Zero não tem inverso multiplicativo.")

    r0, r1 = a, irred   # r0 começa em a; r1 começa no polinômio irredutível
    s0, s1 = 1, 0       # coeficientes de Bézout: r_i = a · s_i (mod π)

    while r0 != 1:
        if poly_deg(r0) < poly_deg(r1):
            r0, r1 = r1, r0   # garante grau(r0) ≥ grau(r1)
            s0, s1 = s1, s0

        shift = poly_deg(r0) - poly_deg(r1)
        r0 ^= r1 << shift    # elimina o termo de maior grau de r0
        s0 ^= s1 << shift    # atualiza o coeficiente correspondente

    return s0
