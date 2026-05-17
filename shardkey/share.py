"""
share.py — Codificação e decodificação de partes do segredo

Formato canônico das partes:
    [label-]index/total-hexvalue

Exemplos:
    "cofre-03/10-deadbeef0123456789abcdef"   (com label e total)
    "03/10-deadbeef0123456789abcdef"          (sem label)
    "3-deadbeef0123456789abcdef"              (forma mínima, sem total)

Onde:
    label    : identificador opcional para o projeto (ex: "cofre", "senha")
    index    : posição desta parte (inteiro, ≥1), zero-preenchido
    total    : total de partes geradas (opcional), zero-preenchido igual ao index
    hexvalue : valor da parte em hexadecimal maiúsculo, zero-preenchido até degree//4 dígitos

O grau do campo é inferido de len(hexvalue) * 4.
"""

from __future__ import annotations
import re
from dataclasses import dataclass
from .galois import degree_valid, MAX_DEGREE


# ── Dataclass de uma parte ────────────────────────────────────────────────────

@dataclass
class Part:
    """Representa uma parte decodificada do segredo."""
    index: int           # posição da parte (1-based)
    value: int           # valor inteiro da parte em GF(2^degree)
    degree: int          # grau do campo, inferido de len(hexvalue)*4
    total: int | None    # total de partes (None se não informado)
    label: str | None    # rótulo opcional (None se não informado)

    @property
    def hex_value(self) -> str:
        """Valor da parte como string hexadecimal maiúsculo, zero-preenchida."""
        width = self.degree // 4
        return format(self.value, f"0{width}X")


# ── Codificação ───────────────────────────────────────────────────────────────

def encode_part(
    index: int,
    total: int,
    value: int,
    degree: int,
    label: str | None = None,
) -> str:
    """Codifica uma parte como string no formato canônico.

    A largura do campo index e total é determinada por len(str(total)),
    garantindo alinhamento quando as partes são listadas verticalmente.

    Parâmetros:
        index  : índice desta parte (1-based)
        total  : total de partes geradas
        value  : valor inteiro da parte em GF(2^degree)
        degree : grau do campo (determina largura do hex)
        label  : rótulo opcional (sem hífens internos recomendado)

    Retorna string no formato "[label-]index/total-hexvalue".
    """
    width  = len(str(total))             # largura dos campos numéricos
    hex_w  = degree // 4                 # largura do campo hex (nibbles)
    idx    = f"{index:0{width}d}"
    tot    = f"{total:0{width}d}"
    hexval = format(value, f"0{hex_w}X")

    parts = []
    if label:
        parts.append(label)
    parts.append(f"{idx}/{tot}")
    result = "-".join(parts) + "-" + hexval
    return result


# ── Decodificação ─────────────────────────────────────────────────────────────

# Padrão: captura (label opcional) - (index/total OU index) - (hexvalue)
_PATTERN_FULL    = re.compile(r"^(.+)-(\d+)/(\d+)-([0-9A-Fa-f]+)$")
_PATTERN_NO_LBL  = re.compile(r"^(\d+)/(\d+)-([0-9A-Fa-f]+)$")
_PATTERN_MINIMAL = re.compile(r"^(\d+)-([0-9A-Fa-f]+)$")


def decode_part(text: str) -> Part:
    """Decodifica uma string de parte nos três formatos suportados.

    Formatos aceitos (em ordem de tentativa):
        1. "label-index/total-hexvalue"   → label, index, total, value
        2. "index/total-hexvalue"          → sem label, com total
        3. "index-hexvalue"               → forma mínima

    Levanta ValueError se o formato não for reconhecido ou o grau inválido.
    """
    text = text.strip()

    # Formato 1: com label e total
    m = _PATTERN_FULL.match(text)
    if m:
        label, idx, tot, hexval = m.groups()
        return _build_part(int(idx), hexval, int(tot), label)

    # Formato 2: sem label, com total
    m = _PATTERN_NO_LBL.match(text)
    if m:
        idx, tot, hexval = m.groups()
        return _build_part(int(idx), hexval, int(tot), None)

    # Formato 3: mínimo (apenas index e hexvalue)
    m = _PATTERN_MINIMAL.match(text)
    if m:
        idx, hexval = m.groups()
        return _build_part(int(idx), hexval, None, None)

    raise ValueError(
        f"Formato de parte não reconhecido: {text!r}\n"
        "Esperado: [label-]index/total-hexvalue  ou  index-hexvalue"
    )


def _build_part(
    index: int,
    hexval: str,
    total: int | None,
    label: str | None,
) -> Part:
    """Constrói um Part a partir dos componentes decodificados."""
    degree = len(hexval) * 4
    if not degree_valid(degree):
        raise ValueError(
            f"Grau inválido inferido da parte: {degree} bits "
            f"(hexvalue de {len(hexval)} dígitos). "
            f"Deve ser múltiplo de 8 entre 8 e {MAX_DEGREE}."
        )
    value = int(hexval, 16)
    return Part(index=index, value=value, degree=degree, total=total, label=label)


# ── Validação de consistência ─────────────────────────────────────────────────

def validate_parts(parts: list[Part]) -> int:
    """Verifica que um conjunto de partes é consistente entre si.

    Verifica:
        - Todas as partes têm o mesmo grau (mesmo nível de segurança)
        - Nenhum índice se repete (parte duplicada indica erro do usuário)

    Retorna o grau comum das partes.
    Levanta ValueError descrevendo a primeira inconsistência encontrada.
    """
    if not parts:
        raise ValueError("Nenhuma parte fornecida.")

    grau_ref = parts[0].degree
    for i, p in enumerate(parts[1:], start=1):
        if p.degree != grau_ref:
            raise ValueError(
                f"Parte {i+1} tem grau {p.degree} bits, "
                f"mas a parte 1 tem grau {grau_ref} bits. "
                "Todas as partes devem ter o mesmo nível de segurança."
            )

    indices = [p.index for p in parts]
    seen = set()
    for idx in indices:
        if idx in seen:
            raise ValueError(
                f"Índice {idx} aparece mais de uma vez. "
                "Cada parte deve ser usada no máximo uma vez."
            )
        seen.add(idx)

    return grau_ref


def secret_to_bytes(secret_int: int, degree: int) -> bytes:
    """Converte o inteiro recuperado para bytes (big-endian, tamanho fixo)."""
    return secret_int.to_bytes(degree // 8, "big")


def bytes_to_secret(data: bytes, degree: int) -> int:
    """Converte bytes do segredo para inteiro de campo."""
    if len(data) * 8 != degree:
        raise ValueError(
            f"Tamanho incorreto: {len(data)} bytes para campo de {degree} bits."
        )
    return int.from_bytes(data, "big")
