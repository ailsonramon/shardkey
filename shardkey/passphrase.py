"""
passphrase.py — Geração de senhas Diceware por seleção uniforme de palavras

Diceware é um método de criação de senhas memoráveis escolhendo palavras
aleatórias de uma lista (wordlist). A entropia é:
    H = n_words × log₂(|wordlist|)  bits

Exemplo: 6 palavras de lista 7776 = 6 × 12.9 ≈ 77.5 bits de entropia.

Wordlists disponíveis (embutidas no pacote em shardkey/data/diceware/):
    "en"     — Inglês, ~1399 palavras
    "pt-br"  — Português Brasileiro, ~1296 palavras
    "beale"  — Inglês extendido (Beale), 7776 palavras
"""

from __future__ import annotations
import math
from pathlib import Path
from .entropy import random_below


# Localização das wordlists embutidas no pacote
_DATA_DIR = Path(__file__).parent / "data" / "diceware"

_BUILTIN_LISTS = {
    "en":    "en.txt",
    "pt-br": "pt-br.txt",
    "beale": "beale.txt",
}


# ── Carregamento de wordlist ──────────────────────────────────────────────────

def load_wordlist(name_or_path: str) -> list[str]:
    """Carrega e retorna uma wordlist como lista de strings.

    Aceita:
        - Nome de lista embutida: "en", "pt-br", "beale"
        - Caminho para arquivo de texto (uma palavra por linha)

    Linhas que começam com "# " (hash+espaço) são ignoradas (cabeçalho).
    Linhas vazias são ignoradas.

    Levanta FileNotFoundError se o arquivo não for encontrado.
    Levanta ValueError se a lista resultante estiver vazia.
    """
    if name_or_path in _BUILTIN_LISTS:
        path = _DATA_DIR / _BUILTIN_LISTS[name_or_path]
    else:
        path = Path(name_or_path)

    if not path.exists():
        raise FileNotFoundError(f"Wordlist não encontrada: {path}")

    words = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("# ") or line == "":
            continue
        words.append(line)

    if not words:
        raise ValueError(f"Wordlist vazia: {path}")

    return words


# ── Geração de passphrase ─────────────────────────────────────────────────────

def generate_passphrase(
    n_words: int,
    wordlist: list[str],
    separator: str = " ",
) -> str:
    """Gera uma passphrase com `n_words` palavras escolhidas uniformemente.

    Usa `random_below` (sem viés de módulo) para selecionar cada palavra.
    Palavras são unidas por `separator` (padrão: espaço).

    Parâmetros:
        n_words  : número de palavras na passphrase (≥ 1)
        wordlist : lista de palavras candidatas
        separator: caractere(s) para separar palavras

    Retorna a passphrase como string.
    """
    if n_words < 1:
        raise ValueError(f"n_words deve ser ≥ 1, recebido {n_words}.")
    if not wordlist:
        raise ValueError("Wordlist vazia.")

    chosen = [wordlist[random_below(len(wordlist))] for _ in range(n_words)]
    return separator.join(chosen)


# ── Entropia estimada ─────────────────────────────────────────────────────────

def passphrase_entropy_bits(n_words: int, wordlist_size: int) -> float:
    """Entropia Diceware: H = n_words × log₂(wordlist_size).

    Representa o custo real de ataque quando o adversário sabe que a senha
    foi gerada com Diceware e ataca por palavra, não por caractere.
    """
    if wordlist_size < 2:
        raise ValueError("Wordlist deve ter pelo menos 2 palavras.")
    return n_words * math.log2(wordlist_size)


def _charset_size(passphrase: str) -> int:
    """Determina o tamanho do alfabeto de caracteres presentes na passphrase.

    Classes consideradas:
        letras minúsculas a-z   → 26
        letras maiúsculas A-Z   → 26
        dígitos 0-9             → 10
        espaço                  →  1
        outros símbolos         → 32  (símbolos printáveis comuns)
    """
    pool = 0
    if any(c.islower() for c in passphrase):
        pool += 26
    if any(c.isupper() for c in passphrase):
        pool += 26
    if any(c.isdigit() for c in passphrase):
        pool += 10
    if " " in passphrase:
        pool += 1
    if any(not c.isalnum() and c != " " for c in passphrase):
        pool += 32
    return pool


def character_entropy_bits(passphrase: str) -> float:
    """Entropia por caractere: H = len(passphrase) × log₂(charset_size).

    Modelo usado por medidores genéricos de força de senha. Trata cada
    posição como uma escolha independente e uniforme sobre o alfabeto de
    caracteres — superestima a entropia quando a senha é uma frase Diceware,
    porque palavras inteiras chegam juntas, não caractere a caractere.
    """
    if not passphrase:
        return 0.0
    pool = _charset_size(passphrase)
    return len(passphrase) * math.log2(pool)


def entropy_report(n_words: int, wordlist_size: int, passphrase: str) -> dict:
    """Retorna análise completa de entropia nos dois modelos.

    Campos do dicionário retornado:
        diceware_bits  : entropia real (ataque por palavra)
        character_bits : entropia por caractere (ataque posicional)
        length         : comprimento total da passphrase
        charset_size   : tamanho do alfabeto detectado
        wordlist_size  : tamanho da wordlist usada
        n_words        : número de palavras
    """
    return {
        "diceware_bits":  passphrase_entropy_bits(n_words, wordlist_size),
        "character_bits": character_entropy_bits(passphrase),
        "length":         len(passphrase),
        "charset_size":   _charset_size(passphrase),
        "wordlist_size":  wordlist_size,
        "n_words":        n_words,
    }
