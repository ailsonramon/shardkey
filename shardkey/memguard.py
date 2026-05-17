"""
memguard.py — Proteção de dados sensíveis em memória e no terminal

Três responsabilidades:
  1. lock_memory()   — impede que páginas de processo sejam swapped para disco
  2. silent_input()  — lê entrada do usuário sem eco no terminal
  3. wipe_bytearray() — sobrescreve buffer mutável com zeros
"""

import ctypes
import ctypes.util
import os
import sys
import termios
import tty
from contextlib import contextmanager


# ── Travamento de memória (mlockall) ──────────────────────────────────────────

_MCL_CURRENT = 1   # trava páginas já mapeadas
_MCL_FUTURE  = 2   # trava páginas que forem mapeadas no futuro

def lock_memory() -> bool:
    """Tenta travar toda a memória do processo contra swap.

    Usa mlockall(MCL_CURRENT | MCL_FUTURE) via libc.
    Retorna True se bem-sucedido, False caso contrário (sem privilégio, etc.).
    Falha silenciosa: o programa continua operando sem swap-lock.
    """
    libc_name = ctypes.util.find_library("c")
    if libc_name is None:
        return False
    try:
        libc = ctypes.CDLL(libc_name, use_errno=True)
        ret = libc.mlockall(_MCL_CURRENT | _MCL_FUTURE)
        return ret == 0
    except OSError:
        return False


# ── Leitura silenciosa do terminal ────────────────────────────────────────────

@contextmanager
def _echo_off(fd: int):
    """Desativa temporariamente o eco do terminal no descritor fd."""
    try:
        old = termios.tcgetattr(fd)
    except termios.error:
        yield   # não é um terminal real (pipe, redirect) — nada a fazer
        return

    try:
        tty.setraw(fd, termios.TCSADRAIN)
        new = termios.tcgetattr(fd)
        new[3] &= ~termios.ECHO       # desativa ECHO
        new[3] |= termios.ICANON      # mantém modo canônico (leitura por linha)
        new[3] |= termios.ISIG        # mantém sinais (Ctrl+C, Ctrl+Z)
        termios.tcsetattr(fd, termios.TCSADRAIN, new)
        yield
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def silent_input(prompt: str = "") -> str:
    """Lê uma linha do stdin sem exibir os caracteres digitados.

    Exibe `prompt` em stderr (que não é redirecionado normalmente),
    lê de stdin com eco desativado, imprime newline após a entrada.

    Retorna a string lida sem '\\n' no final.
    """
    if prompt:
        sys.stderr.write(prompt)
        sys.stderr.flush()

    stdin_fd = sys.stdin.fileno()
    with _echo_off(stdin_fd):
        line = sys.stdin.readline()

    sys.stderr.write("\n")
    sys.stderr.flush()
    return line.rstrip("\n")


# ── Limpeza segura de buffers ─────────────────────────────────────────────────

def wipe_bytearray(buf: bytearray) -> None:
    """Sobrescreve o conteúdo de `buf` com zeros in-place.

    Usa `memoryview` para escrever diretamente nos bytes do bytearray,
    evitando criar cópias intermediárias do dado sensível.
    """
    view = memoryview(buf)
    for i in range(len(view)):
        view[i] = 0


def wipe_str_list(strings: list) -> None:
    """Tenta sobrescrever strings em uma lista com espaços.

    Python não garante que strings sejam mutáveis, mas este esforço
    reduz a janela de exposição em memória para dados de curta duração.
    Útil como medida de boa-fé; não é garantia criptográfica.
    """
    for i in range(len(strings)):
        strings[i] = " " * len(strings[i])
