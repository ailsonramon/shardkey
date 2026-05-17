"""
pgp.py — Criptografia PGP de partes via subprocess gpg

Cada parte pode ser criptografada para um destinatário diferente usando
a chave pública GPG do destinatário (identificada por e-mail ou key-ID).

Depende apenas de `subprocess` e da instalação local do `gpg`.
Não usa CryptLib — substitui pgp.c por chamadas ao gpg do sistema.

Fluxo:
    encrypt_part(plaintext, recipient) → bytes cifrados (armored ASCII)
    decrypt_part(ciphertext)           → bytes decifrados (requer chave privada)
"""

from __future__ import annotations
import subprocess
import shutil


# ── Verificação de disponibilidade ────────────────────────────────────────────

def gpg_available() -> bool:
    """Retorna True se `gpg` estiver instalado e acessível no PATH."""
    return shutil.which("gpg") is not None


def _require_gpg() -> None:
    if not gpg_available():
        raise RuntimeError(
            "gpg não encontrado. Instale o GnuPG para usar criptografia PGP."
        )


# ── Criptografia ──────────────────────────────────────────────────────────────

def encrypt_part(plaintext: bytes, recipient: str) -> bytes:
    """Criptografa `plaintext` para o destinatário GPG indicado.

    Parâmetros:
        plaintext : dados a criptografar (ex: a string da parte codificada)
        recipient : identificador do destinatário (e-mail ou key-ID GPG)

    Retorna os bytes do bloco PGP em formato ASCII-armored.
    Levanta RuntimeError se gpg não estiver disponível ou falhar.
    Levanta ValueError se o destinatário não for encontrado no keyring.
    """
    _require_gpg()

    result = subprocess.run(
        [
            "gpg",
            "--batch",
            "--yes",
            "--armor",
            "--encrypt",
            "--recipient", recipient,
        ],
        input=plaintext,
        capture_output=True,
    )

    if result.returncode != 0:
        stderr = result.stderr.decode(errors="replace")
        if "No public key" in stderr or "unusable public key" in stderr:
            raise ValueError(
                f"Chave pública não encontrada para: {recipient!r}\n"
                "Importe a chave com: gpg --import <chave.asc>"
            )
        raise RuntimeError(
            f"gpg falhou (código {result.returncode}):\n{stderr}"
        )

    return result.stdout


# ── Decriptografia ────────────────────────────────────────────────────────────

def decrypt_part(ciphertext: bytes) -> bytes:
    """Decriptografa um bloco PGP usando a chave privada local.

    Parâmetros:
        ciphertext : bytes do bloco PGP (ASCII-armored ou binário)

    Retorna os bytes decifrados.
    Levanta RuntimeError se gpg falhar (chave ausente, passphrase errada, etc.).
    """
    _require_gpg()

    result = subprocess.run(
        [
            "gpg",
            "--batch",
            "--decrypt",
        ],
        input=ciphertext,
        capture_output=True,
    )

    if result.returncode != 0:
        stderr = result.stderr.decode(errors="replace")
        raise RuntimeError(
            f"gpg decrypt falhou (código {result.returncode}):\n{stderr}"
        )

    return result.stdout


# ── Criptografia em lote ──────────────────────────────────────────────────────

def encrypt_parts_to_recipients(
    parts: list[str],
    recipients: list[str],
) -> list[bytes]:
    """Criptografa cada parte para o destinatário correspondente.

    Parâmetros:
        parts      : lista de strings das partes codificadas
        recipients : lista de destinatários GPG (mesmo tamanho que parts)

    Retorna lista de blocos PGP (bytes) na mesma ordem.
    Levanta ValueError se as listas tiverem tamanhos diferentes.
    """
    if len(parts) != len(recipients):
        raise ValueError(
            f"Número de partes ({len(parts)}) difere do número de "
            f"destinatários ({len(recipients)})."
        )

    return [
        encrypt_part(part.encode(), recipient)
        for part, recipient in zip(parts, recipients)
    ]
