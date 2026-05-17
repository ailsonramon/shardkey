"""
test_smoke.py — Teste end-to-end do CLI instalado via subprocess

Valida que o comando `shardkey` (instalado via pip install -e .) funciona
no PATH e que o fluxo split→combine recupera o segredo original.

Se o comando não estiver no PATH (pacote não instalado), todos os testes
são ignorados graciosamente.
"""

import sys
import os
import subprocess
import shutil
import tempfile
from pathlib import Path

# Localização do CLI dentro do venv do projeto
_VENV_CLI = Path(__file__).parent.parent / ".venv" / "bin" / "shardkey"

# Garante import de shardkey para verificações auxiliares
sys.path.insert(0, str(Path(__file__).parent.parent))


def _cli_disponivel() -> bool:
    """Retorna True se o binário shardkey existe e é executável."""
    return _VENV_CLI.is_file() and os.access(_VENV_CLI, os.X_OK)


def _run_cli(args: list[str], stdin: str = "", timeout: float = 5.0) -> subprocess.CompletedProcess:
    """Executa o CLI shardkey com argumentos dados, retorna o resultado."""
    return subprocess.run(
        [str(_VENV_CLI)] + args,
        input=stdin,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


# ── Disponibilidade ──────────────────────────────────────────────────────────

def test_cli_instalado():
    assert _cli_disponivel(), (
        f"CLI shardkey não encontrado em {_VENV_CLI}. "
        "Execute: pip install -e ."
    )


def test_help_retorna_zero():
    if not _cli_disponivel():
        return
    r = _run_cli(["--help"])
    assert r.returncode == 0
    assert "split" in r.stdout
    assert "combine" in r.stdout


# ── Round-trip com arquivos ──────────────────────────────────────────────────

def test_split_combine_passphrase():
    """Gera passphrase, divide em 3 partes, recupera com 2."""
    if not _cli_disponivel():
        return

    with tempfile.TemporaryDirectory() as d:
        # SPLIT
        r = _run_cli([
            "split", "-t", "2", "-n", "3",
            "--passphrase", "--words", "4",
            "--output-dir", d,
        ])
        assert r.returncode == 0, f"split falhou: {r.stderr}"

        # Captura passphrase do stderr
        passphrase = None
        for line in r.stderr.splitlines():
            if line.startswith("Passphrase: "):
                passphrase = line[len("Passphrase: "):]
        assert passphrase is not None, "Passphrase não encontrada no stderr"

        # Verifica arquivos criados
        files = sorted(Path(d).glob("parte_*.txt"))
        assert len(files) == 3, f"Esperado 3 arquivos, obtido {len(files)}"

        # COMBINE com 2 das 3 partes
        r = _run_cli([
            "combine", "-t", "2",
            "--from-files", str(files[0]), str(files[1]),
        ])
        assert r.returncode == 0, f"combine falhou: {r.stderr}"
        assert r.stdout.strip() == passphrase, (
            f"recuperado {r.stdout.strip()!r} != {passphrase!r}"
        )


def test_split_combine_diffuse():
    """Round-trip com difusão XTEA ativada em ambos lados."""
    if not _cli_disponivel():
        return

    with tempfile.TemporaryDirectory() as d:
        r = _run_cli([
            "split", "-t", "3", "-n", "5",
            "--passphrase", "--words", "8",   # 8 palavras → mais bytes
            "--diffuse",
            "--output-dir", d,
        ])
        assert r.returncode == 0, f"split falhou: {r.stderr}"

        passphrase = None
        for line in r.stderr.splitlines():
            if line.startswith("Passphrase: "):
                passphrase = line[len("Passphrase: "):]
        assert passphrase is not None

        files = sorted(Path(d).glob("parte_*.txt"))
        assert len(files) == 5

        # Combina com 3 partes não-sequenciais
        r = _run_cli([
            "combine", "-t", "3", "--diffuse",
            "--from-files", str(files[1]), str(files[3]), str(files[4]),
        ])
        assert r.returncode == 0, f"combine falhou: {r.stderr}"
        assert r.stdout.strip() == passphrase


def test_combine_partes_insuficientes_falha():
    """Combinar com menos partes que o limiar deve falhar."""
    if not _cli_disponivel():
        return

    with tempfile.TemporaryDirectory() as d:
        r = _run_cli([
            "split", "-t", "3", "-n", "5",
            "--passphrase", "--words", "4",
            "--output-dir", d,
        ])
        assert r.returncode == 0

        files = sorted(Path(d).glob("parte_*.txt"))

        # Só 2 arquivos quando t=3
        r = _run_cli([
            "combine", "-t", "3",
            "--from-files", str(files[0]), str(files[1]),
        ])
        assert r.returncode == 1
        assert "from-files" in r.stderr or "insuficientes" in r.stderr.lower()


# ── Execução direta ──────────────────────────────────────────────────────────

if __name__ == "__main__":
    testes = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passou, falhou = 0, 0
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
