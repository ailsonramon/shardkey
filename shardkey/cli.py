"""
cli.py — Interface de linha de comando do shardkey

Subcomandos:
    split    — divide um segredo em N partes (exige t para reconstruir)
    combine  — reconstrói o segredo a partir de t partes fornecidas

Exemplos:
    shardkey split -t 3 -n 5
    shardkey split -t 2 -n 3 --label cofre --diffuse
    shardkey split -t 3 -n 5 --passphrase --wordlist beale --words 6
    shardkey split -t 2 -n 3 --encrypt-to a@x.com,b@x.com,c@x.com --output-dir ./partes
    shardkey combine -t 3
    shardkey combine -t 3 --from-files parte_01.txt parte_02.txt parte_03.txt
    shardkey combine -t 3 --decrypt --from-files parte_01.pgp parte_02.pgp parte_03.pgp
"""

from __future__ import annotations
import argparse
import sys
from pathlib import Path

from .galois import irred_poly, degree_valid, MAX_DEGREE
from .entropy import random_coefficients
from .shamir import make_shares, recover_secret
from .share import encode_part, decode_part, validate_parts, secret_to_bytes
from .xtea import field_diffuse, field_undiffuse
from .memguard import lock_memory, silent_input
from .passphrase import load_wordlist, generate_passphrase, entropy_report
from .pgp import encrypt_part as pgp_encrypt, decrypt_part as pgp_decrypt, gpg_available


# ── Helpers de I/O de segredo ────────────────────────────────────────────────

def _read_secret_hex() -> tuple[int, int]:
    """Lê segredo em hexadecimal do stdin (sem eco). Retorna (valor, grau)."""
    raw = silent_input("Segredo (hex): ").strip()
    if not raw:
        raise ValueError("Segredo vazio.")
    if len(raw) % 2 != 0:
        raise ValueError(
            f"Hexadecimal deve ter número par de dígitos, recebido {len(raw)}."
        )
    degree = len(raw) * 4
    if not degree_valid(degree):
        raise ValueError(
            f"Grau inferido {degree} bits é inválido. "
            f"Deve ser múltiplo de 8 entre 8 e {MAX_DEGREE}."
        )
    return int(raw, 16), degree


def _read_secret_bytes() -> tuple[int, int]:
    """Lê segredo como texto UTF-8 do stdin (sem eco). Retorna (valor, grau)."""
    raw = silent_input("Segredo (texto): ").strip()
    if not raw:
        raise ValueError("Segredo vazio.")
    data = raw.encode("utf-8")
    degree = len(data) * 8
    if not degree_valid(degree):
        raise ValueError(
            f"Segredo UTF-8 de {len(data)} bytes = {degree} bits: grau inválido. "
            f"Deve ser múltiplo de 8 entre 8 e {MAX_DEGREE}."
        )
    return int.from_bytes(data, "big"), degree


# ── Helpers de I/O de partes ─────────────────────────────────────────────────

def _read_parts_from_stdin(t: int):
    """Lê t partes interativamente do stdin, uma por linha."""
    print(f"Digite {t} partes (uma por linha):", file=sys.stderr)
    parts = []
    for i in range(t):
        line = input(f"  Parte {i+1}: ").strip()
        parts.append(decode_part(line))
    return parts


def _read_parts_from_files(paths: list[str], decrypt: bool):
    """Lê partes de arquivos; se decrypt=True, decifra PGP antes de decodificar."""
    parts = []
    for path in paths:
        data = Path(path).read_bytes()
        if decrypt:
            data = pgp_decrypt(data)
        text = data.decode("utf-8").strip()
        parts.append(decode_part(text))
    return parts


def _write_parts_to_files(
    encoded_parts: list[str],
    output_dir: Path,
    recipients: list[str] | None,
) -> list[Path]:
    """Escreve cada parte em DIR/parte_NN.{txt|pgp}; criptografa se recipients dado."""
    output_dir.mkdir(parents=True, exist_ok=True)
    width = max(2, len(str(len(encoded_parts))))
    written = []

    for i, encoded in enumerate(encoded_parts):
        if recipients:
            blob = pgp_encrypt(encoded.encode("utf-8"), recipients[i])
            path = output_dir / f"parte_{i+1:0{width}d}.pgp"
            path.write_bytes(blob)
        else:
            path = output_dir / f"parte_{i+1:0{width}d}.txt"
            path.write_text(encoded + "\n", encoding="utf-8")
        written.append(path)

    return written


# ── Validação cruzada de flags ───────────────────────────────────────────────

def _validate_split_flags(args: argparse.Namespace) -> str | None:
    """Retorna mensagem de erro se houver conflito; None se OK."""
    if args.threshold < 2:
        return f"limiar (t={args.threshold}) deve ser ≥ 2."
    if args.shares < args.threshold:
        return f"total de partes (n={args.shares}) deve ser ≥ limiar (t={args.threshold})."
    if args.passphrase and args.hex:
        return "--passphrase e --hex são mutuamente exclusivos."

    if args.encrypt_to:
        if not gpg_available():
            return "--encrypt-to exige gpg instalado, mas não foi encontrado."
        recipients = [r.strip() for r in args.encrypt_to.split(",") if r.strip()]
        if len(recipients) != args.shares:
            return (
                f"--encrypt-to deve ter exatamente {args.shares} destinatários "
                f"(um por parte); recebeu {len(recipients)}."
            )
        if not args.output_dir:
            return "--encrypt-to exige --output-dir para gravar os blocos PGP."

    return None


def _validate_combine_flags(args: argparse.Namespace) -> str | None:
    """Retorna mensagem de erro se houver conflito; None se OK."""
    if args.threshold < 2:
        return f"limiar (t={args.threshold}) deve ser ≥ 2."
    if args.decrypt:
        if not gpg_available():
            return "--decrypt exige gpg instalado, mas não foi encontrado."
        if not args.from_files:
            return "--decrypt exige --from-files (PGP é multi-linha, não cabe em stdin interativo)."
    if args.from_files and len(args.from_files) < args.threshold:
        return (
            f"--from-files deve ter pelo menos {args.threshold} arquivos; "
            f"recebeu {len(args.from_files)}."
        )
    return None


# ── Relatório de entropia ────────────────────────────────────────────────────

def _print_entropy_report(rep: dict, passphrase: str) -> None:
    """Exibe ambos os modelos de entropia com explicação no stderr."""
    dw  = rep["diceware_bits"]
    ch  = rep["character_bits"]
    n   = rep["n_words"]
    wl  = rep["wordlist_size"]
    ln  = rep["length"]
    cs  = rep["charset_size"]

    print(f"Passphrase: {passphrase}", file=sys.stderr)
    print(file=sys.stderr)
    print(
        f"  Entropia Diceware   {dw:6.1f} bits"
        f"  =  {n} palavras × log₂({wl})",
        file=sys.stderr,
    )
    print(
        f"  Entropia caractere  {ch:6.1f} bits"
        f"  =  {ln} chars × log₂({cs})",
        file=sys.stderr,
    )
    print(file=sys.stderr)
    print(
        "  Diceware é o valor real: assume que o atacante sabe que a senha\n"
        "  foi gerada com Diceware e ataca por palavra, não por caractere.\n"
        "  O modelo por caractere superestima porque cada palavra chega\n"
        "  inteira — os seus caracteres não são escolhas independentes.",
        file=sys.stderr,
    )
    print(file=sys.stderr)


# ── Subcomando split ─────────────────────────────────────────────────────────

def cmd_split(args: argparse.Namespace) -> int:
    err = _validate_split_flags(args)
    if err:
        print(f"Erro: {err}", file=sys.stderr)
        return 1

    t, n = args.threshold, args.shares

    # Obtém o segredo
    if args.passphrase:
        wl = load_wordlist(args.wordlist)
        secret_str = generate_passphrase(args.words, wl)
        rep = entropy_report(args.words, len(wl), secret_str)
        _print_entropy_report(rep, secret_str)
        data = secret_str.encode("utf-8")
        degree = len(data) * 8
        if not degree_valid(degree):
            print(f"Erro: passphrase de {len(data)} bytes = grau {degree} inválido.", file=sys.stderr)
            return 1
        secret = int.from_bytes(data, "big")
    else:
        try:
            if args.hex:
                secret, degree = _read_secret_hex()
            else:
                secret, degree = _read_secret_bytes()
        except ValueError as e:
            print(f"Erro: {e}", file=sys.stderr)
            return 1

    # Grau forçado
    if args.bits:
        if not degree_valid(args.bits):
            print(f"Erro: --bits {args.bits} inválido.", file=sys.stderr)
            return 1
        if args.bits < degree:
            print(f"Erro: --bits {args.bits} menor que o necessário ({degree}).", file=sys.stderr)
            return 1
        degree = args.bits

    irred = irred_poly(degree)

    if args.diffuse:
        secret = field_diffuse(secret, degree)

    coeffs = random_coefficients(t - 1, degree)
    raw_shares = make_shares(secret, t, n, degree, irred, coeffs)
    encoded = [encode_part(i, n, v, degree, label=args.label or None) for i, v in raw_shares]

    # Saída: arquivos ou stdout
    if args.output_dir:
        out = Path(args.output_dir)
        recipients = None
        if args.encrypt_to:
            recipients = [r.strip() for r in args.encrypt_to.split(",") if r.strip()]
        try:
            written = _write_parts_to_files(encoded, out, recipients)
        except (OSError, ValueError, RuntimeError) as e:
            print(f"Erro ao gravar arquivos: {e}", file=sys.stderr)
            return 1
        print(f"\n[{t} de {n} — grau {degree} bits — {len(written)} arquivos]", file=sys.stderr)
        for p in written:
            print(p)
    else:
        print(f"\n[{t} de {n} — grau {degree} bits]", file=sys.stderr)
        for line in encoded:
            print(line)

    return 0


# ── Subcomando combine ───────────────────────────────────────────────────────

def cmd_combine(args: argparse.Namespace) -> int:
    err = _validate_combine_flags(args)
    if err:
        print(f"Erro: {err}", file=sys.stderr)
        return 1

    t = args.threshold

    try:
        if args.from_files:
            parts = _read_parts_from_files(args.from_files[:t], decrypt=args.decrypt)
        else:
            parts = _read_parts_from_stdin(t)
    except (ValueError, EOFError, FileNotFoundError, RuntimeError) as e:
        print(f"Erro ao ler partes: {e}", file=sys.stderr)
        return 1

    try:
        degree = validate_parts(parts)
    except ValueError as e:
        print(f"Erro de consistência: {e}", file=sys.stderr)
        return 1

    irred = irred_poly(degree)
    raw_shares = [(p.index, p.value) for p in parts]

    try:
        secret = recover_secret(raw_shares, t, degree, irred)
    except ValueError as e:
        print(f"Erro na recuperação: {e}", file=sys.stderr)
        return 1

    if args.diffuse:
        secret = field_undiffuse(secret, degree)

    if args.hex:
        print(format(secret, f"0{degree // 4}X"))
    else:
        try:
            data = secret_to_bytes(secret, degree)
            print(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            print(f"[hex] {format(secret, f'0{degree // 4}X')}", file=sys.stderr)
            print("Nota: o segredo não é UTF-8 válido — exibindo hex.", file=sys.stderr)
            return 1

    return 0


# ── Parser principal ─────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shardkey",
        description="shardkey — divisão de segredos pelo esquema de limiar de Shamir.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # ── split ──
    sp = sub.add_parser("split", help="Divide o segredo em N partes.")
    sp.add_argument("-t", "--threshold", type=int, required=True,
                    metavar="T", help="Mínimo de partes para reconstruir.")
    sp.add_argument("-n", "--shares", type=int, required=True,
                    metavar="N", help="Total de partes a gerar.")
    sp.add_argument("-l", "--label", default="",
                    help="Rótulo opcional para identificar as partes.")
    sp.add_argument("--bits", type=int, default=0,
                    metavar="BITS", help="Forçar grau do campo (múltiplo de 8).")
    sp.add_argument("--diffuse", action="store_true",
                    help="Aplica camada XTEA ao segredo antes de dividir.")
    sp.add_argument("--hex", action="store_true",
                    help="Lê o segredo como hexadecimal (padrão: texto UTF-8).")
    sp.add_argument("--passphrase", action="store_true",
                    help="Gera passphrase Diceware aleatória como segredo.")
    sp.add_argument("--wordlist", default="en",
                    help="Wordlist: en, pt-br, beale (padrão: en).")
    sp.add_argument("--words", type=int, default=6,
                    help="Número de palavras na passphrase (padrão: 6).")
    sp.add_argument("--output-dir", default="",
                    metavar="DIR", help="Salva cada parte em DIR/parte_NN.{txt|pgp}.")
    sp.add_argument("--encrypt-to", default="",
                    metavar="EMAILS",
                    help="Lista CSV de destinatários GPG (exige --output-dir).")
    sp.set_defaults(func=cmd_split)

    # ── combine ──
    cp = sub.add_parser("combine", help="Reconstrói o segredo a partir das partes.")
    cp.add_argument("-t", "--threshold", type=int, required=True,
                    metavar="T", help="Número de partes a fornecer.")
    cp.add_argument("--diffuse", action="store_true",
                    help="Desfaz a camada XTEA após reconstruir.")
    cp.add_argument("--hex", action="store_true",
                    help="Exibe o segredo como hexadecimal.")
    cp.add_argument("--from-files", nargs="+", default=None, metavar="ARQUIVO",
                    help="Lê partes destes arquivos (em vez de stdin interativo).")
    cp.add_argument("--decrypt", action="store_true",
                    help="Decifra blocos PGP antes de decodificar (exige --from-files).")
    cp.set_defaults(func=cmd_combine)

    return parser


def main(argv: list[str] | None = None) -> int:
    lock_memory()
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
