"""
Testes para cli.py — interface de linha de comando

Testa o parser e as funções auxiliares sem invocar o terminal interativo.
O fluxo completo (split→combine) é testado programaticamente via as funções
internas do módulo.
"""

import sys
sys.path.insert(0, "/home/ubuntu/segredo-compartilhado/threshold")

import io
from unittest.mock import patch

from shardkey.cli import build_parser, cmd_split, cmd_combine
from shardkey.share import encode_part
from shardkey.galois import irred_poly
from shardkey.shamir import make_shares, recover_secret


# ── Parser ────────────────────────────────────────────────────────────────────

def test_parser_split_argumentos_obrigatorios():
    parser = build_parser()
    args = parser.parse_args(["split", "-t", "3", "-n", "5"])
    assert args.threshold == 3
    assert args.shares == 5
    assert args.command == "split"

def test_parser_combine_argumentos_obrigatorios():
    parser = build_parser()
    args = parser.parse_args(["combine", "-t", "3"])
    assert args.threshold == 3
    assert args.command == "combine"

def test_parser_split_label():
    parser = build_parser()
    args = parser.parse_args(["split", "-t", "2", "-n", "3", "--label", "cofre"])
    assert args.label == "cofre"

def test_parser_split_diffuse():
    parser = build_parser()
    args = parser.parse_args(["split", "-t", "2", "-n", "3", "--diffuse"])
    assert args.diffuse is True

def test_parser_split_passphrase():
    parser = build_parser()
    args = parser.parse_args([
        "split", "-t", "2", "-n", "3",
        "--passphrase", "--wordlist", "beale", "--words", "8"
    ])
    assert args.passphrase is True
    assert args.wordlist == "beale"
    assert args.words == 8

def test_parser_sem_subcomando_levanta():
    parser = build_parser()
    try:
        parser.parse_args([])
        assert False, "Deveria falhar sem subcomando"
    except SystemExit:
        pass


# ── Round-trip split→combine programático ────────────────────────────────────

def _split_and_combine(secret_str: str, t: int, n: int, diffuse: bool = False):
    """Round-trip completo: divide e reconstrói sem CLI interativa."""
    from shardkey.galois import irred_poly
    from shardkey.entropy import random_coefficients
    from shardkey.shamir import make_shares, recover_secret
    from shardkey.share import encode_part, decode_part, validate_parts, secret_to_bytes
    from shardkey.xtea import field_diffuse, field_undiffuse

    data = secret_str.encode("utf-8")
    degree = len(data) * 8
    secret = int.from_bytes(data, "big")

    if diffuse:
        secret = field_diffuse(secret, degree)

    irred = irred_poly(degree)
    coeffs = random_coefficients(t - 1, degree)
    raw_shares = make_shares(secret, t, n, degree, irred, coeffs)

    # Codifica e recodifica t partes
    encoded = [encode_part(i, n, v, degree) for i, v in raw_shares[:t]]
    from shardkey.share import decode_part, validate_parts
    parts = [decode_part(e) for e in encoded]
    validate_parts(parts)

    recovered = recover_secret([(p.index, p.value) for p in parts], t, degree, irred)

    if diffuse:
        recovered = field_undiffuse(recovered, degree)

    return secret_to_bytes(recovered, degree).decode("utf-8")


def test_round_trip_2_de_3():
    result = _split_and_combine("SEGREDO", 2, 3)
    assert result == "SEGREDO"

def test_round_trip_3_de_5():
    result = _split_and_combine("Olá mundo!", 3, 5)
    assert result == "Olá mundo!"

def test_round_trip_com_diffuse():
    result = _split_and_combine("senha_secreta", 2, 3, diffuse=True)
    assert result == "senha_secreta"

def test_round_trip_segredo_8_bytes():
    result = _split_and_combine("12345678", 2, 3)
    assert result == "12345678"


# ── cmd_split com passphrase ──────────────────────────────────────────────────

def test_cmd_split_passphrase_imprime_n_linhas():
    parser = build_parser()
    args = parser.parse_args([
        "split", "-t", "2", "-n", "3",
        "--passphrase", "--wordlist", "en", "--words", "4",
    ])

    with patch("sys.stdout", new_callable=io.StringIO) as mock_out:
        with patch("sys.stderr", new_callable=io.StringIO):
            ret = cmd_split(args)

    assert ret == 0, "cmd_split com passphrase deveria retornar 0"
    lines = [l for l in mock_out.getvalue().strip().splitlines() if l]
    assert len(lines) == 3, f"Esperado 3 partes, obtido: {lines}"


# ── --output-dir: salvar partes em arquivos ──────────────────────────────────

def test_split_output_dir_cria_arquivos(tmp_path=None):
    import tempfile, os
    from shardkey.cli import build_parser, cmd_split

    parser = build_parser()
    with tempfile.TemporaryDirectory() as d:
        args = parser.parse_args([
            "split", "-t", "2", "-n", "3",
            "--passphrase", "--words", "4",
            "--output-dir", d,
        ])
        with patch("sys.stdout", new_callable=io.StringIO):
            with patch("sys.stderr", new_callable=io.StringIO):
                ret = cmd_split(args)
        assert ret == 0
        files = sorted(os.listdir(d))
        assert files == ["parte_01.txt", "parte_02.txt", "parte_03.txt"]


def test_combine_from_files_round_trip():
    import tempfile, os
    from shardkey.cli import build_parser, cmd_split, cmd_combine

    with tempfile.TemporaryDirectory() as d:
        parser = build_parser()
        # split com passphrase
        args = parser.parse_args([
            "split", "-t", "2", "-n", "3",
            "--passphrase", "--words", "4",
            "--output-dir", d,
        ])
        passphrase = None
        with patch("sys.stdout", new_callable=io.StringIO):
            with patch("sys.stderr", new_callable=io.StringIO) as mock_err:
                ret = cmd_split(args)
                # Captura a passphrase gerada do stderr
                for line in mock_err.getvalue().splitlines():
                    if line.startswith("Passphrase: "):
                        passphrase = line[len("Passphrase: "):]
        assert ret == 0 and passphrase is not None

        # combine das duas primeiras partes
        files = sorted(
            os.path.join(d, f) for f in os.listdir(d) if f.endswith(".txt")
        )
        args_c = parser.parse_args([
            "combine", "-t", "2",
            "--from-files", files[0], files[1],
        ])
        with patch("sys.stdout", new_callable=io.StringIO) as mock_out:
            with patch("sys.stderr", new_callable=io.StringIO):
                ret = cmd_combine(args_c)
        assert ret == 0
        recovered = mock_out.getvalue().strip()
        assert recovered == passphrase, f"recuperado {recovered!r} != {passphrase!r}"


# ── Validação de flags ───────────────────────────────────────────────────────

def test_split_passphrase_e_hex_levanta():
    from shardkey.cli import build_parser, cmd_split
    parser = build_parser()
    args = parser.parse_args([
        "split", "-t", "2", "-n", "3", "--passphrase", "--hex",
    ])
    with patch("sys.stderr", new_callable=io.StringIO) as mock_err:
        ret = cmd_split(args)
    assert ret == 1
    assert "mutuamente exclusivos" in mock_err.getvalue()


def test_split_encrypt_to_sem_output_dir_levanta():
    from shardkey.cli import build_parser, cmd_split
    parser = build_parser()
    args = parser.parse_args([
        "split", "-t", "2", "-n", "3", "--passphrase",
        "--encrypt-to", "a@x.com,b@x.com,c@x.com",
    ])
    with patch("sys.stderr", new_callable=io.StringIO) as mock_err:
        ret = cmd_split(args)
    assert ret == 1
    assert "output-dir" in mock_err.getvalue()


def test_split_encrypt_to_destinatarios_insuficientes_levanta():
    from shardkey.cli import build_parser, cmd_split
    parser = build_parser()
    args = parser.parse_args([
        "split", "-t", "2", "-n", "3", "--passphrase",
        "--output-dir", "/tmp/teste_threshold_x",
        "--encrypt-to", "a@x.com,b@x.com",   # só 2, mas n=3
    ])
    with patch("sys.stderr", new_callable=io.StringIO) as mock_err:
        ret = cmd_split(args)
    assert ret == 1
    assert "destinatários" in mock_err.getvalue()


def test_combine_decrypt_sem_from_files_levanta():
    from shardkey.cli import build_parser, cmd_combine
    parser = build_parser()
    args = parser.parse_args(["combine", "-t", "2", "--decrypt"])
    with patch("sys.stderr", new_callable=io.StringIO) as mock_err:
        ret = cmd_combine(args)
    assert ret == 1
    assert "from-files" in mock_err.getvalue()


def test_combine_from_files_insuficientes_levanta():
    from shardkey.cli import build_parser, cmd_combine
    parser = build_parser()
    args = parser.parse_args([
        "combine", "-t", "3", "--from-files", "/tmp/a.txt",
    ])
    with patch("sys.stderr", new_callable=io.StringIO) as mock_err:
        ret = cmd_combine(args)
    assert ret == 1
    assert "from-files" in mock_err.getvalue()


# ── Execução direta ───────────────────────────────────────────────────────────

if __name__ == "__main__":
    testes = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passou = 0
    falhou = 0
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
