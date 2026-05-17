"""
Testes para passphrase.py
"""

import sys
sys.path.insert(0, "/home/ubuntu/segredo-compartilhado/threshold")

from shardkey.passphrase import (
    load_wordlist, generate_passphrase,
    passphrase_entropy_bits, character_entropy_bits, entropy_report,
)


# ── load_wordlist ─────────────────────────────────────────────────────────────

def test_load_en_nao_vazia():
    words = load_wordlist("en")
    assert len(words) > 100

def test_load_ptbr_nao_vazia():
    words = load_wordlist("pt-br")
    assert len(words) > 100

def test_load_beale_tamanho():
    words = load_wordlist("beale")
    assert len(words) == 7776

def test_load_sem_cabecalho():
    words = load_wordlist("en")
    for w in words:
        assert not w.startswith("# "), f"Cabeçalho não filtrado: {w!r}"

def test_load_sem_linhas_vazias():
    words = load_wordlist("en")
    assert all(w != "" for w in words)

def test_load_arquivo_inexistente_levanta():
    try:
        load_wordlist("/nao/existe/lista.txt")
        assert False, "Deveria levantar FileNotFoundError"
    except FileNotFoundError:
        pass

def test_load_beale_hash_como_palavra():
    words = load_wordlist("beale")
    assert "#" in words, "# deve ser uma palavra válida no beale"
    assert "##" in words, "## deve ser uma palavra válida no beale"


# ── generate_passphrase ───────────────────────────────────────────────────────

def test_gerar_passphrase_n_palavras():
    words = load_wordlist("en")
    p = generate_passphrase(5, words)
    assert len(p.split(" ")) == 5

def test_gerar_passphrase_palavras_da_lista():
    words = load_wordlist("en")
    p = generate_passphrase(4, words)
    for w in p.split(" "):
        assert w in words, f"Palavra {w!r} não está na wordlist"

def test_gerar_passphrase_separador_custom():
    words = load_wordlist("en")
    p = generate_passphrase(3, words, separator="-")
    partes = p.split("-")
    assert len(partes) == 3

def test_gerar_passphrase_uma_palavra():
    words = load_wordlist("en")
    p = generate_passphrase(1, words)
    assert p in words

def test_gerar_passphrase_n_zero_levanta():
    words = load_wordlist("en")
    try:
        generate_passphrase(0, words)
        assert False, "Deveria levantar ValueError"
    except ValueError:
        pass

def test_gerar_passphrase_lista_vazia_levanta():
    try:
        generate_passphrase(3, [])
        assert False, "Deveria levantar ValueError"
    except ValueError:
        pass

def test_gerar_passphrase_aleatoriedade():
    """Duas passphrases de 6 palavras raramente devem ser iguais."""
    words = load_wordlist("beale")
    p1 = generate_passphrase(6, words)
    p2 = generate_passphrase(6, words)
    # Com 7776^6 possibilidades, colisão é essencialmente impossível
    assert p1 != p2, "Colisão improvável — provável problema de aleatoriedade"


# ── passphrase_entropy_bits ───────────────────────────────────────────────────

def test_entropia_beale_6_palavras():
    bits = passphrase_entropy_bits(6, 7776)
    assert 77 < bits < 78, f"Esperado ~77.5 bits, obtido {bits:.2f}"

def test_entropia_cresce_com_palavras():
    assert passphrase_entropy_bits(6, 1000) < passphrase_entropy_bits(7, 1000)

def test_entropia_lista_muito_pequena_levanta():
    try:
        passphrase_entropy_bits(5, 1)
        assert False, "Deveria levantar ValueError"
    except ValueError:
        pass


# ── character_entropy_bits ───────────────────────────────────────────────────

def test_character_entropy_maior_que_diceware():
    """Entropia por caractere deve ser maior que Diceware para passphrase típica."""
    phrase = "brink haze lulu ran 59th"
    ch = character_entropy_bits(phrase)
    dw = passphrase_entropy_bits(5, 7776)
    assert ch > dw, f"Esperado ch({ch:.1f}) > dw({dw:.1f})"

def test_character_entropy_detecta_charset_minusculo():
    """Só letras minúsculas → charset = 26."""
    import math
    phrase = "abcdef"
    bits = character_entropy_bits(phrase)
    assert abs(bits - len(phrase) * math.log2(26)) < 0.01

def test_character_entropy_detecta_digitos():
    """Minúsculas + dígitos → charset = 36."""
    import math
    phrase = "abc123"
    bits = character_entropy_bits(phrase)
    assert abs(bits - len(phrase) * math.log2(36)) < 0.01

def test_character_entropy_detecta_espaco():
    """Minúsculas + espaço → charset = 27."""
    import math
    phrase = "abc def"
    bits = character_entropy_bits(phrase)
    assert abs(bits - len(phrase) * math.log2(27)) < 0.01

def test_character_entropy_vazia_zero():
    assert character_entropy_bits("") == 0.0

# ── entropy_report ────────────────────────────────────────────────────────────

def test_entropy_report_campos():
    rep = entropy_report(5, 7776, "brink haze lulu ran 59th")
    assert "diceware_bits"  in rep
    assert "character_bits" in rep
    assert "length"         in rep
    assert "charset_size"   in rep
    assert "n_words"        in rep
    assert "wordlist_size"  in rep

def test_entropy_report_valores_corretos():
    phrase = "brink haze lulu ran 59th"
    rep = entropy_report(5, 7776, phrase)
    assert abs(rep["diceware_bits"]  - passphrase_entropy_bits(5, 7776)) < 0.01
    assert abs(rep["character_bits"] - character_entropy_bits(phrase))   < 0.01
    assert rep["length"]        == len(phrase)
    assert rep["n_words"]       == 5
    assert rep["wordlist_size"] == 7776

def test_entropy_report_diceware_menor_que_caractere():
    rep = entropy_report(5, 7776, "brink haze lulu ran 59th")
    assert rep["diceware_bits"] < rep["character_bits"]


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
