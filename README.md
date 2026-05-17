# shardkey

**shardkey** divide um segredo em N fragmentos (_shards_) de forma que qualquer t deles reconstroem o original, mas t−1 ou menos não revelam nenhuma informação. Implementa o esquema de limiar de Shamir sobre corpos finitos GF(2ⁿ).

Escrito em Python puro, sem dependências externas obrigatórias. Usa apenas a biblioteca padrão. GPG é opcional e necessário somente para criptografia PGP dos fragmentos.

> **Inspiração:** este projeto foi desenvolvido a partir dos conceitos matemáticos implementados em [sharesec](https://github.com/B-Con/sharesec) (B. Poettering e Marco "Kiko" Carnut), uma implementação em C do SSSS com suporte a PGP e Diceware. shardkey reimplementa os mesmos algoritmos do zero em Python, com nova arquitetura modular, sem copiar código nem estrutura do original.

---

## Índice

- [Como funciona](#como-funciona)
- [Instalação](#instalação)
- [Tutorial de uso — CLI](#tutorial-de-uso--cli)
  - [Dividir um segredo em texto](#1-dividir-um-segredo-em-texto)
  - [Recuperar o segredo](#2-recuperar-o-segredo)
  - [Gerar uma passphrase Diceware](#3-gerar-uma-passphrase-diceware-como-segredo)
  - [Salvar fragmentos em arquivos](#4-salvar-fragmentos-em-arquivos)
  - [Criptografar cada fragmento com PGP](#5-criptografar-cada-fragmento-com-pgp)
  - [Difusão XTEA](#6-difusão-xtea)
  - [Segredos em hexadecimal](#7-segredos-em-hexadecimal)
- [Tutorial de uso — API Python](#tutorial-de-uso--api-python)
- [Referência de flags](#referência-de-flags)
- [Entropia de passphrases](#entropia-de-passphrases)
- [Arquitetura](#arquitetura)
- [Segurança](#segurança)
- [Testes](#testes)
- [Licença](#licença)

---

## Como funciona

Sobre o corpo finito GF(2ⁿ), constrói-se o polinômio:

```
P(x) = s + c₁·x + c₂·x² + … + c_{t−1}·x^{t−1} + xᵗ
```

onde `s` é o segredo e os `cᵢ` são coeficientes aleatórios. Cada fragmento é o par `(i, P(i))` para `i = 1, …, N`.

A reconstrução usa interpolação de Lagrange em `x = 0`:

```
s = Σᵢ yᵢ′ · Lᵢ(0)     onde     yᵢ′ = yᵢ ⊕ xᵢᵗ
```

Toda a aritmética usa XOR e redução modular por um polinômio irredutível tabulado — sem dependências externas.

---

## Instalação

```bash
git clone <url-do-repositorio> shardkey
cd shardkey
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

Verifique:

```bash
shardkey --help
```

---

## Tutorial de uso — CLI

### 1. Dividir um segredo em texto

Digite o segredo quando solicitado (sem eco no terminal):

```bash
shardkey split -t 2 -n 3
```

```
Segredo (texto): ████████████

[2 de 3 — grau 128 bits — 3 arquivos]
1/3-A3F2C8D1E4B7902A1F6C3D8E5B2A7F4C
2/3-7B4E9F2C6A1D8E3B0F5C2A9D4E7B1F8C
3/3-C9D2E5F8A1B4C7D0E3F6A9B2C5D8E1F4
```

Qualquer 2 dos 3 fragmentos recuperam o segredo. O 3º pode ser destruído ou guardado separado.

**Parâmetros principais:**

| Flag | Significado |
|---|---|
| `-t T` | Mínimo de fragmentos para reconstruir |
| `-n N` | Total de fragmentos a gerar (N ≥ t) |
| `-l LABEL` | Rótulo opcional (aparece como prefixo nos fragmentos) |

---

### 2. Recuperar o segredo

Com fragmentos na linha de comando (um por linha):

```bash
shardkey combine -t 2
```

```
Digite 2 partes (uma por linha):
  Parte 1: 1/3-A3F2C8D1E4B7902A1F6C3D8E5B2A7F4C
  Parte 2: 3/3-C9D2E5F8A1B4C7D0E3F6A9B2C5D8E1F4
meu_segredo_aqui
```

---

### 3. Gerar uma passphrase Diceware como segredo

```bash
shardkey split -t 3 -n 5 --passphrase --words 6 --wordlist beale
```

```
Passphrase: brink haze lulu ran 59th social

  Entropia Diceware     77.5 bits  =  6 palavras × log₂(7776)
  Entropia caractere   146.8 bits  =  31 chars × log₂(27)

  Diceware é o valor real: assume que o atacante sabe que a senha
  foi gerada com Diceware e ataca por palavra, não por caractere.
  O modelo por caractere superestima porque cada palavra chega
  inteira — os seus caracteres não são escolhas independentes.

[3 de 5 — grau 248 bits — 5 arquivos]
...
```

**Wordlists disponíveis:**

| Nome | Idioma | Palavras | Entropia/palavra |
|---|---|---|---|
| `beale` | Inglês (Beale) | 7776 | 12.9 bits |
| `en` | Inglês | ~1400 | ~10.5 bits |
| `pt-br` | Português Brasileiro | ~1296 | ~10.3 bits |

**Recomendação:** use `beale` com 6+ palavras para ≥ 77 bits de entropia real.

---

### 4. Salvar fragmentos em arquivos

Em vez de imprimir na tela, salva cada fragmento em um arquivo separado para distribuição segura:

```bash
shardkey split -t 2 -n 3 --passphrase --words 6 --output-dir ./fragmentos
```

```
fragmentos/
├── parte_01.txt   ← fragmento 1 (para a pessoa A)
├── parte_02.txt   ← fragmento 2 (para a pessoa B)
└── parte_03.txt   ← fragmento 3 (para a pessoa C)
```

Para recuperar a partir de arquivos:

```bash
shardkey combine -t 2 --from-files fragmentos/parte_01.txt fragmentos/parte_03.txt
```

---

### 5. Criptografar cada fragmento com PGP

Cada fragmento vai criptografado para um destinatário diferente. Requer `gpg` instalado e as chaves públicas importadas.

```bash
shardkey split -t 2 -n 3 \
    --passphrase --words 6 \
    --encrypt-to alice@empresa.com,bob@empresa.com,carol@empresa.com \
    --output-dir ./fragmentos-pgp
```

```
fragmentos-pgp/
├── parte_01.pgp   ← só Alice pode ler
├── parte_02.pgp   ← só Bob pode ler
└── parte_03.pgp   ← só Carol pode ler
```

Para recuperar (cada pessoa decifra seu fragmento com `gpg --decrypt` e então):

```bash
shardkey combine -t 2 --decrypt \
    --from-files fragmentos-pgp/parte_01.pgp fragmentos-pgp/parte_02.pgp
```

> **Pré-requisito PGP:** importe as chaves públicas antes com `gpg --import chave.asc`.

---

### 6. Difusão XTEA

A difusão aplica a cifra XTEA ao segredo antes de dividi-lo. Isso impede que um observador infira o tamanho do segredo a partir dos fragmentos.

```bash
# Ao dividir
shardkey split -t 2 -n 3 --diffuse --output-dir ./frag

# Ao recuperar — obrigatório usar --diffuse nos dois lados
shardkey combine -t 2 --diffuse --from-files frag/parte_01.txt frag/parte_02.txt
```

> **Atenção:** se dividiu com `--diffuse`, combine **deve** usar `--diffuse`. Sem ele, o resultado será lixo criptográfico.

Grau mínimo para difusão: 64 bits (segredos de 8+ bytes).

---

### 7. Segredos em hexadecimal

Útil para chaves criptográficas ou dados binários:

```bash
# Dividir uma chave AES-256 em hex
shardkey split -t 3 -n 5 --hex --output-dir ./frag-hex
```

```
Segredo (hex): ████████████████████████████████████████████████████████████████
```

Recuperar e exibir em hex:

```bash
shardkey combine -t 3 --hex --from-files frag-hex/parte_01.txt frag-hex/parte_02.txt frag-hex/parte_03.txt
```

---

## Tutorial de uso — API Python

Instale o pacote e importe diretamente:

```python
from shardkey import split_secret, combine_secret

# Dividir: 3 de 5 fragmentos necessários
segredo = b"minha_chave_secreta!"       # bytes, múltiplo de 8 bits
fragmentos = split_secret(segredo, t=3, n=5, label="projeto")

print(fragmentos[0])
# projeto-1/5-A3F2C8D1E4B7902A...

# Recuperar com quaisquer 3 fragmentos
recuperado = combine_secret([fragmentos[0], fragmentos[2], fragmentos[4]], t=3)
assert recuperado == segredo
```

### Com difusão XTEA

```python
from shardkey import split_secret_diffused, combine_secret_diffused

fragmentos = split_secret_diffused(b"segredo_aqui", t=2, n=3)
recuperado = combine_secret_diffused(fragmentos[:2], t=2)
```

### Geração de passphrase

```python
from shardkey.passphrase import load_wordlist, generate_passphrase, entropy_report

wordlist = load_wordlist("beale")
frase = generate_passphrase(6, wordlist)

rep = entropy_report(6, len(wordlist), frase)
print(f"Diceware: {rep['diceware_bits']:.1f} bits")
print(f"Caractere: {rep['character_bits']:.1f} bits")
```

### Erros

```python
from shardkey import ShamirError

try:
    combine_secret(fragmentos[:1], t=3)   # insuficientes
except ShamirError as e:
    print(e)
# Partes insuficientes: 1 fornecidas, 3 necessárias.
```

---

## Referência de flags

### `shardkey split`

| Flag | Padrão | Descrição |
|---|---|---|
| `-t T` | obrigatório | Mínimo de fragmentos para reconstruir |
| `-n N` | obrigatório | Total de fragmentos a gerar |
| `-l LABEL` | — | Rótulo prefixado em cada fragmento |
| `--passphrase` | — | Gera passphrase Diceware como segredo |
| `--wordlist NOME` | `en` | Wordlist: `en`, `pt-br`, `beale` |
| `--words N` | `6` | Número de palavras na passphrase |
| `--hex` | — | Lê o segredo como hexadecimal |
| `--bits N` | inferido | Forçar grau do campo (múltiplo de 8) |
| `--diffuse` | — | Aplica difusão XTEA antes de dividir |
| `--output-dir DIR` | — | Salva fragmentos em `DIR/parte_NN.txt` |
| `--encrypt-to EMAILS` | — | Lista CSV de destinatários GPG (requer `--output-dir`) |

### `shardkey combine`

| Flag | Padrão | Descrição |
|---|---|---|
| `-t T` | obrigatório | Número de fragmentos a fornecer |
| `--from-files F...` | — | Lê fragmentos de arquivos em vez de stdin |
| `--decrypt` | — | Decifra blocos PGP antes de decodificar (requer `--from-files`) |
| `--diffuse` | — | Desfaz a difusão XTEA (use se o split usou `--diffuse`) |
| `--hex` | — | Exibe o segredo em hexadecimal |

---

## Entropia de passphrases

shardkey exibe dois valores ao gerar uma passphrase:

**Entropia Diceware** — o valor real:
```
H = n_palavras × log₂(|wordlist|)
```
Representa o custo de ataque quando o adversário sabe que a senha foi gerada com Diceware e testa combinações de palavras. Para 6 palavras da lista beale: `6 × log₂(7776) ≈ 77.5 bits`.

**Entropia por caractere** — o valor exibido por medidores genéricos de senha:
```
H = comprimento × log₂(charset)
```
Trata cada posição como uma escolha independente sobre o alfabeto de caracteres. Superestima a entropia porque palavras chegam inteiras — `b`, `r`, `i`, `n`, `k` não foram escolhidos um a um.

Use sempre o valor **Diceware** para avaliar a segurança real de uma passphrase gerada com shardkey.

---

## Arquitetura

Cada módulo tem uma responsabilidade única e pode ser estudado isoladamente:

| Módulo | Responsabilidade |
|---|---|
| `galois.py` | Aritmética em GF(2ⁿ): adição (XOR), multiplicação por redução, inverso multiplicativo, polinômios irredutíveis tabulados para graus 8–1024 |
| `shamir.py` | Construção do polinômio (método de Horner), interpolação de Lagrange para recuperação |
| `xtea.py` | Cifra de bloco XTEA (64 bits, 32 rodadas) e camada de difusão circular sobre campos arbitrários |
| `share.py` | Codificação e decodificação do formato canônico dos fragmentos |
| `entropy.py` | Geração de aleatoriedade criptográfica via `secrets` (sem viés de módulo) |
| `memguard.py` | Travamento de memória (`mlockall`), supressão de eco no terminal, limpeza de buffers |
| `passphrase.py` | Geração Diceware, carregamento de wordlists, análise de entropia nos dois modelos |
| `pgp.py` | Criptografia e decriptografia PGP via subprocess `gpg` |
| `cli.py` | Interface de linha de comando (`argparse`), validação cruzada de flags |
| `__init__.py` | API pública: `split_secret`, `combine_secret` e variantes com difusão |

---

## Segurança

- **Memória travada:** `mlockall(MCL_CURRENT | MCL_FUTURE)` impede que dados sensíveis sejam escritos em swap. Falha silenciosa se sem privilégio.
- **Eco desativado:** a leitura de segredos no terminal usa `termios` para suprimir o eco; funciona graciosamente em pipes.
- **CSPRNG:** `secrets.randbelow()` com rejeição amostral — sem viés de módulo (corrige o bug do `% dictsize` presente no código C de referência).
- **Difusão:** a camada XTEA embaralha o segredo antes da divisão, impedindo que o comprimento do segredo seja inferido pelo tamanho dos fragmentos.
- **PGP por destinatário:** cada fragmento pode ser criptografado para um destinatário diferente, garantindo que cada pessoa leia apenas sua parte.

---

## Testes

```bash
# Suíte completa
python3 tests/run_all.py

# Módulo isolado
python3 tests/test_galois.py
python3 tests/test_shamir.py
python3 tests/test_passphrase.py
```

A suíte cobre 170+ testes em 10 módulos, incluindo smoke tests end-to-end que invocam o binário `shardkey` instalado via subprocess.

---

## Licença

MIT — veja `LICENSE` para detalhes.

Inspirado por [sharesec](https://github.com/B-Con/sharesec) de B. Poettering e Marco "Kiko" Carnut.
Os algoritmos matemáticos (Shamir sobre GF(2ⁿ), XTEA, Diceware) são reimplementados do zero em Python sem reuso de código do original.
