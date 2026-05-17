"""
run_all.py — Runner unificado de toda a suíte de testes

Descobre automaticamente todos os arquivos test_*.py no diretório tests/,
importa cada um, executa funções test_*, agrega resultados e retorna
código de saída adequado.

Uso:
    python3 tests/run_all.py

Código de saída:
    0 — todos os testes passaram
    1 — pelo menos um teste falhou
"""

import sys
import importlib.util
import time
from pathlib import Path


_TESTS_DIR = Path(__file__).parent
_PROJECT_ROOT = _TESTS_DIR.parent

# Garante que o pacote threshold esteja no sys.path
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))


def _discover_test_files() -> list[Path]:
    """Retorna lista ordenada de arquivos test_*.py em tests/."""
    return sorted(_TESTS_DIR.glob("test_*.py"))


def _load_module(path: Path):
    """Importa um arquivo Python como módulo."""
    spec = importlib.util.spec_from_file_location(path.stem, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Não foi possível carregar {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run_module_tests(module) -> tuple[int, int, list[str]]:
    """Executa funções test_* do módulo. Retorna (passou, falhou, falhas)."""
    test_fns = [
        v for k, v in sorted(vars(module).items())
        if k.startswith("test_") and callable(v)
    ]
    passou, falhou = 0, 0
    falhas = []
    for fn in test_fns:
        try:
            fn()
            passou += 1
        except AssertionError as e:
            falhou += 1
            falhas.append(f"{module.__name__}::{fn.__name__}  FAIL  {e}")
        except Exception as e:
            falhou += 1
            falhas.append(f"{module.__name__}::{fn.__name__}  ERR   {type(e).__name__}: {e}")
    return passou, falhou, falhas


def main() -> int:
    files = _discover_test_files()
    if not files:
        print("Nenhum arquivo de teste encontrado.")
        return 1

    print(f"Descobertos {len(files)} arquivos de teste em {_TESTS_DIR}\n")

    total_passou, total_falhou = 0, 0
    todas_falhas = []
    inicio = time.time()

    for path in files:
        nome = path.stem
        try:
            module = _load_module(path)
        except Exception as e:
            print(f"  ERR  {nome}: falha ao carregar — {type(e).__name__}: {e}")
            total_falhou += 1
            continue

        passou, falhou, falhas = _run_module_tests(module)
        total_passou += passou
        total_falhou += falhou
        todas_falhas.extend(falhas)
        status = "OK " if falhou == 0 else "FAIL"
        print(f"  {status} {nome:<25} {passou:>3} passou, {falhou:>2} falhou")

    duracao = time.time() - inicio
    print()
    print("─" * 60)
    print(f"Total: {total_passou} passou, {total_falhou} falhou  ({duracao:.2f}s)")

    if todas_falhas:
        print("\nFalhas detalhadas:")
        for f in todas_falhas:
            print(f"  {f}")
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
