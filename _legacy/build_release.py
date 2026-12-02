"""Build script: empacota overlay-eventos.py em dist/Ragnalok/Ragnalok.exe via PyInstaller.

Uso:
    python build_release.py [--console] [--no-zip] [--upx-dir <path>]

Saída:
    dist/Ragnalok/          → diretório portátil (--onedir)
    dist/Ragnalok.zip       → arquivo pronto para distribuição

Requisitos:
    pip install pyinstaller
    (pydivert, unicorn, psutil e demais deps já instalados no ambiente)
"""

import argparse
import importlib.util
import os
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path


# ── Utilitários ───────────────────────────────────────────────────────────────

def _run(cmd, **kw):
    """Executa um comando e encerra o script em caso de erro."""
    print(f"\n>>> {' '.join(str(c) for c in cmd)}", flush=True)
    result = subprocess.run(cmd, **kw)
    if result.returncode != 0:
        sys.exit(result.returncode)
    return result


def _ensure_pyinstaller():
    """Verifica se pyinstaller está disponível; instala automaticamente se ausente."""
    if shutil.which("pyinstaller"):
        return
    if importlib.util.find_spec("PyInstaller") is not None:
        return
    print("[build] PyInstaller não encontrado. Instalando...", flush=True)
    _run([sys.executable, "-m", "pip", "install", "pyinstaller"])


def _locate_package_file(package_import: str, *relative_parts: str) -> Path | None:
    """Localiza um arquivo dentro do diretório de um pacote instalado."""
    spec = importlib.util.find_spec(package_import)
    if spec is None or not spec.submodule_search_locations:
        return None
    pkg_dir = Path(list(spec.submodule_search_locations)[0])
    candidate = pkg_dir.joinpath(*relative_parts)
    return candidate if candidate.is_file() else None


def _disable_cfg_flag(exe_path: Path) -> None:
    """Remove IMAGE_DLLCHARACTERISTICS_GUARD_CF (0x4000) do PE de Ragnalok.exe para compatibilidade com Unicorn JIT."""
    if not exe_path.is_file():
        return
    data = bytearray(exe_path.read_bytes())
    if len(data) < 0x100 or data[:2] != b"MZ":
        return
    pe_off = int.from_bytes(data[0x3C:0x40], "little")
    if pe_off <= 0 or pe_off + 24 + 72 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        return
    dll_chars_off = pe_off + 24 + 70
    dll_chars = int.from_bytes(data[dll_chars_off:dll_chars_off + 2], "little")
    if dll_chars & 0x4000:
        new_chars = dll_chars & ~0x4000
        data[dll_chars_off:dll_chars_off + 2] = new_chars.to_bytes(2, "little")
        exe_path.write_bytes(data)
        print(
            f"[build] GUARD_CF (0x4000) removido de {exe_path.name}: 0x{dll_chars:04X} -> 0x{new_chars:04X}",
            flush=True,
        )


def _make_zip(src_dir: Path, zip_path: Path):
    """Cria zip de src_dir → zip_path."""
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for f in src_dir.rglob("*"):
            if f.is_file():
                zf.write(f, f.relative_to(src_dir.parent))
    print(f"\n[build] ZIP gerado: {zip_path}  ({zip_path.stat().st_size // 1024} KB)", flush=True)


# ── Localização de binários externos ─────────────────────────────────────────

def _collect_binaries() -> list[tuple[str, str]]:
    """Retorna lista de (src_path, dest_folder) para --add-binary."""
    bins: list[tuple[str, str]] = []

    # pydivert – WinDivert64.dll + WinDivert64.sys
    # pydivert carrega as DLLs de pydivert/windivert_dll/ em tempo de execução
    for name in ("WinDivert64.dll", "WinDivert64.sys"):
        p = _locate_package_file("pydivert", "windivert_dll", name)
        if p:
            # Destino: pydivert/windivert_dll/ dentro do bundle (pydivert.windivert procura lá)
            bins.append((str(p), "pydivert/windivert_dll"))
        else:
            print(f"[build] Aviso: {name} não encontrado em pydivert.windivert_dll", flush=True)

    # unicorn – unicorn.dll
    p = _locate_package_file("unicorn", "lib", "unicorn.dll")
    if p:
        bins.append((str(p), "unicorn/lib"))
    else:
        print("[build] Aviso: unicorn/lib/unicorn.dll não encontrado", flush=True)

    return bins


# ── Coleta de datas (arquivos de dados empacotados) ───────────────────────────

def _collect_datas(project_dir: Path) -> list[tuple[str, str]]:
    """Retorna lista de (src, dest) para --add-data."""
    datas: list[tuple[str, str]] = []

    # Arquivos de dados do projeto (raiz → raiz do bundle)
    data_files = [
        "monstros-pt-br.json",
        "rathena-lengths.txt",
        "filters_config.json",
        "kafra_network.json",
        "learned_warps.json",
        "camera_calibration.json",
        "world_routes.json",
        "world_map_regions.json",
        "npc_names_cache.json",
        "skills_config.json",
        "ragexe_keys.json",
        "server_protocol.json",
    ]
    for fname in data_files:
        p = project_dir / fname
        if p.is_file():
            datas.append((str(p), "."))
        else:
            print(f"[build] Info: {fname} ausente – ignorado.", flush=True)

    # Heatmaps
    for p in sorted(project_dir.glob("heatmap_*.json")):
        datas.append((str(p), "."))

    # Pasta assets (ícones, fontes, etc.) se existir
    assets_dir = project_dir / "assets"
    if assets_dir.is_dir():
        datas.append((str(assets_dir), "assets"))

    # Pasta tools/ (winpmem_x64.exe, drivers .sys, checksum_params.json, arch3_offsets.json)
    # Ignora dumps grandes (*.raw, *.dmp) e caches de análise offline.
    tools_dir = project_dir / "tools"
    if tools_dir.is_dir():
        added_tool_names: set[str] = set()
        for fname in ("winpmem_x64.exe", "checksum_params.json", "arch3_offsets.json"):
            p = tools_dir / fname
            if p.is_file():
                datas.append((str(p), "tools"))
                added_tool_names.add(p.name.lower())
        for sys_file in sorted(tools_dir.rglob("*.sys")):
            if sys_file.is_file() and sys_file.name.lower() not in added_tool_names:
                datas.append((str(sys_file), "tools"))
                added_tool_names.add(sys_file.name.lower())

    return datas


# ── Construção do comando PyInstaller ─────────────────────────────────────────

def _kill_running_ragnalok() -> None:
    """Encerra instâncias em execução de Ragnalok.exe antes de limpar dist/Ragnalok."""
    if sys.platform != "win32":
        return
    res = subprocess.run(
        ["taskkill", "/F", "/IM", "Ragnalok.exe"],
        capture_output=True,
        text=True,
    )
    if res.returncode == 0:
        print("[build] Processo Ragnalok.exe encerrado automaticamente.", flush=True)
        time.sleep(1.0)
    else:
        # Verifica se o processo ainda existe (ex.: rodando elevado sem permissão)
        chk = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq Ragnalok.exe", "/NH"],
            capture_output=True,
            text=True,
        )
        if "Ragnalok.exe" in (chk.stdout or ""):
            print(
                "[build] AVISO: Ragnalok.exe ainda está em execução (provavelmente como Administrador) "
                "e não pôde ser encerrado por este terminal.",
                flush=True,
            )


def _clean_dir_contents(path: Path) -> None:
    """Remove o máximo possível dentro de `path` mesmo se a pasta raiz estiver aberta no Explorer."""
    if not path.exists():
        return
    shutil.rmtree(path, ignore_errors=True)
    if path.exists():
        for child in list(path.iterdir()):
            try:
                if child.is_dir():
                    shutil.rmtree(child, ignore_errors=True)
                else:
                    child.unlink(missing_ok=True)
            except OSError:
                pass


def _build(args):
    project_dir = Path(__file__).resolve().parent
    entry = project_dir / "overlay-eventos.py"
    dist_dir = project_dir / "dist"
    build_dir = project_dir / "build"

    # Encerra Ragnalok.exe antes de limpar dist/Ragnalok
    _kill_running_ragnalok()

    # Limpa artefatos anteriores; se a pasta dist/Ragnalok estiver travada (ex.: aberta no Explorer),
    # compila em diretório de staging e sincroniza ao final sem depender de rmdir(dist/Ragnalok).
    pkg_dist = dist_dir / "Ragnalok"
    _clean_dir_contents(pkg_dist)
    use_stage = pkg_dist.exists()
    stage_dist_dir = build_dir / "_stage_dist"
    if use_stage:
        shutil.rmtree(stage_dist_dir, ignore_errors=True)
        stage_dist_dir.mkdir(parents=True, exist_ok=True)
        target_dist_dir = stage_dist_dir
        print(f"[build] Pasta {pkg_dist} em uso; usando staging em {stage_dist_dir}.", flush=True)
    else:
        target_dist_dir = dist_dir

    binaries = _collect_binaries()
    datas = _collect_datas(project_dir)

    # Módulos locais que precisam de hidden import (não detectados automaticamente)
    hidden_imports = [
        "psutil",
        "tkinter",
        "tkinter.ttk",
        "tkinter.font",
        "PIL",
        "PIL.Image",
        "PIL.ImageTk",
        "PIL.ImageGrab",
        "PIL.ImageDraw",
        "PIL.ImageFilter",
        "cv2",
        "numpy",
        "pydivert",
        "unicorn",
        "rathena_feed",
        "rathena_terrain",
        "rathena_mock",
        "packet_relay",
        "physmem_bridge",
        "themida_send_emu",
        "bot_farm_controller",
        "ro_cmd_queue",
        "grf_reader",
    ]

    # Módulos a excluir para reduzir tamanho (captura passiva via Npcap é opcional)
    excludes = [
        "scapy",         # não necessário para modo PacketRelay
        "matplotlib",
        "scipy",
        "notebook",
        "IPython",
        "docutils",
    ]

    # Monta o comando PyInstaller
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--onedir",
        "--name", "Ragnalok",
        "--distpath", str(target_dist_dir),
        "--workpath", str(build_dir),
        "--uac-admin",
        "--noupx" if not args.upx_dir else f"--upx-dir={args.upx_dir}",
        "--clean",
        "--noconfirm",
    ]

    if args.console:
        cmd.append("--console")
    else:
        cmd.append("--noconsole")

    for src, dest in binaries:
        cmd += ["--add-binary", f"{src}{os.pathsep}{dest}"]

    for src, dest in datas:
        cmd += ["--add-data", f"{src}{os.pathsep}{dest}"]

    for hi in hidden_imports:
        cmd += ["--hidden-import", hi]

    cmd += ["--collect-all", "unicorn", "--collect-submodules", "unicorn"]

    for ex in excludes:
        cmd += ["--exclude-module", ex]

    # Caminhos extras de busca (módulos locais)
    cmd += ["--paths", str(project_dir)]

    cmd.append(str(entry))

    _run(cmd)

    _disable_cfg_flag((target_dist_dir / "Ragnalok" / "Ragnalok.exe"))

    if use_stage:
        staged_pkg = stage_dist_dir / "Ragnalok"
        if staged_pkg.is_dir():
            shutil.copytree(staged_pkg, pkg_dist, dirs_exist_ok=True)
        shutil.rmtree(stage_dist_dir, ignore_errors=True)

    # ── Relatório final ────────────────────────────────────────────────────────
    if pkg_dist.exists():
        total = sum(f.stat().st_size for f in pkg_dist.rglob("*") if f.is_file())
        print(f"\n[build] Diretório gerado: {pkg_dist}  ({total // (1024 * 1024)} MB)", flush=True)
    else:
        print(f"\n[build] AVISO: {pkg_dist} não foi criado.", flush=True)
        sys.exit(1)

    # ── Zip de distribuição ───────────────────────────────────────────────────
    if not args.no_zip:
        zip_path = dist_dir / "Ragnalok.zip"
        _make_zip(pkg_dist, zip_path)


# ── Ponto de entrada ──────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Empacota o Ragnalok Overlay em dist/Ragnalok/ e dist/Ragnalok.zip."
    )
    parser.add_argument(
        "--console",
        action="store_true",
        help="Mantém janela de console aberta (padrão: oculta com --noconsole).",
    )
    parser.add_argument(
        "--no-zip",
        action="store_true",
        help="Não gera o arquivo dist/Ragnalok.zip ao final.",
    )
    parser.add_argument(
        "--upx-dir",
        default=None,
        metavar="PATH",
        help="Diretório do UPX para compressão de binários (opcional).",
    )
    args = parser.parse_args()

    _ensure_pyinstaller()
    _build(args)
    print("\n[build] Concluído com sucesso!", flush=True)


if __name__ == "__main__":
    main()
