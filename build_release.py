"""Build script for Ragnalok self-contained Windows release bundle.

Stages a 100% self-contained PyInstaller --onedir distribution in
``dist/Ragnalok_Release/``, runs a clean-environment verification gate, and
packages it into ``dist/Ragnalok_Release_YYYYMMDD.zip``.

Usage:
    python build_release.py
"""

from __future__ import annotations

import ast
from collections import deque
from datetime import datetime
import importlib.metadata
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile


ENTRY_POINT = "overlay-eventos.py"
EXE_NAME = "Ragnalok"

EXCLUDED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".gat_cache",
    "_legacy",
    "logs",
    "tools",
    "unpackaged",
    "unpacked",
}

EXCLUDED_EXTENSIONS = {
    ".dmp",
    ".pcap",
    ".pcapng",
    ".log",
    ".raw",
    ".spec",
    ".exe",
    ".rar",
    ".zip",
}

# Root runtime data files required by Ragnalok modules
RUNTIME_DATA_FILES = [
    "kafra_network.json",
    "kafras_discovered.json",
    "world_routes.json",
    "world_map_regions.json",
    "monstros-pt-br.json",
    "npc_names_cache.json",
    "rathena-lengths.txt",
    "camera_offsets.json",
    "skills_config.json",
    "filters_config.json",
    "guia_kafras_aeroplanos_ro_latam.md",
]

# Optional imports guarded by try/except ImportError in the codebase
OPTIONAL_IMPORTS = {
    "pytesseract",
    "rathena_mock",
    "serial",
    "solve_cs_checksum",
}

# Explicit hidden imports & collect-all targets for PyInstaller
PYINSTALLER_HIDDEN_IMPORTS = [
    "psutil",
    "pydivert",
    "pydivert.windivert_dll",
    "unicorn",
    "capstone",
    "pefile",
    "numpy",
    "PIL",
    "PIL.Image",
    "PIL.ImageTk",
    "PIL.ImageGrab",
    "PIL.ImageDraw",
    "cv2",
    "scapy",
    "tkinter",
    "tkinter.ttk",
    "tkinter.font",
]

PYINSTALLER_COLLECT_ALL = [
    "psutil",
    "pydivert",
    "unicorn",
    "capstone",
    "scapy",
    "cv2",
    "PIL",
]

LEIA_ME_TEXT = """========================================================================
              RAGNALOK OVERLAY & BOT (BUNDLE AUTOCONTIDO)
========================================================================

REQUISITOS:
  - Windows 10/11 (64-bit)
  - NAO e necessario instalar Python, pip ou Npcap.

PASSO A PASSO DE USO:

1. EXTRAIR O ARQUIVO ZIP:
   - Extraia todo o conteudo do .zip mantendo a estrutura de pastas
     (especialmente a pasta _internal\\ ao lado de Ragnalok.exe).

2. ABRIR O RAGNAROK ONLINE LATAM:
   - Inicie o jogo (Ragexe.exe) e entre no mapa com seu personagem.
   - O Ragnalok detecta automaticamente o Ragexe.exe, data.grf e
     System/itemInfo.lua da sua instalacao local.

3. EXECUTAR O RAGNALOK:
   - De dois cliques em: Ragnalok.exe
   - Clique em "Sim" na janela de controle de conta (UAC) do Windows.
   - Permissoes de Administrador sao obrigatorias para o driver WinDivert
     e para leitura de memoria via ReadProcessMemory.

OBSERVACOES:
  - Configure sua senha da Kafra diretamente na interface (HUD) do
    Ragnalok se desejar usar o deposito automatico.
========================================================================
"""


def parse_imports(py_path: Path) -> set[str]:
    """Return top-level module names imported by a Python file via AST."""
    source = py_path.read_text(encoding="utf-8", errors="replace")
    tree = ast.parse(source, filename=str(py_path))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            modules.add(node.module.split(".")[0])
    return modules


def discover_runtime_modules(root: Path, entry_name: str) -> tuple[list[Path], set[str]]:
    """Trace all local .py modules reachable from entry_name and collect external imports."""
    entry_path = root / entry_name
    if not entry_path.is_file():
        raise FileNotFoundError(f"Entry point not found: {entry_path}")

    root_py_map = {
        p.stem: p
        for p in root.glob("*.py")
        if p.name != "build_release.py"
    }

    visited_files: dict[str, Path] = {}
    external_imports: set[str] = set()
    queue: deque[Path] = deque([entry_path])

    while queue:
        current = queue.popleft()
        key = current.name
        if key in visited_files:
            continue
        visited_files[key] = current

        for mod_name in parse_imports(current):
            if mod_name in root_py_map:
                dep_path = root_py_map[mod_name]
                if dep_path.name not in visited_files:
                    queue.append(dep_path)
            else:
                external_imports.add(mod_name)

    ordered_files = sorted(visited_files.values(), key=lambda p: p.name.lower())
    return ordered_files, external_imports


def resolve_pinned_packages(external_imports: set[str]) -> dict[str, str]:
    """Map non-stdlib third-party imports to pinned distribution==version strings."""
    stdlib = sys.stdlib_module_names
    pkg_map = importlib.metadata.packages_distributions()
    pinned: dict[str, str] = {}

    for mod in sorted(external_imports):
        if mod in stdlib or mod in OPTIONAL_IMPORTS:
            continue
        dists = pkg_map.get(mod, [])
        if not dists:
            raise RuntimeError(
                f"Third-party import '{mod}' has no installed distribution in {sys.executable}"
            )
        for dist_name in dists:
            ver = importlib.metadata.version(dist_name)
            pinned[dist_name.lower()] = f"{dist_name}=={ver}"

    return dict(sorted(pinned.items()))


def write_requirements_release(root: Path, external_imports: set[str]) -> Path:
    """Generate/update requirements-release.txt with exact pinned versions."""
    pinned = resolve_pinned_packages(external_imports)
    req_path = root / "requirements-release.txt"
    lines = [
        "# Auto-generated pinned runtime dependencies from AST import audit",
        *pinned.values(),
        "",
    ]
    req_path.write_text("\n".join(lines), encoding="utf-8")
    return req_path


def ensure_build_dependencies(req_path: Path) -> None:
    """Verify/install requirements-release.txt and PyInstaller in the active environment."""
    missing_or_mismatch = False
    for raw_line in req_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "==" in line:
            pkg, expected_ver = line.split("==", 1)
            try:
                if importlib.metadata.version(pkg) != expected_ver:
                    missing_or_mismatch = True
            except importlib.metadata.PackageNotFoundError:
                missing_or_mismatch = True

    if missing_or_mismatch:
        print(f"[build] Installing pinned dependencies from {req_path.name}...")
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "-r", str(req_path)],
            check=True,
        )

    if importlib.util.find_spec("PyInstaller") is None:
        raise RuntimeError(
            "PyInstaller is not installed in the active environment. "
            "Install it with: pip install pyinstaller"
        )


def sanitize_filters_config(src_path: Path) -> str:
    """Return sanitized filters_config.json without personal Kafra PINs or paths."""
    data = json.loads(src_path.read_text(encoding="utf-8"))
    for key in ("kafra_pin", "kafra_pin_hash_hex", "kafra_pin_32_hex", "kafra_pin_32_for"):
        if key in data:
            data[key] = ""
    if "kafra_pin_debug" in data:
        data["kafra_pin_debug"] = False
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


def collect_windivert_binaries(root: Path) -> list[Path]:
    """Locate WinDivert .dll and .sys binaries in repo or installed pydivert package."""
    found: dict[str, Path] = {}

    for pattern in ("WinDivert*.dll", "WinDivert*.sys"):
        for candidate in root.rglob(pattern):
            if any(part in EXCLUDED_DIRS for part in candidate.parts):
                continue
            if candidate.is_file():
                found.setdefault(candidate.name.lower(), candidate)

    spec = importlib.util.find_spec("pydivert")
    if spec and spec.submodule_search_locations:
        windivert_dir = Path(list(spec.submodule_search_locations)[0]) / "windivert_dll"
        if windivert_dir.is_dir():
            for candidate in sorted(windivert_dir.iterdir()):
                if candidate.is_file() and candidate.suffix.lower() in {".dll", ".sys"}:
                    found.setdefault(candidate.name.lower(), candidate)

    return sorted(found.values(), key=lambda p: p.name.lower())


def collect_unicorn_dll() -> Path:
    """Locate unicorn.dll inside the installed unicorn package."""
    spec = importlib.util.find_spec("unicorn")
    if spec and spec.submodule_search_locations:
        pkg_dir = Path(list(spec.submodule_search_locations)[0])
        for rel in ("lib/unicorn.dll", "unicorn.dll"):
            cand = pkg_dir / rel
            if cand.is_file():
                return cand
    raise FileNotFoundError("unicorn.dll not found in installed unicorn package.")


def copy_file(src: Path, dst: Path) -> None:
    """Copy a file to dst, creating parent directories as needed."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)


def build_pyinstaller_onedir(
    root: Path,
    py_modules: list[Path],
    windivert_bins: list[Path],
    unicorn_dll: Path,
) -> Path:
    """Run PyInstaller --onedir build and return the output bundle directory."""
    pyi_work = root / "build" / "pyinstaller_work"
    pyi_dist = root / "build" / "pyinstaller_dist"
    for d in (pyi_work, pyi_dist):
        if d.exists():
            shutil.rmtree(d)

    local_stems = [p.stem for p in py_modules if p.name != ENTRY_POINT]
    hidden_imports = sorted(set(PYINSTALLER_HIDDEN_IMPORTS + local_stems))

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onedir",
        "--console",
        "--uac-admin",
        "--name",
        EXE_NAME,
        "--paths",
        str(root),
        "--distpath",
        str(pyi_dist),
        "--workpath",
        str(pyi_work),
        "--specpath",
        str(pyi_work),
    ]

    for mod in hidden_imports:
        cmd.extend(["--hidden-import", mod])
    for pkg in PYINSTALLER_COLLECT_ALL:
        cmd.extend(["--collect-all", pkg])

    for wd_bin in windivert_bins:
        cmd.extend(["--add-binary", f"{wd_bin};pydivert/windivert_dll"])
        cmd.extend(["--add-binary", f"{wd_bin};."])

    cmd.extend(["--add-binary", f"{unicorn_dll};unicorn/lib"])
    cmd.extend(["--add-binary", f"{unicorn_dll};."])

    lengths_txt = root / "rathena-lengths.txt"
    if lengths_txt.is_file():
        cmd.extend(["--add-data", f"{lengths_txt};."])

    catalog_csv = root / "docs" / "latam_packets_catalog.csv"
    if catalog_csv.is_file():
        cmd.extend(["--add-data", f"{catalog_csv};docs"])

    cmd.append(str(root / ENTRY_POINT))

    print(f"[build] Running PyInstaller --onedir for {ENTRY_POINT}...")
    subprocess.run(cmd, cwd=str(root), check=True)

    bundle_dir = pyi_dist / EXE_NAME
    if not (bundle_dir / f"{EXE_NAME}.exe").is_file():
        raise RuntimeError(f"PyInstaller output executable missing: {bundle_dir / (EXE_NAME + '.exe')}")
    return bundle_dir


def stage_release(root: Path, staging_dir: Path, bundle_dir: Path, windivert_bins: list[Path]) -> None:
    """Populate staging_dir with the PyInstaller --onedir bundle, data, drivers, and docs."""
    if staging_dir.exists():
        shutil.rmtree(staging_dir)

    shutil.copytree(bundle_dir, staging_dir)

    for rel_name in RUNTIME_DATA_FILES:
        src = root / rel_name
        if not src.is_file():
            continue
        dst = staging_dir / rel_name
        if rel_name == "filters_config.json":
            dst.write_text(sanitize_filters_config(src), encoding="utf-8")
        else:
            copy_file(src, dst)

    # Packet catalog and docs
    for doc_name in ("latam_packets_catalog.csv", "latam_packets_catalog.md"):
        doc_src = root / "docs" / doc_name
        if doc_src.is_file():
            copy_file(doc_src, staging_dir / "docs" / doc_name)

    # Runtime data (item drop catalog and heatmaps)
    item_catalog = root / "data" / "item_drop_catalog.json"
    if item_catalog.is_file():
        copy_file(item_catalog, staging_dir / "data" / "item_drop_catalog.json")

    heatmaps_dir = root / "data" / "heatmaps"
    if heatmaps_dir.is_dir():
        for hm_file in sorted(heatmaps_dir.glob("*.json")):
            copy_file(hm_file, staging_dir / "data" / "heatmaps" / hm_file.name)

    # Visual assets
    assets_dir = root / "assets"
    if assets_dir.is_dir():
        for asset_file in sorted(assets_dir.rglob("*")):
            if asset_file.is_file() and asset_file.suffix.lower() not in EXCLUDED_EXTENSIONS:
                rel = asset_file.relative_to(assets_dir)
                copy_file(asset_file, staging_dir / "assets" / rel)

    # WinDivert binaries in windivert/ convenience folder as well
    for wd_bin in windivert_bins:
        copy_file(wd_bin, staging_dir / "windivert" / wd_bin.name)

    # LEIA_ME.txt (no .bat wrapper needed; Ragnalok.exe requests UAC directly)
    (staging_dir / "LEIA_ME.txt").write_bytes(
        LEIA_ME_TEXT.replace("\n", "\r\n").encode("utf-8")
    )


def verify_release_bundle(staging_dir: Path) -> None:
    """Mandatory clean-environment verification gate before zipping."""
    exe_path = staging_dir / f"{EXE_NAME}.exe"
    internal_dir = staging_dir / "_internal"

    required_files = [
        exe_path,
        staging_dir / "docs" / "latam_packets_catalog.csv",
        internal_dir / "pydivert" / "windivert_dll" / "WinDivert64.dll",
        internal_dir / "pydivert" / "windivert_dll" / "WinDivert64.sys",
        internal_dir / "unicorn" / "lib" / "unicorn.dll",
    ]
    missing = [str(p.relative_to(staging_dir)) for p in required_files if not p.is_file()]
    if missing:
        raise RuntimeError(f"Release verification failed - missing required files: {missing}")

    # Isolated environment: no user site-packages, no Python/venv on PATH, RunAsInvoker to bypass UAC prompt
    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    isolated_env = {
        "SystemRoot": sys_root,
        "WINDIR": sys_root,
        "COMSPEC": os.environ.get("COMSPEC", rf"{sys_root}\System32\cmd.exe"),
        "TEMP": os.environ.get("TEMP", str(staging_dir)),
        "TMP": os.environ.get("TMP", str(staging_dir)),
        "PATH": rf"{sys_root}\System32;{sys_root}",
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "__COMPAT_LAYER": "RunAsInvoker",
    }

    print(f"[verify] Running isolated --check-imports on {exe_path}...")
    proc = subprocess.run(
        [str(exe_path), "--check-imports"],
        cwd=str(staging_dir),
        env=isolated_env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if proc.stdout:
        print(proc.stdout.strip())
    if proc.stderr:
        print(proc.stderr.strip(), file=sys.stderr)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Isolated bundle import smoke test failed with exit code {proc.returncode}"
        )


def create_zip_archive(staging_dir: Path, zip_path: Path) -> None:
    """Create compressed zip archive from staging_dir."""
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    if zip_path.exists():
        zip_path.unlink()

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for file_path in sorted(staging_dir.rglob("*")):
            if file_path.is_file():
                arcname = file_path.relative_to(staging_dir).as_posix()
                zf.write(file_path, arcname=arcname)


def print_manifest(zip_path: Path) -> None:
    """Print summary manifest of zip_path."""
    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = sorted(zf.infolist(), key=lambda i: i.filename.lower())

    total_raw = sum(i.file_size for i in infos)
    total_cmp = sum(i.compress_size for i in infos)

    print(f"\nManifesto de {zip_path.name} ({len(infos)} arquivos):")
    print(f"  TOTAL DESCOMPACTADO:     {total_raw:>15,} bytes")
    print(f"  TOTAL COMPACTADO (.zip): {total_cmp:>15,} bytes")


def main() -> int:
    root = Path(__file__).resolve().parent
    dist_dir = root / "dist"
    staging_dir = dist_dir / "Ragnalok_Release"
    date_tag = datetime.now().strftime("%Y%m%d")
    zip_path = dist_dir / f"Ragnalok_Release_{date_tag}.zip"

    py_modules, external_imports = discover_runtime_modules(root, ENTRY_POINT)
    req_path = write_requirements_release(root, external_imports)
    ensure_build_dependencies(req_path)

    windivert_bins = collect_windivert_binaries(root)
    if not windivert_bins:
        raise RuntimeError("No WinDivert binaries (WinDivert*.dll / WinDivert*.sys) found.")
    unicorn_dll = collect_unicorn_dll()

    bundle_dir = build_pyinstaller_onedir(root, py_modules, windivert_bins, unicorn_dll)
    stage_release(root, staging_dir, bundle_dir, windivert_bins)

    # Mandatory verification gate BEFORE creating .zip
    verify_release_bundle(staging_dir)

    create_zip_archive(staging_dir, zip_path)
    print_manifest(zip_path)
    print(f"\n[OK] Requirements: {req_path}")
    print(f"[OK] Staging: {staging_dir}")
    print(f"[OK] Release ZIP: {zip_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
