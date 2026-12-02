# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_submodules
from PyInstaller.utils.hooks import collect_all

datas = [('D:/Daniel/Projetos GitHub/Ragnalok/monstros-pt-br.json', '.'), ('D:/Daniel/Projetos GitHub/Ragnalok/rathena-lengths.txt', '.'), ('D:/Daniel/Projetos GitHub/Ragnalok/filters_config.json', '.'), ('D:/Daniel/Projetos GitHub/Ragnalok/kafra_network.json', '.'), ('D:/Daniel/Projetos GitHub/Ragnalok/learned_warps.json', '.'), ('D:/Daniel/Projetos GitHub/Ragnalok/camera_calibration.json', '.'), ('D:/Daniel/Projetos GitHub/Ragnalok/world_routes.json', '.'), ('D:/Daniel/Projetos GitHub/Ragnalok/world_map_regions.json', '.'), ('D:/Daniel/Projetos GitHub/Ragnalok/npc_names_cache.json', '.'), ('D:/Daniel/Projetos GitHub/Ragnalok/skills_config.json', '.'), ('D:/Daniel/Projetos GitHub/Ragnalok/ragexe_keys.json', '.'), ('D:/Daniel/Projetos GitHub/Ragnalok/server_protocol.json', '.'), ('D:/Daniel/Projetos GitHub/Ragnalok/data/heatmaps', 'data/heatmaps'), ('D:/Daniel/Projetos GitHub/Ragnalok/assets', 'assets'), ('D:/Daniel/Projetos GitHub/Ragnalok/tools/winpmem_x64.exe', 'tools'), ('D:/Daniel/Projetos GitHub/Ragnalok/tools/arch3_offsets.json', 'tools'), ('D:/Daniel/Projetos GitHub/Ragnalok/tools/MemProcFS_files_and_binaries_v5.19.5-win_x64-20261123/winpmem_x64.sys', 'tools')]
binaries = [('C:/Users/danie/AppData/Local/hermes/hermes-agent/venv/Lib/site-packages/pydivert/windivert_dll/WinDivert64.dll', 'pydivert/windivert_dll'), ('C:/Users/danie/AppData/Local/hermes/hermes-agent/venv/Lib/site-packages/pydivert/windivert_dll/WinDivert64.sys', 'pydivert/windivert_dll'), ('C:/Users/danie/AppData/Local/hermes/hermes-agent/venv/Lib/site-packages/unicorn/lib/unicorn.dll', 'unicorn/lib')]
hiddenimports = ['psutil', 'tkinter', 'tkinter.ttk', 'tkinter.font', 'PIL', 'PIL.Image', 'PIL.ImageTk', 'PIL.ImageGrab', 'PIL.ImageDraw', 'PIL.ImageFilter', 'cv2', 'numpy', 'pydivert', 'unicorn', 'rathena_feed', 'rathena_terrain', 'rathena_mock', 'packet_relay', 'physmem_bridge', 'themida_send_emu', 'bot_farm_controller', 'ro_cmd_queue', 'grf_reader']
hiddenimports += collect_submodules('unicorn')
tmp_ret = collect_all('unicorn')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]


a = Analysis(
    ['D:/Daniel/Projetos GitHub/Ragnalok/overlay-eventos.py'],
    pathex=['D:/Daniel/Projetos GitHub/Ragnalok'],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['scapy', 'matplotlib', 'scipy', 'notebook', 'IPython', 'docutils'],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='Ragnalok',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    uac_admin=True,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name='Ragnalok',
)
