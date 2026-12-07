import struct
from pathlib import Path
from unittest.mock import patch

import pytest

from sandmare.orchestrator import detonate, inspect_pe_binary, vmrun


def _build_minimal_pe(
    path: Path, is_dll: bool = False, export_name: str | None = None
) -> Path:
    """Construit un binaire PE x64 minimal valide pour les tests unitaires."""
    buf = bytearray(0x400)
    buf[0:2] = b"MZ"
    e_lfanew = 0x40
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"

    characteristics = 0x2002 if is_dll else 0x0002
    struct.pack_into(
        "<HHIIIHH", buf, e_lfanew + 4, 0x8664, 1, 0, 0, 0, 240, characteristics
    )

    opt_offset = e_lfanew + 24
    struct.pack_into("<H", buf, opt_offset, 0x020B)  # PE32+
    struct.pack_into("<H", buf, opt_offset + 68, 3)  # Subsystem CUI

    # Table des sections (.text virt_addr=0x1000, raw_ptr=0x200)
    sec_offset = opt_offset + 240
    struct.pack_into("<IIII", buf, sec_offset + 8, 0x1000, 0x1000, 0x200, 0x200)

    if is_dll and export_name:
        struct.pack_into("<II", buf, opt_offset + 112, 0x1000, 0x40)
        struct.pack_into("<I", buf, 0x200 + 24, 1)  # NumberOfNames
        struct.pack_into("<I", buf, 0x200 + 32, 0x1030)  # AddressOfNames RVA
        struct.pack_into("<I", buf, 0x230, 0x1034)  # RVA du nom exporté
        raw_name = export_name.encode("ascii") + b"\x00"
        buf[0x234 : 0x234 + len(raw_name)] = raw_name

    path.write_bytes(bytes(buf))
    return path


@patch("sandmare.orchestrator.subprocess.run")
def test_vmrun(mock_run):
    """Vérifie que la commande vmrun assemble correctement les arguments."""
    vmrun(["start", "C:\\VMs\\Sandbox1.vmx"])
    mock_run.assert_called_once()
    args = mock_run.call_args[0][0]
    assert "-T" in args
    assert "start" in args

    mock_run.reset_mock()

    vmrun(["runProgramInGuest"], guest=True)
    args_guest = mock_run.call_args[0][0]
    assert "-gu" in args_guest
    assert "runProgramInGuest" in args_guest


@patch("sandmare.orchestrator.time.sleep")
@patch("sandmare.orchestrator.subprocess.run")
def test_detonate(mock_run, mock_sleep, tmp_path):
    """Vérifie que la séquence de détonation d'un EXE effectue toutes les étapes."""
    mock_run.return_value.stdout = "running"
    exe_file = _build_minimal_pe(tmp_path / "malware.exe", is_dll=False)
    out_json = tmp_path / "malware.json"

    detonate(exe_file, duration=10, output_json=out_json)

    # 2 pauses : détonation (duration) et écriture logs (2s)
    assert mock_sleep.call_count == 3

    # 8 appels : revert, start, checkToolsState, copyToGuest,
    # runProgram, powershell, copyFromGuest, revert
    assert mock_run.call_count == 10


@patch("sandmare.orchestrator.time.sleep")
@patch("sandmare.orchestrator.subprocess.run")
def test_detonate_dll_renamed_as_exe(mock_run, mock_sleep, tmp_path):
    """Vérifie qu'une DLL renommée en .exe est détectée et lancée via rundll32.exe."""
    mock_run.return_value.stdout = "running"
    dll_as_exe = _build_minimal_pe(
        tmp_path / "payload.exe", is_dll=True, export_name="Start"
    )
    out_json = tmp_path / "payload.json"

    detonate(dll_as_exe, duration=5, output_json=out_json)

    all_cmds = [" ".join(call.args[0]) for call in mock_run.call_args_list]
    assert any("rundll32.exe" in cmd and "payload.dll,Start" in cmd for cmd in all_cmds)


def test_inspect_pe_rejects_invalid_files(tmp_path):
    """Vérifie le rejet des fichiers non-PE ou manquants."""
    bad_file = tmp_path / "fake.exe"
    bad_file.write_bytes(b"not a valid PE binary")

    info = inspect_pe_binary(bad_file)
    assert info["valid"] is False

    with pytest.raises(ValueError):
        detonate(tmp_path / "missing.exe")
