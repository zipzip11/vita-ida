"""Shared fixtures. The homebrew fixture builds tests/fixtures/hello.c with VitaSDK
($VITASDK or ~/vitasdk); tests that use it are skipped when VitaSDK is missing."""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


@pytest.fixture(scope="session")
def vitasdk() -> pathlib.Path:
    root = pathlib.Path(os.environ.get("VITASDK", pathlib.Path.home() / "vitasdk"))
    if not (root / "bin" / "arm-vita-eabi-gcc").exists():
        pytest.skip("VitaSDK is not installed")
    return root


@pytest.fixture(scope="session")
def homebrew(vitasdk: pathlib.Path, tmp_path_factory) -> dict[str, pathlib.Path]:
    """Build tests/fixtures/hello.c: returns the linker's ELF, the velf and the FSELF."""
    work = tmp_path_factory.mktemp("homebrew")
    shutil.copy(ROOT / "tests" / "fixtures" / "hello.c", work)
    env = {**os.environ, "VITASDK": str(vitasdk), "PATH": f"{vitasdk / 'bin'}:{os.environ['PATH']}"}

    def run(*command: str) -> None:
        subprocess.run(command, cwd=work, env=env, check=True, capture_output=True)

    run("arm-vita-eabi-gcc", "-O2", "-Wl,-q", "hello.c", "-o", "hello.elf", "-lSceLibKernel_stub")
    run("vita-elf-create", "hello.elf", "hello.velf")
    run("vita-make-fself", "-c", "hello.velf", "eboot.bin")
    return {"elf": work / "hello.elf", "velf": work / "hello.velf", "fself": work / "eboot.bin",
            "readelf": vitasdk / "bin" / "arm-vita-eabi-readelf"}
