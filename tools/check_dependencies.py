from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT_DIR / "backend_rust"
FRONTEND_DIR = ROOT_DIR / "frontend_ui"


def configure_console() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(errors="replace")


def run_capture(command: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=str(cwd),
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        check=False,
    )


def print_output(stdout: str, stderr: str) -> None:
    if stdout.strip():
        print(stdout.rstrip())
    if stderr.strip():
        print(stderr.rstrip(), file=sys.stderr)


def check_rust_dependencies() -> tuple[str, bool]:
    print()
    print("=" * 64)
    print("[PEMERIKSAAN] Dependensi Rust (cargo audit)")
    print("=" * 64)

    cargo = shutil.which("cargo")
    if cargo is None:
        print("[GAGAL] Perintah 'cargo' tidak ditemukan di PATH sistem.")
        return "GAGAL (cargo tidak ditemukan)", False

    if not (BACKEND_DIR / "Cargo.lock").is_file():
        print(f"[GAGAL] Cargo.lock tidak ditemukan di {BACKEND_DIR}. Jalankan cargo build terlebih dahulu.")
        return "GAGAL (Cargo.lock hilang)", False

    probe = run_capture([cargo, "audit", "--version"], BACKEND_DIR)
    if probe.returncode != 0:
        print("[DILEWATI] cargo-audit belum terpasang.")
        print("Pasang dengan perintah: cargo install cargo-audit")
        return "DILEWATI (cargo-audit belum terpasang)", True

    result = run_capture([cargo, "audit"], BACKEND_DIR)
    print_output(result.stdout, result.stderr)

    if result.returncode == 0:
        return "TIDAK DITEMUKAN KERENTANAN", True

    combined = f"{result.stdout}\n{result.stderr}".lower()
    if "vulnerabilities found" in combined or "vulnerability found" in combined:
        return "DITEMUKAN KERENTANAN", False
    if "error:" in result.stderr.lower() or "failed to" in combined or "couldn't" in combined:
        return "GAGAL DIJALANKAN (periksa koneksi atau basis data advisory)", False
    return "PERIKSA OUTPUT MANUAL", False


def check_dotnet_dependencies() -> tuple[str, bool]:
    print()
    print("=" * 64)
    print("[PEMERIKSAAN] Dependensi .NET (dotnet list package --vulnerable)")
    print("=" * 64)

    dotnet = shutil.which("dotnet")
    if dotnet is None:
        print("[GAGAL] Perintah 'dotnet' tidak ditemukan di PATH sistem.")
        return "GAGAL (dotnet tidak ditemukan)", False

    csproj = FRONTEND_DIR / "frontend_ui.csproj"
    if not csproj.is_file():
        print(f"[GAGAL] File {csproj} tidak ditemukan.")
        return "GAGAL (frontend_ui.csproj hilang)", False

    result = run_capture(
        [dotnet, "list", str(csproj), "package", "--vulnerable", "--include-transitive"],
        FRONTEND_DIR,
    )
    print_output(result.stdout, result.stderr)

    if result.returncode != 0:
        return "GAGAL DIJALANKAN (periksa koneksi internet atau status restore)", False

    combined = f"{result.stdout}\n{result.stderr}".lower()
    if "has the following vulnerable packages" in combined:
        return "DITEMUKAN KERENTANAN", False
    if "no vulnerable packages" in combined:
        return "TIDAK DITEMUKAN KERENTANAN", True
    return "PERIKSA OUTPUT MANUAL", False


def main() -> int:
    configure_console()

    rust_status, rust_ok = check_rust_dependencies()
    dotnet_status, dotnet_ok = check_dotnet_dependencies()

    print()
    print("=" * 64)
    print("RINGKASAN PEMERIKSAAN DEPENDENSI")
    print("=" * 64)
    print(f"Rust (cargo) : {rust_status}")
    print(f".NET (WPF)   : {dotnet_status}")

    return 0 if (rust_ok and dotnet_ok) else 1


if __name__ == "__main__":
    raise SystemExit(main())