from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT_DIR / "backend_rust"
FRONTEND_DIR = ROOT_DIR / "frontend_ui"
BACKEND_DLL = BACKEND_DIR / "target" / "release" / "backend_rust.dll"
FRONTEND_CSPROJ = FRONTEND_DIR / "frontend_ui.csproj"
DEFAULT_DIST_DIR = ROOT_DIR / "dist"


def require_tool(name: str) -> str:
    path = shutil.which(name)
    if path is None:
        print(f"[GAGAL] Perintah '{name}' tidak ditemukan di PATH sistem.")
        sys.exit(1)
    return path


def run_step(title: str, command: list[str], cwd: Path) -> None:
    print()
    print("=" * 64)
    print(f"[TAHAP] {title}")
    print(f"[LOKASI] {cwd}")
    print(f"[PERINTAH] {' '.join(command)}")
    print("=" * 64)

    start = time.monotonic()
    try:
        result = subprocess.run(command, cwd=str(cwd), check=False)
    except OSError as exc:
        print(f"[GAGAL] Tidak dapat menjalankan perintah: {exc}")
        sys.exit(1)

    elapsed = time.monotonic() - start
    if result.returncode != 0:
        print(
            f"[GAGAL] {title} berhenti dengan kode keluar {result.returncode} "
            f"({elapsed:.1f} detik)."
        )
        sys.exit(result.returncode)

    print(f"[OK] {title} selesai dalam {elapsed:.1f} detik.")


def verify_paths() -> None:
    if not (BACKEND_DIR / "Cargo.toml").is_file():
        print(f"[GAGAL] File Cargo.toml tidak ditemukan di {BACKEND_DIR}")
        sys.exit(1)
    if not FRONTEND_CSPROJ.is_file():
        print(f"[GAGAL] File frontend_ui.csproj tidak ditemukan di {FRONTEND_DIR}")
        sys.exit(1)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Otomasi pengujian, kompilasi rilis, dan publikasi Brankas File Pribadi."
    )
    parser.add_argument(
        "--skip-tests",
        action="store_true",
        help="Lewati tahap cargo test --release.",
    )
    parser.add_argument(
        "--publish",
        action="store_true",
        help="Terbitkan hasil rilis frontend ke folder keluaran.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_DIST_DIR,
        help="Folder keluaran untuk mode --publish (bawaan: dist/).",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    verify_paths()

    cargo = require_tool("cargo")
    dotnet = require_tool("dotnet")

    total_start = time.monotonic()

    if not args.skip_tests:
        run_step("Pengujian backend Rust", [cargo, "test", "--release"], BACKEND_DIR)
    else:
        print("[INFO] Tahap cargo test --release dilewati.")

    run_step("Kompilasi rilis backend Rust", [cargo, "build", "--release"], BACKEND_DIR)

    if not BACKEND_DLL.is_file():
        print(f"[GAGAL] Artefak backend_rust.dll tidak ditemukan di {BACKEND_DLL}")
        return 1
    dll_size_kb = BACKEND_DLL.stat().st_size / 1024
    print(f"[OK] backend_rust.dll tersedia ({dll_size_kb:.1f} KB): {BACKEND_DLL}")

    if args.publish:
        dist_dir = args.output.resolve()
        dist_dir.mkdir(parents=True, exist_ok=True)
        run_step(
            "Publikasi rilis frontend WPF",
            [dotnet, "publish", str(FRONTEND_CSPROJ), "-c", "Release", "-o", str(dist_dir)],
            FRONTEND_DIR,
        )

        # Pastikan salinan backend_rust.dll di folder rilis selalu sesuai dengan build terbaru.
        target_dll = dist_dir / BACKEND_DLL.name
        if BACKEND_DLL.resolve() != target_dll.resolve():
            shutil.copy2(BACKEND_DLL, target_dll)
            print(f"[OK] backend_rust.dll disalin ke {target_dll}")

        target_exe = dist_dir / "frontend_ui.exe"
        if not target_exe.is_file():
            print(f"[PERINGATAN] frontend_ui.exe tidak ditemukan di {dist_dir}")
        else:
            print(f"[OK] Artefak rilis siap di: {dist_dir}")
    else:
        run_step(
            "Kompilasi rilis frontend WPF",
            [dotnet, "build", str(FRONTEND_CSPROJ), "-c", "Release"],
            FRONTEND_DIR,
        )
        release_bin = FRONTEND_DIR / "bin" / "Release"
        exe_candidates = (
            sorted(
                release_bin.rglob("frontend_ui.exe"),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
            if release_bin.is_dir()
            else []
        )

        if exe_candidates:
            print(f"[OK] Executable terbaru: {exe_candidates[0]}")
        else:
            print("[PERINGATAN] frontend_ui.exe tidak ditemukan di bawah frontend_ui/bin/Release.")

    total_elapsed = time.monotonic() - total_start
    print()
    print(f"[SELESAI] Seluruh tahap berhasil dalam {total_elapsed:.1f} detik.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())