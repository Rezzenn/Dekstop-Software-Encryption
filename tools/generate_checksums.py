from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
BACKEND_DLL = ROOT_DIR / "backend_rust" / "target" / "release" / "backend_rust.dll"
FRONTEND_RELEASE_DIR = ROOT_DIR / "frontend_ui" / "bin" / "Release"
DEFAULT_DIST_DIR = ROOT_DIR / "dist"
DEFAULT_CHECKSUM_NAME = "SHA256SUMS.txt"
READ_CHUNK_SIZE = 64 * 1024
TARGET_NAMES = {"backend_rust.dll", "frontend_ui.exe"}
HEX_CHARS = set("0123456789abcdef")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(READ_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def resolve_base_dir(explicit_dir: Path | None) -> Path:
    if explicit_dir is not None:
        return explicit_dir.resolve()
    if DEFAULT_DIST_DIR.is_dir():
        return DEFAULT_DIST_DIR.resolve()
    return ROOT_DIR.resolve()


def collect_target_files(base_dir: Path, include_all: bool, output_path: Path) -> list[Path]:
    resolved_output = output_path.resolve()
    files: list[Path] = []

    if base_dir == ROOT_DIR.resolve() and not include_all:
        if BACKEND_DLL.is_file():
            files.append(BACKEND_DLL.resolve())
        if FRONTEND_RELEASE_DIR.is_dir():
            exe_candidates = sorted(
                FRONTEND_RELEASE_DIR.rglob("frontend_ui.exe"),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
            if exe_candidates:
                files.append(exe_candidates[0].resolve())
        return files

    if include_all:
        for item in sorted(base_dir.rglob("*")):
            if item.is_file() and item.resolve() != resolved_output:
                files.append(item.resolve())
        return files

    for item in sorted(base_dir.rglob("*")):
        if (
            item.is_file()
            and item.name.lower() in TARGET_NAMES
            and item.resolve() != resolved_output
        ):
            files.append(item.resolve())
    return files


def generate(base_dir: Path, output_path: Path, include_all: bool) -> int:
    if not base_dir.is_dir():
        print(f"[GAGAL] Direktori tidak ditemukan: {base_dir}")
        return 1

    if include_all and base_dir == ROOT_DIR.resolve():
        print("[GAGAL] Opsi --all tidak diizinkan pada root proyek. Gunakan --dir dist.")
        return 1

    targets = collect_target_files(base_dir, include_all, output_path)
    if not targets:
        print(f"[GAGAL] Tidak ada artefak rilis ditemukan di {base_dir}")
        print("Jalankan tools/build_release.py terlebih dahulu.")
        return 1

    lines: list[str] = []
    for target in targets:
        file_hash = sha256_file(target)
        rel_path = target.relative_to(base_dir).as_posix()
        lines.append(f"{file_hash}  {rel_path}")
        print(f"[OK] {file_hash}  {rel_path}")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[SELESAI] File checksum ditulis ke: {output_path}")
    return 0


def verify(base_dir: Path, checksum_path: Path) -> int:
    if not checksum_path.is_file():
        print(f"[GAGAL] File checksum tidak ditemukan: {checksum_path}")
        return 1

    raw_lines = checksum_path.read_text(encoding="utf-8").splitlines()
    checked = 0
    failed = 0

    for line_no, raw_line in enumerate(raw_lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        parts = line.split("  ", maxsplit=1)
        expected_hash = parts[0].lower()
        if len(parts) != 2 or len(expected_hash) != 64 or not set(expected_hash).issubset(HEX_CHARS):
            print(f"[GAGAL] Format baris {line_no} tidak valid: {raw_line}")
            failed += 1
            continue

        rel_path = parts[1].strip()
        target_path = (base_dir / rel_path).resolve()

        try:
            target_path.relative_to(base_dir)
        except ValueError:
            print(f"[GAGAL] Path baris {line_no} berada di luar direktori dasar: {rel_path}")
            failed += 1
            continue

        if not target_path.is_file():
            print(f"[HILANG] {rel_path}")
            failed += 1
            continue

        actual_hash = sha256_file(target_path)
        checked += 1
        if actual_hash == expected_hash:
            print(f"[COCOK] {rel_path}")
        else:
            print(f"[TIDAK COCOK] {rel_path}")
            print(f"  Diharapkan: {expected_hash}")
            print(f"  Aktual    : {actual_hash}")
            failed += 1

    if checked == 0 and failed == 0:
        print("[PERINGATAN] File checksum tidak berisi entri untuk diperiksa.")
        return 1

    print(f"[RINGKASAN] {checked} file diperiksa, {failed} bermasalah.")
    return 0 if failed == 0 else 1


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Membuat dan memverifikasi hash SHA-256 artefak rilis."
    )
    parser.add_argument(
        "--dir",
        type=Path,
        default=None,
        help="Direktori artefak rilis. Bawaan: dist/ jika ada, atau root proyek.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Lokasi file checksum. Bawaan: SHA256SUMS.txt di dalam direktori dasar.",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Sertakan seluruh file di dalam direktori rilis seperti dist/.",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verifikasi integritas file menggunakan file checksum yang sudah ada.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    base_dir = resolve_base_dir(args.dir)
    output_path = (
        args.output.resolve() if args.output is not None else (base_dir / DEFAULT_CHECKSUM_NAME)
    )

    if args.verify:
        return verify(base_dir, output_path)
    return generate(base_dir, output_path, args.all)


if __name__ == "__main__":
    raise SystemExit(main())