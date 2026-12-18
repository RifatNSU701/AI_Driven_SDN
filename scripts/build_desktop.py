import os
import shutil
import subprocess
import sys

HIDDEN_IMPORTS = [
    "uvicorn.logging",
    "uvicorn.loops",
    "uvicorn.protocols",
    "uvicorn.protocols.http",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.websockets",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.lifespan",
    "uvicorn.lifespan.on",
    "fastapi.staticfiles",
    "starlette.staticfiles",
    "httpx",
    "httpcore",
    "anyio",
    "anyio._backends",
    "anyio._backends._asyncio",
    "certifi",
    "h11",
    "idna",
    "sniffio",
    "src.api_server",
    "src.database",
    "src.auth",
    "src.ml_engine",
    "src.pcap_ingest",
    "src.observability",
    "src.robustness_suite",
    "sklearn.ensemble",
    "sklearn.neural_network",
    "sklearn.preprocessing",
    "sklearn.tree",
    "jwt",
    "bcrypt",
]


def _collect_recursive_data_flags(source_dir: str, sep: str) -> list[str]:
    """Recursively enumerate every asset inside source_dir so subfolders/files are always bundled."""
    flags: list[str] = []
    for root, _, files in os.walk(source_dir):
        for fname in sorted(files):
            src_file = os.path.join(root, fname)
            rel_dir = os.path.relpath(root, ".")
            flags.append(f"--add-data={src_file}{sep}{rel_dir}")
    return flags


def build_production_packages():
    sep = ";" if sys.platform.startswith("win") else ":"
    platform_tag = (
        "windows_x64"
        if sys.platform.startswith("win")
        else ("macos_universal" if sys.platform == "darwin" else "linux_x64")
    )
    os.makedirs("dist", exist_ok=True)

    web_data_flags = _collect_recursive_data_flags("src/web", sep)
    model_data_flags = _collect_recursive_data_flags("models", sep)
    print(f"[*] Collected {len(web_data_flags)} static web assets and {len(model_data_flags)} model files.")

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--windowed",
        "--name",
        "NEST_CyberSOC",
        "--collect-data=certifi",
        *web_data_flags,
        *model_data_flags,
    ]

    ico_path = os.path.join("assets", "nest_logo.ico")
    if sys.platform.startswith("win") and os.path.exists(ico_path):
        cmd.append(f"--icon={ico_path}")

    for mod in HIDDEN_IMPORTS:
        cmd.extend(["--hidden-import", mod])

    cmd.append("src/desktop_app.py")

    print(f"[*] Building production NEST v4.0 standalone executable for {platform_tag}...")
    subprocess.run(cmd, check=True)

    if sys.platform.startswith("win"):
        exe_src = os.path.join("dist", "NEST_CyberSOC.exe")
        zip_path = shutil.make_archive(
            os.path.join("dist", "NEST_CyberSOC_Windows_x64"),
            "zip",
            "dist",
            "NEST_CyberSOC.exe",
        )
        print(f"[+] Windows Native Executable : {exe_src}")
        print(f"[+] Windows Release Archive   : {zip_path}")
    elif sys.platform == "darwin":
        bin_src = os.path.join("dist", "NEST_CyberSOC")
        dmg_path = os.path.join("dist", "NEST_CyberSOC_macOS.dmg")
        try:
            subprocess.run(
                [
                    "hdiutil",
                    "create",
                    "-volname",
                    "NEST_CyberSOC",
                    "-srcfolder",
                    bin_src,
                    "-ov",
                    "-format",
                    "UDZO",
                    dmg_path,
                ],
                check=True,
            )
            print(f"[+] macOS Disk Image (.dmg)   : {dmg_path}")
        except Exception:
            shutil.make_archive(os.path.join("dist", "NEST_CyberSOC_macOS"), "zip", "dist", "NEST_CyberSOC")
    else:
        bin_src = os.path.join("dist", "NEST_CyberSOC")
        bin_dst = os.path.join("dist", "NEST_CyberSOC_Linux_x64.bin")
        if os.path.exists(bin_src):
            shutil.copy2(bin_src, bin_dst)
            os.chmod(bin_dst, 0o755)
            print(f"[+] Linux Standalone Binary   : {bin_dst}")


if __name__ == "__main__":
    build_production_packages()
