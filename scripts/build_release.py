# Copyright (c) 2026 Viorel Badescu, (619) 717-3973, viorelbadescu@icloud.com. Created 2026-10-11. All rights reserved.
#!/usr/bin/env python3
"""Build local release downloads from tracked files. Does not upload or publish anything."""
from __future__ import annotations
import argparse, hashlib, os, platform, shutil, subprocess, sys, tarfile, tempfile, zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(args, **kwargs):
    print("+", " ".join(str(a) for a in args), flush=True)
    subprocess.run([str(a) for a in args], check=True, **kwargs)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", default=str(ROOT.parent / "optimal-signature-release"))
    p.add_argument("--standalone", action="store_true", help="also build a PyInstaller executable for this platform")
    p.add_argument("--cpp", action="store_true", help="also archive the C++ executable from build/optsig-cli")
    p.add_argument("--offline", action="store_true", help="also create an offline dependency bundle for this platform")
    a = p.parse_args()
    out = Path(a.output).resolve()
    out.mkdir(parents=True, exist_ok=True)

    sys.path.insert(0, str(ROOT / "python"))
    from optimal_signature import __version__ as version

    dirty = subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT, text=True)
    if dirty.strip():
        p.error("commit tracked changes before building a release")
    tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode().split("\0")
    tracked = [f for f in tracked if f]
    name = f"optimal-signature-{version}"
    artifacts = []

    with tempfile.TemporaryDirectory(prefix="optimal-signature-build-") as tmp:
        tmp = Path(tmp)
        src = tmp / name
        for f in tracked:
            source = ROOT / f
            if source.is_symlink():
                raise RuntimeError(f"unexpected symbolic link: {f}")
            dest = src / f
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, dest)

        # Include ownership documents inside installed Python packages.
        pkg = src / "python" / "optimal_signature"
        shutil.copy2(src / "LICENSE", pkg / "LICENSE.txt")
        shutil.copy2(src / "README.md", pkg / "README.md")

        archive = out / f"{name}-source.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            for f in tracked:
                z.write(src / f, f"{name}/{f}")
        artifacts.append(archive)

        archive = out / f"{name}-source.tar.gz"
        with tarfile.open(archive, "w:gz") as t:
            for f in tracked:
                t.add(src / f, arcname=f"{name}/{f}", recursive=False)
        artifacts.append(archive)

        packages = tmp / "packages"
        run([sys.executable, "-m", "build", "--no-isolation", "--outdir", packages, src / "python"])
        for f in sorted(packages.iterdir()):
            shutil.copy2(f, out / f.name)
            artifacts.append(out / f.name)
        wheel = next(packages.glob("*.whl"))

        target = f"{platform.system().lower()}-{platform.machine().lower()}"
        if a.standalone:
            entry = tmp / "entry.py"
            entry.write_text("import sys\nfrom optimal_signature.cli import main\n"
                             "if __name__ == '__main__':\n    sys.exit(main())\n", encoding="utf-8")
            exe = f"{name}-{target}"
            binary = tmp / "binary"
            run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onefile",
                 "--name", exe, "--paths", src / "python",
                 "--add-data", f"{pkg / 'webui.html'}{os.pathsep}optimal_signature",
                 "--copy-metadata", "cryptography",
                 "--exclude-module", "mediapipe", "--exclude-module", "cv2",
                 "--exclude-module", "numpy", "--exclude-module", "matplotlib",
                 "--distpath", binary, "--workpath", tmp / "pyinstaller", "--specpath", tmp,
                 entry])
            if os.name == "nt":
                exe += ".exe"
            shutil.copy2(binary / exe, out / exe)
            artifacts.append(out / exe)

        if a.cpp:
            binary = ROOT / "build" / "optsig-cli"
            if not binary.is_file():
                p.error("build the C++ executable in build/ first")
            archive = out / f"{name}-cpp-{target}.tar.gz"
            with tarfile.open(archive, "w:gz") as t:
                t.add(binary, arcname=f"{name}-cpp-{target}/optsig-cli")
                for f in ("README.md", "LICENSE", "NOTICE", "COPYRIGHT"):
                    t.add(src / f, arcname=f"{name}-cpp-{target}/{f}")
            artifacts.append(archive)

        if a.offline:
            deps = tmp / "offline"
            deps.mkdir()
            uv = shutil.which("uv")
            if import_pip():
                run([sys.executable, "-m", "pip", "download", "--only-binary=:all:",
                     "--dest", deps, wheel])
            elif uv:
                raise RuntimeError("offline bundle requires pip in the build environment")
            else:
                raise RuntimeError("offline bundle requires pip in the build environment")
            if not list(deps.glob("optimal_signature-*.whl")):
                shutil.copy2(wheel, deps / wheel.name)
            for f in ("README.md", "LICENSE", "NOTICE"):
                shutil.copy2(src / f, deps / f)
            archive = out / f"{name}-offline-{target}.zip"
            with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
                for f in sorted(deps.iterdir()):
                    z.write(f, f"{name}-offline-{target}/{f.name}")
            artifacts.append(archive)

    sums = "".join(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}\n"
                   for f in sorted(artifacts))
    (out / "SHA256SUMS").write_text(sums, encoding="ascii")
    print(f"Built {len(artifacts)} artifacts in {out}")


def import_pip():
    import importlib.util
    return importlib.util.find_spec("pip") is not None


if __name__ == "__main__":
    main()
