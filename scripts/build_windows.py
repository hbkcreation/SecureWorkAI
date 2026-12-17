"""Build a relocatable, isolated Windows CPython application from the tested installation."""
from pathlib import Path
from importlib.metadata import distribution
import hashlib
import os
import re
import shutil
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
BASE=Path(sys.base_prefix)
SITE=Path(sys.prefix)/"Lib/site-packages"
CSC=Path(os.environ["WINDIR"])/"Microsoft.NET/Framework64/v4.0.30319/csc.exe"


def compile_cs(source,target,extra=()):
    subprocess.run([str(CSC),"/nologo","/optimize+","/platform:x64","/win32icon:"+str(ROOT/"release/securework.ico"),
                    "/out:"+str(target),*extra,str(ROOT/"scripts"/source)],check=True)


def copy(path,dest):
    dest.parent.mkdir(exist_ok=True,parents=True)
    if path.is_symlink() or path.resolve()!=path:
        raise ValueError(path.name)
    shutil.copyfile(path,dest)


def runtime(out):
    target=out/"runtime"
    for name in ("python.exe","python314.dll","python3.dll","vcruntime140.dll","vcruntime140_1.dll","LICENSE.txt"):
        copy(BASE/name,target/name)
    for f in (BASE/"DLLs").iterdir():
        if f.suffix in (".dll",".pyd") and not f.name.startswith(("_test","_ctypes_test","tk","tcl","_tkinter")):
            copy(f,target/"DLLs"/f.name)
    for f in (BASE/"Lib").rglob("*.py"):
        rel=f.relative_to(BASE)
        if not set(rel.parts)&{"site-packages","test","idlelib","tkinter","ensurepip","turtledemo"}:
            copy(f,target/rel)
    (target/"python314._pth").write_text(".\nDLLs\nLib\nLib/site-packages\nimport site\n")
    # Read only files belonging to the distributions named by the tested lock.
    for package in re.findall(r"^([\w.-]+)==", (ROOT/"requirements-win-cp314-x64.lock").read_text(),re.M):
        dist=distribution(package)
        for file in dist.files:
            rel=Path(file)
            if (".." in rel.parts or rel.is_absolute() or not rel.parts
                    or set(rel.parts)&{"tests","__pycache__","benchmarks","examples","test","datasets"}
                    or rel.suffix.lower() in (".pyc",".pyo",".lib",".h",".cpp",".pdb",".whl",".pyi")
                    or rel.name in {"RECORD","direct_url.json","REQUESTED","INSTALLER"}):
                continue
            if rel.parts[0]=="PySide6":
                if len(rel.parts)==2:
                    if (rel.name not in {"QtCore.pyd","QtGui.pyd","QtWidgets.pyd","pyside6.abi3.dll",
                                          "Qt6Core.dll","Qt6Widgets.dll","Qt6Gui.dll","Qt6Network.dll","Qt6OpenGL.dll",
                                          "Qt6Svg.dll","Qt6DBus.dll","__init__.py","_config.py","_git_pyside_version.py"}
                            and not rel.name.startswith(("msvcp","vcruntime","LICENSE"))):
                        continue
                elif rel.parts[1]!="plugins" or rel.parts[2] not in ("platforms","styles","imageformats"):
                    continue
            f=Path(file.locate())
            if not f.is_relative_to(SITE) or not f.is_file():
                raise RuntimeError("Missing dependency "+str(rel))
            copy(f,target/"Lib/site-packages"/rel)


def desktop(out):
    for path in (ROOT/"app").rglob("*.py"):
        copy(path,out/path.relative_to(ROOT))
    for name in ("scripts/__init__.py","scripts/release_smoke.py","requirements.txt",
                 "requirements-win-cp314-x64.lock","INSTALLATION_GUIDE.md","KNOWN_LIMITATIONS.md"):
        copy(ROOT/name,out/name)
    copy(ROOT/"scripts/desktop_launcher.py",out/"desktop.py")
    compile_cs("Launcher.cs",out/"SecureWork_AI.exe")


def icon():
    os.environ["QT_QPA_PLATFORM"]="offscreen"
    sys.path.insert(0,str(ROOT))
    from PySide6.QtWidgets import QApplication
    from PySide6.QtGui import QFontDatabase
    from app.ui.widgets import app_icon
    qt=QApplication.instance() or QApplication([])
    assert app_icon().pixmap(64,64).save(str(ROOT/"release/securework.ico"),"ICO")


if __name__=="__main__":
    out=ROOT/"release/windows-stage"
    out.mkdir()
    icon()
    desktop(out)
    runtime(out)
    print("Runtime staged")
