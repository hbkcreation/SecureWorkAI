"""Package the D66 desktop without touching any D60 artifact."""
from pathlib import Path
from datetime import datetime,timezone
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
import zipfile
from scripts.build_desktop import ROOT, OUT, EXAMPLES, gather, check, smoke
from scripts.build_windows import compile_cs, copy


def digest(file):
    with file.open("rb") as stream:
        return hashlib.file_digest(stream,"sha256").hexdigest()


def pack(stage,name):
    target=OUT/name
    assert not target.exists()
    items={}
    for path in sorted(stage.rglob("*")):
        if not path.is_file():
            continue
        key=path.relative_to(stage).as_posix()
        if key=="RELEASE_MANIFEST.json":
            continue
        assert path.resolve()==path and not set(path.parts)&{".git","__pycache__",".venv",".pytest_cache"}
        assert path.suffix.lower() not in (".log",".db",".sqlite",".sqlite3",".joblib",".csv",".pkl",".pyc",".key")
        if not key.startswith("runtime/"):
            if path.suffix not in (".exe",".png") and path.stat().st_size:
                check(key,path.read_bytes())
        items[key]=dict(bytes=path.stat().st_size,sha256=digest(path))
    manifest=dict(version="1.0.66",schema=5,built=datetime.now(timezone.utc).isoformat(),
                  platform=platform.platform(),python=platform.python_version(),architecture=platform.machine(),
                  assets="No trained models or datasets. Refer to ML_DATASET_DOCUMENTATION.md.",
                  dependencies=(ROOT/"requirements.txt").read_text().splitlines(),
                  tests="D65 Windows 317 run, 316 passed, one privilege skip. No ResourceWarning.",
                  constraints="Unsigned evaluation. Live ML and selected-storage export disabled. No OS hardware blocking.",
                  inventory=items)
    (stage/"RELEASE_MANIFEST.json").write_text(json.dumps(manifest,indent=2),encoding="utf-8")
    with tempfile.TemporaryDirectory(dir=OUT) as build:
        zip_path=Path(build)/name
        with zipfile.ZipFile(zip_path,"x",zipfile.ZIP_DEFLATED,compresslevel=5) as z:
            for key in [*items,"RELEASE_MANIFEST.json"]:
                z.write(stage/key,key)
        with tempfile.TemporaryDirectory(prefix="sw-smoke-") as install:
            with zipfile.ZipFile(zip_path) as z:
                assert z.testzip() is None and len(z.namelist())==len(items)+1
                z.extractall(install)
            assert all(digest(Path(install)/k)==v["sha256"] for k,v in items.items())
            if name.endswith("Windows.zip"):
                subprocess.run([str(Path(install)/"SecureWork_AI.exe"),"--verify"],cwd=install,check=True,timeout=240)
            else:
                smoke(install)
        zip_path.rename(target)
    print(name,len(items)+1,target.stat().st_size,digest(target),flush=True)


def windows():
    stage=OUT/"windows-stage"
    for k,v in EXAMPLES.items():
        path=stage/"config"/(k+".example.json")
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(v,indent=2))
    for name in ("WINDOWS_INSTALL","ML_MODEL_INVENTORY","ML_DATASET_DOCUMENTATION",
                 "DATABASE_BACKUP_RECOVERY","PRODUCTION_MIGRATION_GUIDE","DBMS_GUI_USER_GUIDE",
                 "DBMS_ADMINISTRATOR_GUIDE","DATA_RETENTION","AUTOMATIC_BACKUP","SECURITY_LIMITATIONS"):
        copy(ROOT/"docs"/(name+".md"),stage/"docs"/(name+".md"))
    copy(ROOT/"docs/WINDOWS_INSTALL.md",stage/"README.md")
    pack(stage,"SecureWork_AI_Windows.zip")


def installer():
    target=OUT/"SecureWork_AI_Setup.exe"
    assert not target.exists()
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        candidate=Path(tmp)/target.name
        compile_cs("Setup.cs",candidate,["/r:System.IO.Compression.dll","/r:Microsoft.CSharp.dll",
                    "/resource:"+str(OUT/"SecureWork_AI_Windows.zip")+",payload"])
        subprocess.run([str(candidate),"--verify"],check=True,timeout=300)
        candidate.rename(target)
    print(target.name,target.stat().st_size,digest(target))


def source():
    stage=Path(tempfile.mkdtemp(dir=OUT,prefix="source-stage-"))
    for name,data in gather().items():
        dest=stage/name
        dest.parent.mkdir(exist_ok=True,parents=True)
        dest.write_bytes(data)
    for name in ("D61_GUI_VERIFICATION_REPORT D62_ML_INTEGRATION_REPORT ML_EVALUATION_REPORT "
            "ML_MODEL_INVENTORY ML_DATASET_DOCUMENTATION D63_LIVE_IDS_REPORT IDS_FEATURE_COMPATIBILITY_MATRIX "
            "LIVE_IDS_VALIDATION_REPORT D64_BYOD_SECURITY_REPORT WORKSPACE_SECURITY_ARCHITECTURE "
            "WINDOWS_DEVICE_CONTROL_LIMITATIONS D65_FINAL_INTEGRATION_REPORT FINAL_APPLICATION_SECURITY_REPORT "
            "FINAL_APPLICATION_TEST_REPORT FINAL_APPLICATION_PERFORMANCE_REPORT D66_WINDOWS_PACKAGING_REPORT "
            "WINDOWS_INSTALL ML_EXPERIMENTS UNSW_NB15_FEATURE_MAPPING").split():
        copy(ROOT/"docs"/(name+".md"),stage/"docs"/(name+".md"))
    copy(ROOT/"docs/ml_evaluation.json",stage/"docs/ml_evaluation.json")
    for name in ("__init__.py","Launcher.cs","Setup.cs","desktop_launcher.py","build_windows.py",
                 "package_application.py","build_desktop.py","evaluation_charts.py"):
        copy(ROOT/"scripts"/name,stage/"scripts"/name)
    for f in (ROOT/"academic_deliverables/graphs").glob("*.png"):
        copy(f,stage/"academic_deliverables/graphs"/f.name)
    pack(stage,"SecureWork_AI_Final_Source.zip")


if __name__=="__main__":
    if not __debug__:
        raise SystemExit("Require assertions")
    {"windows":windows,"installer":installer,"source":source}[sys.argv[1]]()
