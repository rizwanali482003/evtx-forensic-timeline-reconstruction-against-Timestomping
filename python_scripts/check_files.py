import hashlib
from pathlib import Path

try:
    import Evtx.Evtx as evtx
    HAS_EVTX = True
except ImportError:
    HAS_EVTX = False

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def main():
    base_dir = Path(__file__).resolve().parent
    data_dir = base_dir / "Forensic_Timeline_SLRdata"
    print(f"Data folder: {data_dir}")
    print(f"python-evtx installed: {HAS_EVTX}\n")
    evtx_files = sorted(data_dir.glob("*.evtx"))
    print(f"Found {len^(evtx_files^)} .evtx files:")
    for f in evtx_files:
        size_kb = f.stat().st_size / 1024.0
        digest = sha256_file(f)[:16]
        count = "N/A"
        if HAS_EVTX:
            try:
                with evtx.Evtx(str(f)) as log:
                    count = sum(1 for _ in log.records())
            except Exception as exc:
                count = f"ERROR ^({type^(exc^).__name__}: {exc}^)"
        print(f" - {f.name} ^| {size_kb:.1f} KB ^| records={count} ^| sha256={digest}...")

if __name__ == "__main__":
    main()
