import json
import threading
from datetime import datetime, timezone
from pathlib import Path

ROOT   = Path(__file__).resolve().parents[2]
DB_DIR = ROOT / "database"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class JsonlWriter:

    def __init__(self, module: str):
        self.module = module
        self.dir    = DB_DIR / module
        self.run_id = None
        self.path   = None
        self._lock  = threading.Lock()

    def start_run(self, tag: str = "run") -> str:
        self.run_id = datetime.now().strftime("%Y%m%dT%H%M%S")
        self.path   = self.dir / f"{tag}_{self.run_id}.jsonl"
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
        except Exception as e:
            print(f"[!] dataset setup error ({self.module}): {e}")
        return self.run_id

    def write(self, record: dict):
        if self.path is None:
            self.start_run()
        row = {"module": self.module, "run_id": self.run_id, "ts": utc_now()}
        row.update(record)
        try:
            line = json.dumps(row, ensure_ascii=False)
            with self._lock:
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
        except Exception as e:
            print(f"[!] dataset write error ({self.module}): {e}")

    def write_many(self, records):
        for r in records:
            self.write(r)
