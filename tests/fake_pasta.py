"""Test stand-in for pasta; records the namespace PID and isolation options."""

import json
import os
from pathlib import Path
import sys

Path(os.environ["FAKE_PASTA_RECORD"]).write_text(json.dumps(sys.argv[1:]), encoding="utf-8")
raise SystemExit(int(os.environ.get("FAKE_PASTA_EXIT", "0")))
