#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
python3 - <<'PY' | node --input-type=module --check
from pathlib import Path

html = Path("index.html").read_text(encoding="utf-8")
marker = '<script type="module">'
if html.count(marker) != 1:
    raise SystemExit("Expected one module script")
module, end, _ = html.split(marker, 1)[1].partition("</script>")
if not end or not module.strip():
    raise SystemExit("Missing module or closing tag")
print(module)
PY
