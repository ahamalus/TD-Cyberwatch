#!/usr/bin/env bash
# Generates the real fixture files used by the browser E2E flows into /tmp.
set -euo pipefail
python3 - <<'PY'
import pymupdf
from PIL import Image
d = pymupdf.open()
for i in range(3):
    p = d.new_page(); p.insert_text((72, 72), f'Browser test page {i+1} john@example.com', fontsize=14)
d.save('/tmp/e2e.pdf')
Image.new('RGB', (400, 300), (30, 90, 200)).save('/tmp/e2e.jpg')
PY
exiftool -q -overwrite_original -Make=Canon -Artist=Tester -GPSLatitude=6.45 -GPSLatitudeRef=N -GPSLongitude=3.39 -GPSLongitudeRef=E /tmp/e2e.jpg
