"""CI diagnostic: which report size crashes the renderer. Not part of the product."""
import os
import subprocess
import sys
import time

CHILD = r'''
import sqlite3, sys, time
import _support
import config, report_data, report_pdf
from _support import make_logs_db, reset_db_module
n_if, n_rec = int(sys.argv[1]), int(sys.argv[2])
path = make_logs_db()
config.DB_PATH = path
reset_db_module()
now = time.time()
conn = sqlite3.connect(path)
conn.executemany(
    "INSERT INTO logs (timestamp, src_ip, dst_ip, proto, rate, entropy, classification) VALUES (?,?,?,?,?,?,?)",
    [(now - (i % 3000), f"198.51.{(i % 5000) // 250}.{(i % 5000) % 250 + 1}", "192.0.2.3", "TCP",
      float(i % 900), 0.5, ("Normal", "Blocked", "Rate Limited", "Flash Crowd")[i % 4]) for i in range(n_rec)])
conn.executemany(
    "INSERT INTO interface_samples (timestamp, name, direction, rate, packets, loss) VALUES (?,?,?,?,?,?)",
    [(now - t * 10, f"enp{i}s0", "ingress" if i < n_if // 2 else "egress", 100.0, t * 5, None)
     for t in range(300) for i in range(n_if)])
conn.commit()
conn.close()
ctx = report_data.build_context(1.0)
doc = report_pdf.render_document(ctx)
pdf = doc.write_pdf()
print("ok pages", len(doc.pages), "bytes", len(pdf))
'''

cases = [(0, 0), (2, 0), (12, 0), (0, 300), (0, 3000), (0, 30000), (2, 3000), (6, 3000), (12, 3000), (12, 30000)]
for n_if, n_rec in cases:
    started = time.time()
    try:
        r = subprocess.run([sys.executable, "-X", "faulthandler", "-c", CHILD, str(n_if), str(n_rec)],
                           capture_output=True, text=True, env=dict(os.environ), timeout=90)
        tail = (r.stdout.strip().splitlines() or [""])[-1]
        code = r.returncode
    except subprocess.TimeoutExpired:
        tail, code = "TIMEOUT after 90s", -1
    print(f"interfaces={n_if:>2} records={n_rec:>6} exit={code:>4} {time.time() - started:5.1f}s {tail}", flush=True)
