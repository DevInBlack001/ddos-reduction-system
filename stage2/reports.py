"""
reports.py: CSV and PDF incident report export routes.
"""

import time
import csv
import logging
from io import StringIO

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import StreamingResponse

import config
import db
import report_data
import report_pdf

router = APIRouter()

CSV_BATCH_ROWS = 1000


@router.get("/api/logs/export/csv")
def export_csv():
    try:
        def fetch_batch(before_id, size):
            # One short connection per batch: the response is iterated from
            # worker threads, and a SQLite connection cannot move between them.
            conn = db.connect()
            try:
                return conn.cursor().execute(
                    "SELECT id, timestamp, src_ip, dst_ip, proto, rate, entropy, classification "
                    "FROM logs WHERE id < ? ORDER BY id DESC LIMIT ?",
                    (before_id, size),
                ).fetchall()
            finally:
                conn.close()

        def _csv_safe(value):
            if isinstance(value, str) and value and value[0] in ("=", "+", "-", "@", "\t", "\r"):
                return "'" + value
            return value

        def iter_csv():
            buf = StringIO()
            writer = csv.writer(buf)
            writer.writerow(["Timestamp (UTC)", "Source IP", "Destination IP", "Protocol",
                              "Packet Rate (PPS)", "Shannon Entropy (bits)", "Classification"])
            yield buf.getvalue()
            remaining = config.CSV_EXPORT_MAX_ROWS
            before_id = 2 ** 62
            while remaining > 0:
                rows = fetch_batch(before_id, min(CSV_BATCH_ROWS, remaining))
                if not rows:
                    break
                for r in rows:
                    buf.seek(0)
                    buf.truncate(0)
                    date_str = time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(r[1]))
                    writer.writerow([
                        date_str,
                        _csv_safe(r[2]),
                        _csv_safe(r[3] or ""),
                        _csv_safe(r[4] or ""),
                        f"{r[5]:.2f}" if r[5] is not None else "",
                        f"{r[6]:.4f}" if r[6] is not None else "",
                        r[7],
                    ])
                    yield buf.getvalue()
                remaining -= len(rows)
                before_id = rows[-1][0]

        return StreamingResponse(
            iter_csv(),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=flod_system_logs.csv"}
        )
    except Exception as e:
        logging.error(f"[-] CSV export failed: {e}")
        raise HTTPException(status_code=500, detail="Internal error.")


@router.get("/api/logs/export/pdf")
def export_pdf(hours: float = Query(6.0, ge=(1 / 60), le=168.0)):
    """Renders the incident report entirely from server-side state: the
    logs table, the metrics history, and live enforcement lists. Nothing
    is accepted from the client, so there is no upload to size-cap or
    temp file to clean up."""
    try:
        ctx = report_data.build_context(hours)
        pdf_bytes = report_pdf.render_pdf(ctx)
    except Exception as e:
        logging.error(f"[-] Failed to generate PDF report: {e}")
        raise HTTPException(status_code=500, detail="PDF build error. See the server log.")

    filename = f"flod_system_report_{time.strftime('%Y-%m-%d')}.pdf"
    return StreamingResponse(
        iter([pdf_bytes]),
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )
