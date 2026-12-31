import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from labctl.app import create_app
from labctl.results import column_summary, compare, read_csv

H = {"X-Labctl-Token": "t"}


def write(tmp_path: Path, text: str, name="d.csv") -> Path:
    p = tmp_path / name
    p.write_text(text)
    return p


def test_read_csv_skips_malformed_rows_and_counts_them(tmp_path):
    view = read_csv(write(tmp_path, "a,b\n1,2\n3\n4,5,6\n7,8\n\n"))
    assert view.columns == ["a", "b"]
    assert view.rows == [["1", "2"], ["7", "8"]]
    assert view.skipped_rows == 2


def test_read_csv_clips_a_long_field(tmp_path):
    view = read_csv(write(tmp_path, f"a,b\n{'x' * 50_000},2\n"), max_field=200)
    assert len(view.rows[0][0]) <= 203 and view.rows[0][1] == "2"


def test_read_csv_counts_a_field_beyond_the_csv_limit_as_skipped_without_crashing(tmp_path):
    big = "y" * 400_000
    view = read_csv(write(tmp_path, f"a,b\n1,2\n{big},3\n4,5\n"))
    assert view.skipped_rows >= 1 and ["1", "2"] in view.rows


def test_read_csv_stops_at_the_byte_cap_and_marks_truncated(tmp_path):
    rows = "\n".join(f"{i},{i}" for i in range(50_000))
    view = read_csv(write(tmp_path, "a,b\n" + rows + "\n"), max_bytes=10_000, max_rows=10**9)
    assert view.truncated and 0 < len(view.rows) < 50_000
    assert all(len(r) == 2 for r in view.rows)


def test_read_csv_stops_at_the_row_cap_and_marks_truncated(tmp_path):
    view = read_csv(write(tmp_path, "a\n" + "\n".join("1" for _ in range(30)) + "\n"), max_rows=10)
    assert len(view.rows) == 10 and view.truncated


def test_read_csv_clips_a_thousand_columns(tmp_path):
    header = ",".join(f"c{i}" for i in range(1000))
    row = ",".join("1" for _ in range(1000))
    view = read_csv(write(tmp_path, f"{header}\n{row}\n"))
    assert len(view.columns) == 200 and len(view.rows[0]) == 200 and view.clipped_columns == 800


def test_read_csv_refuses_a_symlink(tmp_path):
    real = write(tmp_path, "a\n1\n", "real.csv")
    link = tmp_path / "link.csv"
    link.symlink_to(real)
    with pytest.raises(OSError):
        read_csv(link)


def test_column_summary_reports_numeric_columns_only(tmp_path):
    view = read_csv(write(tmp_path, "n,s\n1,a\n3,b\n5,c\n"))
    stats = column_summary(view)
    assert set(stats) == {"n"} and stats["n"].min == 1 and stats["n"].max == 5 and stats["n"].mean == 3


def test_compare_reports_the_mean_difference_per_shared_column(tmp_path):
    a = read_csv(write(tmp_path, "n,only_a\n1,1\n3,1\n", "a.csv"))
    b = read_csv(write(tmp_path, "n,only_b\n5,1\n7,1\n", "b.csv"))
    deltas = compare(a, b)
    assert [d.column for d in deltas] == ["n"] and deltas[0].delta == 4 and deltas[0].pct == 200.0


def make_client(tmp_path) -> tuple[TestClient, Path]:
    runs = tmp_path / "runs"
    for rid, vals in (("20261219-100000-alpha", "1,3"), ("20261219-110000-beta", "5,7")):
        d = runs / rid
        (d / "outputs").mkdir(parents=True)
        (d / "log.txt").write_text("hello\n")
        (d / "result.json").write_text(json.dumps({"id": rid, "status": "done", "started": 1}))
        a, b = vals.split(",")
        (d / "outputs" / "out.csv").write_text(f"n\n{a}\n{b}\n")
    app = create_app(token="t", repo_root=tmp_path, runs_dir=runs)
    return TestClient(app), runs


def test_run_files_route_lists_the_logs_and_outputs(tmp_path):
    c, _ = make_client(tmp_path)
    names = [f["name"] for f in c.get("/api/runs/20261219-100000-alpha/files", headers=H).json()["files"]]
    assert "log.txt" in names and "outputs/out.csv" in names


def test_file_route_returns_a_csv_view_with_a_summary(tmp_path):
    c, _ = make_client(tmp_path)
    body = c.get("/api/runs/20261219-100000-alpha/files/outputs/out.csv", headers=H).json()
    assert body["kind"] == "csv" and body["view"]["rows"] == [["1"], ["3"]] and body["summary"]["n"]["mean"] == 2


def test_file_route_returns_text_for_other_files(tmp_path):
    c, _ = make_client(tmp_path)
    body = c.get("/api/runs/20261219-100000-alpha/files/log.txt", headers=H).json()
    assert body["kind"] == "text" and body["text"] == "hello\n"


def test_file_route_rejects_dot_dot_and_symlinks(tmp_path):
    c, runs = make_client(tmp_path)
    secret = tmp_path / "secret.txt"
    secret.write_text("s")
    (runs / "20261219-100000-alpha" / "link.txt").symlink_to(secret)
    base = "/api/runs/20261219-100000-alpha/files/"
    assert c.get(base + "..%2F..%2Fsecret.txt", headers=H).status_code in (400, 404)
    assert c.get(base + "link.txt", headers=H).status_code in (400, 404)
    assert c.get("/api/runs/..%2F/files/x", headers=H).status_code in (400, 404)


def test_unknown_run_returns_404(tmp_path):
    c, _ = make_client(tmp_path)
    assert c.get("/api/runs/20261219-999999-nope/files", headers=H).status_code == 404


def test_compare_route_reports_deltas_between_two_runs(tmp_path):
    c, _ = make_client(tmp_path)
    r = c.get(
        "/api/compare?a=20261219-100000-alpha&b=20261219-110000-beta&file=outputs/out.csv", headers=H
    )
    assert r.json()["deltas"][0]["delta"] == 4


def test_results_routes_require_the_token(tmp_path):
    c, _ = make_client(tmp_path)
    assert c.get("/api/runs/20261219-100000-alpha/files").status_code == 401


def add_report(runs: Path, rid="20261219-100000-alpha") -> bytes:
    pdf = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n"
    (runs / rid / "outputs" / "benchmark_report.pdf").write_bytes(pdf)
    return pdf


def test_run_files_route_lists_the_benchmark_report_pdf(tmp_path):
    c, runs = make_client(tmp_path)
    add_report(runs)
    files = c.get("/api/runs/20261219-100000-alpha/files", headers=H).json()["files"]
    assert "outputs/benchmark_report.pdf" in [f["name"] for f in files]


def test_download_route_serves_the_pdf_with_its_content_type_and_a_download_name(tmp_path):
    c, runs = make_client(tmp_path)
    pdf = add_report(runs)
    r = c.get("/api/runs/20261219-100000-alpha/download/outputs/benchmark_report.pdf", headers=H)
    assert r.status_code == 200 and r.content == pdf
    assert r.headers["content-type"] == "application/pdf"
    assert r.headers["content-disposition"] == 'attachment; filename="benchmark_report.pdf"'
    assert r.headers["x-content-type-options"] == "nosniff"


def test_download_route_requires_the_token(tmp_path):
    c, runs = make_client(tmp_path)
    add_report(runs)
    assert c.get("/api/runs/20261219-100000-alpha/download/outputs/benchmark_report.pdf").status_code == 401


def test_download_route_refuses_symlinks_dot_dot_and_unknown_files(tmp_path):
    c, runs = make_client(tmp_path)
    secret = tmp_path / "secret.pdf"
    secret.write_bytes(b"%PDF-secret")
    (runs / "20261219-100000-alpha" / "link.pdf").symlink_to(secret)
    base = "/api/runs/20261219-100000-alpha/download/"
    assert c.get(base + "link.pdf", headers=H).status_code in (400, 404)
    assert c.get(base + "..%2F..%2Fsecret.pdf", headers=H).status_code in (400, 404)
    assert c.get(base + "missing.pdf", headers=H).status_code == 404


def test_download_route_refuses_a_file_over_the_size_cap(tmp_path, monkeypatch):
    import labctl.routes_results as rr

    monkeypatch.setattr(rr, "DOWNLOAD_CAP", 10)
    c, runs = make_client(tmp_path)
    add_report(runs)
    r = c.get("/api/runs/20261219-100000-alpha/download/outputs/benchmark_report.pdf", headers=H)
    assert r.status_code == 413


def test_file_route_reports_a_pdf_as_binary_without_decoding_it(tmp_path):
    c, runs = make_client(tmp_path)
    pdf = add_report(runs)
    body = c.get("/api/runs/20261219-100000-alpha/files/outputs/benchmark_report.pdf", headers=H).json()
    assert body == {"kind": "binary", "size": len(pdf)}


def test_results_page_script_offers_a_report_pdf_button():
    js = (Path(__file__).resolve().parents[1] / "static" / "app.js").read_text()
    assert "Report (PDF)" in js and "/download/" in js
