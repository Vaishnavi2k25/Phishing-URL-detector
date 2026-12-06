"""CyberShield: Flask backend and web server."""
import csv
import io
import os
import time
from collections import defaultdict, deque

from flask import Flask, Response, jsonify, render_template, request

import database
import ml_model
import network_checks
import reports
from detector import analyze
from train import MODEL_PATH

RATE_LIMIT = 30  # scans per minute per client
BATCH_ROWS = 100


def create_app(db_path=None, model_path=MODEL_PATH):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 256 * 1024
    db = db_path or os.path.join(app.root_path, "instance", "scans.db")
    database.init_db(db)
    hits = defaultdict(deque)
    model = ml_model.load_model(model_path)

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/")
    def home():
        return render_template("index.html")

    def limited(kind, maximum):
        """True when this client made too many requests of one kind in the last minute."""
        now = time.time()
        bucket = hits[(kind, request.remote_addr)]
        while bucket and now - bucket[0] > 60:
            bucket.popleft()
        if len(bucket) >= maximum:
            return True
        bucket.append(now)
        return False

    def body_text(key):
        data = request.get_json(silent=True)
        value = data.get(key) if isinstance(data, dict) else None
        return value if isinstance(value, str) else None

    def scan_and_save(url):
        result = analyze(url)
        result["ml"] = ml_model.predict(model, result["url"])
        result["id"] = database.save_scan(db, result)
        return result

    @app.post("/api/scan")
    def scan():
        if limited("scan", RATE_LIMIT):
            return jsonify(error="Too many scans. Please wait a minute."), 429
        url = body_text("url")
        if url is None:
            return jsonify(error='Send JSON like {"url": "example.com"}.'), 400
        try:
            return jsonify(scan_and_save(url))
        except ValueError as exc:
            return jsonify(error=str(exc)), 400

    @app.post("/api/batch")
    def batch():
        if limited("batch", 3):
            return jsonify(error="Too many batch scans. Please wait a minute."), 429
        text = body_text("csv")
        if text is None:
            return jsonify(error="Choose a CSV file."), 400
        try:
            rows = [r for r in csv.reader(io.StringIO(text.lstrip("\ufeff"))) if any(r)]
        except csv.Error:
            return jsonify(error="That CSV file could not be read."), 400
        column = 0
        header = [c.strip().lower() for c in rows[0]] if rows else []
        if "url" in header:
            column, rows = header.index("url"), rows[1:]
        if not rows:
            return jsonify(error="The file has no URLs."), 400
        if len(rows) > BATCH_ROWS:
            return jsonify(error=f"Use at most {BATCH_ROWS} URLs per file."), 400
        results = []
        for row in rows:
            url = row[column].strip() if column < len(row) else ""
            try:
                r = scan_and_save(url)
                results.append({"url": url, "score": r["score"], "level": r["level"],
                                "verdict": r["verdict"]})
            except ValueError as exc:
                results.append({"url": url[:200], "error": str(exc)})
        return jsonify(results)

    @app.post("/api/check")
    def check():
        if limited("check", 10):
            return jsonify(error="Too many network checks. Please wait a minute."), 429
        url = body_text("url")
        try:
            result = analyze(url or "")
            if not result["host"]:
                raise ValueError("This link has no website to check.")
            return jsonify(network_checks.run_checks(result["host"], result["domain"]))
        except ValueError as exc:
            return jsonify(error=str(exc)), 400

    @app.get("/api/history")
    def history():
        limit = request.args.get("limit", 10, type=int)
        return jsonify(database.recent_scans(
            db, max(1, min(limit, 100)), request.args.get("q", "")[:200],
            request.args.get("level", "")))

    @app.delete("/api/history")
    def clear_history():
        database.clear_scans(db)
        return "", 204

    @app.delete("/api/history/<int:scan_id>")
    def delete_one(scan_id):
        if not database.delete_scan(db, scan_id):
            return jsonify(error="Record not found."), 404
        return "", 204

    @app.get("/api/stats")
    def stats():
        return jsonify(database.stats(db))

    @app.get("/api/analytics")
    def analytics():
        days = 30 if request.args.get("days") == "30" else 7
        return jsonify(database.analytics(db, days))

    @app.get("/api/report/<int:scan_id>.pdf")
    def report(scan_id):
        scan = database.get_scan(db, scan_id)
        if not scan:
            return jsonify(error="Record not found."), 404
        return Response(reports.build_pdf(scan), mimetype="application/pdf", headers={
            "Content-Disposition": f"attachment; filename=cybershield-report-{scan_id}.pdf"})

    @app.get("/api/export.csv")
    def export():
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(["time_utc", "url", "score", "level", "indicators"])
        for s in database.recent_scans(db, 10000):
            cells = [s["created_at"], s["url"], s["score"], s["verdict"], "; ".join(s["findings"])]
            # Stop spreadsheet programs from running a cell as a formula.
            writer.writerow([f"'{c}" if str(c)[:1] in ("=", "+", "-", "@") else c for c in cells])
        return Response(out.getvalue(), mimetype="text/csv", headers={
            "Content-Disposition": "attachment; filename=cybershield-history.csv"})

    @app.errorhandler(413)
    def too_large(_):
        return jsonify(error="Request is too large."), 413

    return app

app = create_app(db_path="/tmp/scans.db")
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
