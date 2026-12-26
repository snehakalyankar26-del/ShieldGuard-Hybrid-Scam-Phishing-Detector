"""
blueprints/history.py
---------------------
Scan history with search, filtering, pagination, detail JSON, delete, clear,
CSV export (formula-injection safe), and PDF safety report download.
"""

from __future__ import annotations

import csv
import io
import json
import math
from typing import Any

from flask import Blueprint, Response, flash, g, jsonify, redirect, render_template, request, url_for

from db import get_db
from pdf_report import build_scan_pdf
from security import login_required, verify_csrf

history_bp = Blueprint("history", __name__)

PER_PAGE = 15


def _sanitize_csv_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


@history_bp.route("/history")
@login_required
def history():
    db = get_db()
    uid = g.user["id"]

    scan_type_filter = request.args.get("type", "").strip()
    risk_filter = request.args.get("risk", "").strip()
    search_query = request.args.get("q", "").strip()
    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1

    where_sql = " WHERE user_id = ?"
    params: list[Any] = [uid]

    if scan_type_filter in ("Message", "URL", "Email", "QR/UPI", "Call"):
        where_sql += " AND scan_type = ?"
        params.append(scan_type_filter)
    else:
        scan_type_filter = ""

    if risk_filter in ("Safe", "Suspicious", "High Risk"):
        where_sql += " AND risk_level = ?"
        params.append(risk_filter)
    else:
        risk_filter = ""

    if search_query:
        where_sql += " AND (input_preview LIKE ? OR input_data LIKE ?)"
        like_term = f"%{search_query}%"
        params.extend([like_term, like_term])

    total_rows = int(db.execute(f"SELECT COUNT(*) FROM scans {where_sql}", params).fetchone()[0])
    total_pages = max(1, math.ceil(total_rows / PER_PAGE))
    if page > total_pages:
        page = total_pages
    offset = (page - 1) * PER_PAGE

    scans = db.execute(
        f"""
        SELECT id, scan_type, input_preview, risk_score, risk_level, created_at
        FROM scans {where_sql}
        ORDER BY created_at DESC, id DESC
        LIMIT ? OFFSET ?
        """,
        params + [PER_PAGE, offset],
    ).fetchall()

    return render_template(
        "history.html",
        active_page="history",
        scans=scans,
        pagination={
            "page": page,
            "total_pages": total_pages,
            "total_rows": total_rows,
            "per_page": PER_PAGE,
        },
        filters={"type": scan_type_filter, "risk": risk_filter, "q": search_query},
    )


@history_bp.route("/history/<int:scan_id>")
@login_required
def history_detail(scan_id: int):
    row = get_db().execute(
        """
        SELECT id, scan_type, input_preview, input_data, risk_score, risk_level, result_json, created_at
        FROM scans WHERE id = ? AND user_id = ?
        """,
        (scan_id, g.user["id"]),
    ).fetchone()
    if row is None:
        return jsonify({"error": "Scan record not found."}), 404

    return jsonify(
        {
            "id": row["id"],
            "scan_type": row["scan_type"],
            "input_preview": row["input_preview"],
            "input_data": json.loads(row["input_data"]),
            "risk_score": row["risk_score"],
            "risk_level": row["risk_level"],
            "result": json.loads(row["result_json"]),
            "created_at": row["created_at"],
        }
    )


@history_bp.route("/history/<int:scan_id>/pdf")
@login_required
def history_pdf(scan_id: int):
    row = get_db().execute(
        """
        SELECT id, scan_type, input_preview, risk_score, risk_level, result_json, created_at
        FROM scans WHERE id = ? AND user_id = ?
        """,
        (scan_id, g.user["id"]),
    ).fetchone()
    if row is None:
        flash("Scan record not found.", "warning")
        return redirect(url_for("history.history"))

    pdf_bytes = build_scan_pdf(dict(row), json.loads(row["result_json"]))
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=shieldguard_report_{scan_id}.pdf"},
    )


@history_bp.route("/history/delete/<int:scan_id>", methods=["POST"])
@login_required
def delete_scan(scan_id: int):
    if not verify_csrf():
        flash("Invalid or expired session token.", "danger")
        return redirect(url_for("history.history"))

    db = get_db()
    cursor = db.execute("DELETE FROM scans WHERE id = ? AND user_id = ?", (scan_id, g.user["id"]))
    db.commit()
    if cursor.rowcount > 0:
        flash("Scan record deleted successfully.", "success")
    else:
        flash("Scan record not found.", "warning")
    return redirect(url_for("history.history"))


@history_bp.route("/history/clear", methods=["POST"])
@login_required
def clear_history():
    if not verify_csrf():
        flash("Invalid or expired session token.", "danger")
        return redirect(url_for("history.history"))

    db = get_db()
    db.execute("DELETE FROM scans WHERE user_id = ?", (g.user["id"],))
    db.commit()
    flash("All scan history cleared.", "success")
    return redirect(url_for("history.history"))


@history_bp.route("/history/export")
@login_required
def export_history():
    rows = get_db().execute(
        """
        SELECT id, scan_type, input_preview, risk_score, risk_level, result_json, created_at
        FROM scans WHERE user_id = ?
        ORDER BY created_at DESC, id DESC
        """,
        (g.user["id"],),
    ).fetchall()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "Date & Time", "Type", "Preview", "Risk Score (0-100)", "Risk Level", "Top Flags"])
    for row in rows:
        result = json.loads(row["result_json"])
        flags_str = "; ".join(result.get("flags", [])[:4]) or "None"
        writer.writerow(
            [
                row["id"],
                row["created_at"],
                row["scan_type"],
                _sanitize_csv_cell(row["input_preview"]),
                row["risk_score"],
                row["risk_level"],
                _sanitize_csv_cell(flags_str),
            ]
        )

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=scam_scan_history.csv"},
    )
