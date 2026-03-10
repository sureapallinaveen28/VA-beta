"""Web UI for the vulnerability scanner."""

from __future__ import annotations

import csv
import os
import tempfile
from datetime import datetime
from pathlib import Path
from typing import List

from flask import Flask, flash, redirect, render_template, request, send_file
from markupsafe import Markup

from .cli import build_parser
from .core import scan
from .loader import load_vulnerabilities


app = Flask(__name__)
app.config["SECRET_KEY"] = "change-me-for-production"
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB

# For backwards compatibility
APP = app

# Default vulnerability database path
# Try multiple paths for compatibility
_possible_paths = [
    os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "data", "vulns.csv"),
    os.path.join(os.getcwd(), "data", "vulns.csv"),
]
DEFAULT_VULN_DB = None
for p in _possible_paths:
    if os.path.exists(p):
        DEFAULT_VULN_DB = p
        break

# Fallback to first path if none exist
if DEFAULT_VULN_DB is None:
    DEFAULT_VULN_DB = _possible_paths[0]


def _render_table(results: List[dict]) -> str:
    if not results:
        return "<p>No results.</p>"

    headers = sorted({k for r in results for k in r.keys()})
    rows = []
    for r in results:
        cells = [r.get(h, "") for h in headers]
        rows.append(cells)

    html = ["<table class=\"results\"><thead><tr>"]
    for h in headers:
        html.append(f"<th>{h}</th>")
    html.append("</tr></thead><tbody>")

    for row in rows:
        html.append("<tr>")
        for c in row:
            html.append(f"<td>{Markup.escape(str(c))}</td>")
        html.append("</tr>")
    html.append("</tbody></table>")

    return "".join(html)


def _load_default_vulns() -> List[dict]:
    """Load vulnerabilities from default CSV file if it exists."""
    if os.path.exists(DEFAULT_VULN_DB):
        try:
            return load_vulnerabilities(DEFAULT_VULN_DB)
        except Exception:
            pass
    return []


def _generate_pdf_report(results: List[dict], target: str) -> str:
    """Generate a PDF report and return the file path."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import inch
        from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
    except ImportError:
        return None
    
    # Create temp file
    temp_file = tempfile.NamedTemporaryFile(delete=False, suffix=".pdf")
    output_path = temp_file.name
    temp_file.close()
    
    # Prepare data
    open_ports = [r for r in results if r.get("status") == "open"]
    potential_vulns = [r for r in results if r.get("status") == "potential"]
    
    # Create document
    doc = SimpleDocTemplate(output_path, pagesize=letter, rightMargin=72, leftMargin=72, topMargin=72, bottomMargin=18)
    elements = []
    
    # Styles
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        'CustomTitle',
        parent=styles['Heading1'],
        fontSize=24,
        spaceAfter=30,
        alignment=1,  # TA_CENTER
    )
    heading_style = ParagraphStyle(
        'CustomHeading',
        parent=styles['Heading2'],
        fontSize=14,
        spaceAfter=12,
        spaceBefore=20,
    )
    
    # Title
    elements.append(Paragraph("Vulnerability Scan Report", title_style))
    elements.append(Spacer(1, 10))
    
    # Scan Summary
    elements.append(Paragraph("Scan Summary", heading_style))
    summary_data = [
        ["Target:", target],
        ["Scan Date:", datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
        ["Total Ports Scanned:", str(len(results))],
        ["Open Ports Found:", str(len(open_ports))],
        ["Potential Vulnerabilities:", str(len(potential_vulns))],
    ]
    summary_table = Table(summary_data, colWidths=[2*inch, 4*inch])
    summary_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), colors.lightgrey),
        ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
        ('FONTSIZE', (0, 0), (-1, -1), 10),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
        ('TOPPADDING', (0, 0), (-1, -1), 8),
    ]))
    elements.append(summary_table)
    elements.append(Spacer(1, 20))
    
    # Open Ports
    if open_ports:
        elements.append(Paragraph(f"Open Ports ({len(open_ports)})", heading_style))
        
        port_data = [["Port", "Service", "Status", "Info"]]
        for p in open_ports:
            info = p.get("version", "") or (p.get("banner", "")[:30] + "..." if len(p.get("banner", "")) > 30 else p.get("banner", ""))
            port_data.append([
                str(p.get("port", "")),
                p.get("service", "unknown"),
                p.get("status", ""),
                info
            ])
        
        port_table = Table(port_data, colWidths=[0.8*inch, 1.5*inch, 1*inch, 3*inch])
        port_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.darkblue),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.lightgrey]),
        ]))
        elements.append(port_table)
        elements.append(Spacer(1, 20))
    
    # Potential Vulnerabilities
    if potential_vulns:
        elements.append(Paragraph(f"Potential Vulnerabilities ({len(potential_vulns)})", heading_style))
        
        vuln_data = [["CVE ID", "Title", "Severity", "Port"]]
        for v in potential_vulns:
            vuln_data.append([
                v.get("id", ""),
                v.get("title", "")[:40] + "..." if len(v.get("title", "")) > 40 else v.get("title", ""),
                v.get("severity", "medium"),
                str(v.get("port", "")),
            ])
        
        vuln_table = Table(vuln_data, colWidths=[1.5*inch, 3*inch, 1*inch, 0.8*inch])
        vuln_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.darkred),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.lightgrey]),
        ]))
        elements.append(vuln_table)
    
    doc.build(elements)
    return output_path


def _generate_csv_report(results: List[dict]) -> str:
    """Generate a CSV report and return the file path."""
    temp_file = tempfile.NamedTemporaryFile(delete=False, suffix=".csv")
    output_path = temp_file.name
    temp_file.close()
    
    fieldnames = sorted({k for r in results for k in r.keys()})
    with open(output_path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    
    return output_path


@app.route("/", methods=["GET", "POST"])
def index():
    results_html = ""
    report_file = None
    report_format = None

    if request.method == "POST":
        target = request.form.get("target", "").strip()
        ports = request.form.get("ports", "").strip()
        timeout = float(request.form.get("timeout", "1.0"))
        threads = int(request.form.get("threads", "10"))
        show_banner = bool(request.form.get("show_banner"))
        scan_mode = request.form.get("scan_mode", "quick")
        
        # Report options
        generate_report = request.form.get("generate_report")
        report_type = request.form.get("report_type", "csv")
        
        # Plugin options
        enable_plugins = request.form.get("enable_plugins", "").strip()
        disable_plugins = request.form.get("disable_plugins", "").strip()

        if not target:
            flash("Target is required.", "error")
            return render_template("index.html", results_html=results_html)

        vuln_list = []
        
        # Try to load vulnerabilities from multiple sources
        csv_file = request.files.get("csv_file")
        db_url = request.form.get("db_url", "").strip()
        use_default_db = request.form.get("use_default_db")

        # 1. Try local CSV file upload
        if csv_file and csv_file.filename:
            with tempfile.NamedTemporaryFile(delete=False, suffix=".csv") as tmp:
                tmp.write(csv_file.read())
                tmp.flush()
                vuln_list.extend(load_vulnerabilities(tmp.name))
                os.unlink(tmp.name)

        # 2. Try URL source
        if not vuln_list and db_url:
            try:
                vuln_list.extend(load_vulnerabilities(db_url))
            except Exception as exc:
                flash(f"Failed to load vulnerabilities from URL: {exc}", "error")
                return render_template("index.html", results_html=results_html)

        # 3. Try default database
        if not vuln_list or use_default_db:
            default_vulns = _load_default_vulns()
            if default_vulns:
                if vuln_list:
                    vuln_list.extend(default_vulns)
                else:
                    vuln_list = default_vulns

        if not vuln_list:
            flash("No vulnerabilities loaded. Upload a CSV file, provide a DB URL, or ensure vulns.csv exists.", "error")
            return render_template("index.html", results_html=results_html)

        port_list = None
        if ports:
            port_list = []
            for p in ports.split(","):
                try:
                    port_list.append(int(p.strip()))
                except ValueError:
                    pass

        # For full scan, warn user about time
        if scan_mode == "full":
            flash("Full scan mode selected. This will scan all 65535 ports and may take a long time.", "warning")
        
        # Parse enable/disable plugins
        enable_list = enable_plugins.split(",") if enable_plugins else None
        disable_list = disable_plugins.split(",") if disable_plugins else None

        results = scan(
            target,
            vuln_list,
            ports=port_list,
            timeout=timeout,
            threads=threads,
            enable_plugins=enable_list,
            disable_plugins=disable_list,
            scan_mode=scan_mode,
        )

        # Optionally filter banner display
        if not show_banner:
            for r in results:
                r.pop("banner", None)

        results_html = _render_table(results)
        
        # Generate report if requested
        if generate_report:
            if report_type == "pdf":
                report_file = _generate_pdf_report(results, target)
                report_format = "pdf"
            else:
                report_file = _generate_csv_report(results)
                report_format = "csv"
        
        if results:
            open_ports = [r for r in results if r.get("status") == "open"]
            potential_vulns = [r for r in results if r.get("status") == "potential"]
            flash(f"Scan complete! Found {len(open_ports)} open ports, {len(potential_vulns)} potential vulnerabilities.", "success")

    return render_template(
        "index.html",
        results_html=Markup(results_html),
    )


@app.route("/download-report")
def download_report():
    """Download the generated report file."""
    report_path = request.args.get("path")
    report_type = request.args.get("type", "csv")
    
    if not report_path or not os.path.exists(report_path):
        flash("Report file not found.", "error")
        return redirect(url_for("index"))
    
    if report_type == "pdf":
        return send_file(report_path, as_attachment=True, download_name=f"scan_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf")
    else:
        return send_file(report_path, as_attachment=True, download_name=f"scan_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv")


def main() -> None:
    APP.run(host="0.0.0.0", port=5000, debug=True)
