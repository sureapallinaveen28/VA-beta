"""CLI entrypoint for the vulnerability scanner."""

import argparse
import csv
import json
import sys
from datetime import datetime
from io import StringIO
from typing import List

from .loader import load_vulnerabilities
from .core import scan


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vuln_scanner",
        description="Scan targets using vulnerability data from CSV and other sources.",
    )

    parser.add_argument("--csv", help="Path to a CSV file containing vulnerability data.")
    parser.add_argument(
        "--db-url",
        help="URL to download vulnerability data (CSV or JSON).",
    )
    parser.add_argument(
        "--target",
        help="Target to scan (e.g. hostname, IP, or URL).",
        required=True,
    )
    parser.add_argument(
        "--ports",
        help="Comma-separated list of ports to scan (default: common ports + those in the CSV).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=1.0,
        help="Socket connect timeout in seconds.",
    )
    parser.add_argument(
        "--show-banner",
        action="store_true",
        help="Include captured service banner in the output.",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=10,
        help="Number of worker threads to use for scanning.",
    )
    parser.add_argument(
        "--enable-plugin",
        action="append",
        help="Enable only the specified plugin(s) by name (case-insensitive).",
    )
    parser.add_argument(
        "--disable-plugin",
        action="append",
        help="Disable the specified plugin(s) by name (case-insensitive).",
    )
    parser.add_argument(
        "--output-format",
        choices=["text", "json", "csv"],
        default="text",
        help="Output format for scan results.",
    )
    parser.add_argument(
        "--output-file",
        help="Write scan results to a file instead of printing to stdout.",
    )
    parser.add_argument(
        "--scan-mode",
        choices=["quick", "full", "web", "custom"],
        default="quick",
        help="Scan mode: quick (common ports), full (all 65535 ports), web (web services), custom (user specified).",
    )
    parser.add_argument(
        "--report",
        help="Generate a report file (CSV or PDF format). Specify path with .csv or .pdf extension.",
    )
    parser.add_argument(
        "--no-resolve-dns",
        action="store_true",
        help="Disable DNS resolution for hostname targets.",
    )

    return parser


def _format_results(results: list[dict], fmt: str, show_banner: bool = False) -> str:
    if fmt == "json":
        return json.dumps(results, indent=2)

    if fmt == "csv":
        if not results:
            return ""
        fieldnames = sorted({k for r in results for k in r.keys()})
        
        output_io = StringIO()
        writer = csv.DictWriter(output_io, fieldnames=fieldnames)
        writer.writeheader()
        for r in results:
            # Ensure all values are strings for CSV output
            writer.writerow({k: (v if v is not None else "") for k, v in r.items()})
        return output_io.getvalue()

    # text
    lines = []
    for r in results:
        line = f"{r.get('id')} | {r.get('title')} | {r.get('status')}"
        if r.get("port") is not None:
            line += f" | port={r.get('port')}"
        if r.get("service"):
            line += f" | service={r.get('service')}"
        if show_banner and r.get("banner"):
            banner = r.get("banner")[:50] + "..." if len(r.get("banner", "")) > 50 else r.get("banner")
            line += f" | banner={banner}"
        lines.append(line)
    return "\n".join(lines)


def _generate_pdf_report(results: List[dict], output_path: str, target: str) -> None:
    """Generate a PDF report from scan results."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import letter, A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import inch
        from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak
        from reportlab.lib.enums import TA_CENTER, TA_LEFT
    except ImportError:
        print("Error: reportlab not installed. Install with: pip install reportlab")
        return
    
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
        alignment=TA_CENTER,
    )
    heading_style = ParagraphStyle(
        'CustomHeading',
        parent=styles['Heading2'],
        fontSize=14,
        spaceAfter=12,
        spaceBefore=20,
    )
    normal_style = styles['Normal']
    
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
        
        # Table data
        port_data = [["Port", "Service", "Status", "Banner/Version"]]
        for p in open_ports:
            banner = p.get("banner", "")[:30] + "..." if len(p.get("banner", "")) > 30 else p.get("banner", "")
            version = p.get("version", "")
            port_data.append([
                str(p.get("port", "")),
                p.get("service", "unknown"),
                p.get("status", ""),
                version or banner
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
    
    # Build PDF
    doc.build(elements)
    print(f"PDF report generated: {output_path}")


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv or sys.argv[1:])

    vuln_list = []
    if args.csv:
        vuln_list.extend(load_vulnerabilities(args.csv))

    if args.db_url:
        try:
            vuln_list.extend(load_vulnerabilities(args.db_url))
        except Exception as exc:
            print(f"Failed to load vulnerabilities from {args.db_url}: {exc}")
            return 1

    if not vuln_list:
        # Try loading from default database
        import os
        # Check if data folder is in the current working directory
        if os.path.exists(os.path.join(os.getcwd(), "data", "vulns.csv")):
            default_db = os.path.join(os.getcwd(), "data", "vulns.csv")
        else:
            # Go from cli.py -> vuln_scanner -> src -> project root -> data
            default_db = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(__file__)))), "data", "vulns.csv")
        
        if os.path.exists(default_db):
            vuln_list.extend(load_vulnerabilities(default_db))
        else:
            print("No vulnerabilities loaded. Provide --csv, --db-url, or ensure vulns.csv exists.")
            print(f"Current working directory: {os.getcwd()}")
            return 1

    ports = None
    if args.ports:
        ports = []
        for p in args.ports.split(","):
            try:
                ports.append(int(p.strip()))
            except ValueError:
                pass

    results = scan(
        args.target,
        vuln_list,
        ports=ports,
        timeout=args.timeout,
        threads=args.threads,
        enable_plugins=args.enable_plugin,
        disable_plugins=args.disable_plugin,
        resolve_dns=not args.no_resolve_dns,
        scan_mode=args.scan_mode,
    )

    output_text = _format_results(results, args.output_format, show_banner=args.show_banner)

    # Generate report if requested
    if args.report:
        report_path = args.report
        if report_path.lower().endswith('.pdf'):
            _generate_pdf_report(results, report_path, args.target)
        elif report_path.lower().endswith('.csv'):
            # Write CSV report
            fieldnames = sorted({k for r in results for k in r.keys()})
            with open(report_path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(results)
            print(f"CSV report generated: {report_path}")
        else:
            print(f"Unsupported report format. Use .csv or .pdf extension.")
            return 1

    if args.output_file:
        with open(args.output_file, "w", encoding="utf-8") as f:
            f.write(output_text)
    else:
        print(output_text)
        
    # Print summary
    open_ports = [r for r in results if r.get("status") == "open"]
    potential_vulns = [r for r in results if r.get("status") == "potential"]
    print(f"\nScan complete: Found {len(open_ports)} open ports, {len(potential_vulns)} potential vulnerabilities.")

    return 0
