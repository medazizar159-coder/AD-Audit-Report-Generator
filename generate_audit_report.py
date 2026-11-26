"""Generate a professional PDF audit report from collected Active Directory data."""
import argparse
import json

from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from findings import evaluate, score

SEV_COLOR = {"High": "#c0392b", "Medium": "#e67e22", "Low": "#2980b9"}
styles = getSampleStyleSheet()


def norm(rows):
    """Accept list-of-lists or list-of-dicts (PowerShell output); a single dict becomes one row."""
    if isinstance(rows, dict):
        rows = [rows]
    return [list(r.values()) if isinstance(r, dict) else list(r) for r in rows]


def cell(x):
    return Paragraph(str(x), styles["BodyText"])


def table(rows, header, widths=None):
    data = [header] + [[cell(c) for c in r] for r in norm(rows)]
    t = Table(data, repeatRows=1, colWidths=widths)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f3b5c")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f4f8")]),
    ]))
    return t


def users_pie(rows):
    rows = norm(rows)
    data = [int(r[1]) for r in rows]
    if not data or sum(data) == 0:
        return None
    d = Drawing(420, 190)
    p = Pie()
    p.x, p.y, p.width, p.height = 130, 15, 160, 160
    p.data = data
    p.labels = [str(r[0]) for r in rows]
    p.sideLabels = True
    d.add(p)
    return d


def build(data, out):
    findings = evaluate(data.get("metrics", {}))
    sc = score(findings)
    doc = SimpleDocTemplate(out, pagesize=A4, title="AD Audit Report")
    s = [Paragraph(f"Active Directory Audit Report: {data['domain']}", styles["Title"]),
         Paragraph(f"Date: {data['date']}", styles["Normal"]), Spacer(1, 16),
         Paragraph("Executive summary", styles["Heading2"]),
         Paragraph(f"<b>Health score: {sc}/100</b>", styles["Heading3"])]
    counts = {k: sum(1 for f in findings if f.severity == k) for k in SEV_COLOR}
    s.append(Paragraph(" &nbsp; ".join(f'<font color="{SEV_COLOR[k]}"><b>{v} {k}</b></font>' for k, v in counts.items()),
                       styles["Normal"]))
    s.append(Spacer(1, 10))
    if findings:
        s.append(Paragraph("Top priorities", styles["Heading3"]))
        for f in findings[:3]:
            s.append(Paragraph(f'<font color="{SEV_COLOR[f.severity]}"><b>[{f.severity}]</b></font> {f.title}: {f.recommendation}',
                               styles["Normal"]))
    s.append(PageBreak())

    sections = [
        ("1. Domain properties", ["Property", "Value"], data["domain_properties"]),
        ("2. Password policy", ["Setting", "Value"], data["password_policy"]),
        ("3. User accounts", ["Department / OU", "Users", "Enabled"], data["users"]),
    ]
    for title, header, rows in sections:
        s += [Paragraph(title, styles["Heading2"]), table(rows, header), Spacer(1, 10)]
    pie = users_pie(data["users"])
    if pie:
        s += [pie, Spacer(1, 10)]
    more = [
        ("4. OU structure", ["OU", "Description"], data["ous"]),
        ("5. Security groups", ["Group", "Members"], data["groups"]),
        ("6. Group Policy Objects", ["GPO", "Status"], data["gpos"]),
        ("7. DNS", ["Zone", "Type"], data["dns"]),
        ("8. Machine inventory", ["Host", "Role", "OS"], data["machines"]),
        ("9. Backup configuration", ["Item", "Value"], data["backup"]),
    ]
    for title, header, rows in more:
        s += [Paragraph(title, styles["Heading2"]), table(rows, header), Spacer(1, 10)]

    s.append(Paragraph("10. Findings and recommendations", styles["Heading2"]))
    if findings:
        rows = [[f'<font color="{SEV_COLOR[f.severity]}"><b>{f.severity}</b></font>', f.title, f.detail, f.recommendation]
                for f in findings]
        s.append(table(rows, ["Severity", "Finding", "Detail", "Recommendation"], [55, 100, 130, 190]))
    else:
        s.append(Paragraph("No findings. Good job.", styles["Normal"]))
    doc.build(s)
    return sc, findings


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Generate an AD audit PDF")
    ap.add_argument("input", nargs="?", default="sample_data.json")
    ap.add_argument("-o", "--output", default="ad_audit_report.pdf")
    a = ap.parse_args()
    with open(a.input, encoding="utf-8-sig") as fh:   # utf-8-sig: PowerShell writes a BOM
        sc, fl = build(json.load(fh), a.output)
    print(f"Report written to {a.output} (score {sc}/100, {len(fl)} findings)")
