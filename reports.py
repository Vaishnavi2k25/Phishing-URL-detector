"""PDF report for one saved scan."""
import io
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def build_pdf(scan):
    buffer = io.BytesIO()
    styles = getSampleStyleSheet()
    body = styles["BodyText"]
    body.wordWrap = "CJK"  # long URLs wrap instead of running off the page

    def cell(text):
        # The built-in PDF font only covers Latin text; show other characters as codes.
        safe = str(text).encode("ascii", "backslashreplace").decode()
        return Paragraph(escape(safe), body)

    def table(rows, widths):
        result = Table([[cell(c) for c in row] for row in rows], colWidths=widths, repeatRows=1)
        result.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                                    ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        return result

    when = datetime.fromisoformat(scan["created_at"].replace("Z", "+00:00")).astimezone()
    ml = f"{scan['ml_score']}% phishing" if scan.get("ml_score") is not None else "Not available"
    story = [
        Paragraph("CyberShield Security Report", styles["Title"]),
        table([["Scanned URL", scan["url"]],
               ["Scan time", when.strftime("%d %b %Y, %H:%M %Z")],
               ["Risk score", f"{scan['score']} / 100"],
               ["Risk level", scan["verdict"]],
               ["Machine learning", ml]], [120, 390]),
        Spacer(1, 16),
        Paragraph("Detected indicators", styles["Heading2"]),
    ]
    if scan["details"]:
        story.append(table([["Indicator", "Explanation", "Points"]] + [
            [f["title"], f["detail"] or "-", "-" if f["points"] is None else f["points"]]
            for f in scan["details"]], [150, 310, 50]))
    else:
        story.append(Paragraph("No rules were triggered.", body))
    story += [Spacer(1, 16), Paragraph(
        "Passwords and query strings are removed from saved URLs. This is a rule-based "
        "assessment of the address; a low score does not guarantee safety.", body)]
    SimpleDocTemplate(buffer, pagesize=A4, title="CyberShield Security Report").build(story)
    return buffer.getvalue()
