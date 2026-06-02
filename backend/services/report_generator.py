import os
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from datetime import datetime
from services.log_manager import get_logs, get_log_stats, LOG_DIR

def generate_pdf_report():
    report_path = os.path.join(LOG_DIR, 'CyberGuard_Report.pdf')
    
    doc = SimpleDocTemplate(report_path, pagesize=letter)
    styles = getSampleStyleSheet()
    elements = []
    
    # Title
    title_style = ParagraphStyle(
        'MainTitle',
        parent=styles['Heading1'],
        fontSize=24,
        spaceAfter=30,
        textColor=colors.HexColor('#10b981')
    )
    elements.append(Paragraph("CyberGuard Security Report", title_style))
    elements.append(Paragraph(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles['Normal']))
    elements.append(Spacer(1, 20))
    
    # Stats
    stats = get_log_stats()
    elements.append(Paragraph("Executive Summary", styles['Heading2']))
    
    stats_data = [
        ["Total Threats Detected", str(stats["total_alerts"])],
        ["Critical Alerts", str(stats["critical_threats"])],
        ["Automated Actions Taken", str(stats["actions_taken"])],
        ["Files Quarantined", str(stats["files_quarantined"])],
        ["IPs Blocked", str(stats["ips_blocked"])],
        ["AI Behavioral Anomalies", str(stats["ai_anomalies"])]
    ]
    
    t = Table(stats_data, colWidths=[200, 100])
    t.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f3f4f6')),
        ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
        ('TOPPADDING', (0, 0), (-1, -1), 8),
        ('GRID', (0, 0), (-1, -1), 1, colors.white)
    ]))
    elements.append(t)
    elements.append(Spacer(1, 30))
    
    # Recent Incidents
    elements.append(Paragraph("Recent Incidents (Latest 20)", styles['Heading2']))
    logs = get_logs()[:20]
    
    if not logs:
        elements.append(Paragraph("No security incidents recorded.", styles['Normal']))
    else:
        table_data = [["Time", "Severity", "Source", "Action", "Details"]]
        for log in logs:
            table_data.append([
                log.get("time", ""),
                log.get("type", ""),
                log.get("source", ""),
                log.get("action", ""),
                log.get("details", "")[:40] + ("..." if len(log.get("details", "")) > 40 else "")
            ])
            
        t2 = Table(table_data, colWidths=[100, 60, 80, 80, 150])
        t2.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#374151')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 10),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.white),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#e5e7eb')),
            ('FONTSIZE', (0, 1), (-1, -1), 8),
        ]))
        elements.append(t2)
        
    doc.build(elements)
    return report_path
