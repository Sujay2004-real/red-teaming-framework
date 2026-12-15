"""Create the editable-source engagement letter without changing the application."""
from pathlib import Path
import json

from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import BaseDocTemplate, Frame, PageBreak, PageTemplate, Table, TableStyle, XPreformatted

import build_pdf as layout


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUTPUT = ROOT / 'output/pdf/OmniRoute_Red_Teaming_Engagement_Letter.pdf'
REFERENCE = 'RT/OMNI/2026/002'


def configure_styles():
    settings = {
        'body': dict(fontSize=9.4, leading=13.4, spaceAfter=6),
        'bullet': dict(fontSize=9.4, leading=13.4, spaceAfter=4),
        'h1': dict(fontSize=21, leading=25, spaceAfter=12),
        'h2': dict(fontSize=10.9, leading=14.5, spaceBefore=5, spaceAfter=6),
        'small': dict(fontSize=8.2, leading=11.1, spaceAfter=6),
    }
    for name, values in settings.items():
        layout.STYLES[name] = ParagraphStyle('letter_' + name, parent=layout.STYLES[name], **values)


def decorate(canvas, document):
    canvas.saveState()
    canvas.setFillColor(layout.TEAL)
    canvas.setFont(layout.BOLD, 8)
    canvas.drawString(44, layout.PAGE_H - 30, 'Local Application Owner')
    canvas.setFillColor(layout.MUTED)
    canvas.setFont(layout.BODY, 7.4)
    canvas.drawRightString(layout.PAGE_W - 44, layout.PAGE_H - 30, 'OMNIROUTE / ENGAGEMENT LETTER')
    canvas.setStrokeColor(layout.LINE)
    canvas.line(44, layout.PAGE_H - 40, layout.PAGE_W - 44, layout.PAGE_H - 40)
    canvas.line(44, 38, layout.PAGE_W - 44, 38)
    canvas.drawString(44, 24, 'Engagement ' + REFERENCE)
    canvas.drawCentredString(layout.PAGE_W / 2, 24, 'Draft for owner review')
    canvas.drawRightString(layout.PAGE_W - 44, 24, 'Page ' + str(document.page))
    canvas.restoreState()


def main():
    configure_styles()
    source = (HERE / 'engagement-letter.md').read_text(encoding='utf-8')
    pages = source.split('\n---page---\n')
    story = []
    for index, page in enumerate(pages):
        flowables = layout.parse_page(page)
        for flowable in flowables:
            if isinstance(flowable, Table) and not isinstance(flowable._cellvalues[0][0], XPreformatted):
                flowable.setStyle(TableStyle([
                    ('TOPPADDING', (0, 0), (-1, -1), 6),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                ]))
        story.extend(flowables)
        if index < len(pages) - 1:
            story.append(PageBreak())
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    document = BaseDocTemplate(
        str(OUTPUT), pagesize=layout.A4, leftMargin=44, rightMargin=44,
        topMargin=56, bottomMargin=52,
        title='OmniRoute Red Teaming Engagement Letter',
        author='Local Application Owner / Project Assessor',
        subject='Problem statement, scope, controlled verification, evidence, cleanup and owner acceptance',
    )
    document.addPageTemplates(PageTemplate(
        id='letter', frames=[Frame(44, 52, layout.WIDTH, layout.PAGE_H - 108,
                                  leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)],
        onPage=decorate,
    ))
    document.build(story)
    print(json.dumps({'pdf': str(OUTPUT), 'source': str(HERE / 'engagement-letter.md')}, indent=2))


if __name__ == '__main__':
    main()
