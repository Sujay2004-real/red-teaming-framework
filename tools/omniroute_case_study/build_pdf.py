"""Build the case-study PDF from an editable Markdown source and real preflight data."""
from __future__ import annotations

import argparse
import html
import json
import re
import textwrap
from pathlib import Path
import xml.etree.ElementTree as ET

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    BaseDocTemplate, Flowable, Frame, PageBreak, PageTemplate, Paragraph,
    Spacer, Table, TableStyle, XPreformatted,
)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
NAVY = colors.HexColor('#16263D')
TEAL = colors.HexColor('#087E8B')
INK = colors.HexColor('#202E3E')
MUTED = colors.HexColor('#54647A')
PALE = colors.HexColor('#EDF5F6')
LINE = colors.HexColor('#DCE5EC')
PAGE_W, PAGE_H = A4
WIDTH = PAGE_W - 88


def register_fonts():
    fonts = Path('C:/Windows/Fonts')
    if (fonts / 'segoeui.ttf').exists() and (fonts / 'segoeuib.ttf').exists():
        pdfmetrics.registerFont(TTFont('Body', str(fonts / 'segoeui.ttf')))
        pdfmetrics.registerFont(TTFont('BodyBold', str(fonts / 'segoeuib.ttf')))
        pdfmetrics.registerFontFamily('Body', normal='Body', bold='BodyBold')
        return 'Body', 'BodyBold'
    return 'Helvetica', 'Helvetica-Bold'


BODY, BOLD = register_fonts()
STYLES = {
    'body': ParagraphStyle('body', fontName=BODY, fontSize=9.7, leading=14.3,
                           textColor=INK, spaceAfter=8, alignment=TA_LEFT),
    'h1': ParagraphStyle('h1', fontName=BOLD, fontSize=22, leading=27,
                         textColor=NAVY, spaceAfter=18, keepWithNext=True),
    'h2': ParagraphStyle('h2', fontName=BOLD, fontSize=12, leading=17,
                         textColor=TEAL, spaceBefore=8, spaceAfter=7,
                         keepWithNext=True),
    'bullet': ParagraphStyle('bullet', fontName=BODY, fontSize=9.7, leading=14.3,
                             textColor=INK, leftIndent=12, firstLineIndent=-10,
                             spaceAfter=6),
    'cell': ParagraphStyle('cell', fontName=BODY, fontSize=8.4, leading=11.8,
                           textColor=INK, spaceAfter=0),
    'headcell': ParagraphStyle('headcell', fontName=BOLD, fontSize=8.5,
                               leading=12, textColor=colors.white),
    'code': ParagraphStyle('code', fontName='Courier', fontSize=7.9, leading=11.4,
                           textColor=INK, spaceBefore=0, spaceAfter=0),
    'small': ParagraphStyle('small', fontName=BODY, fontSize=8.3, leading=11.8,
                            textColor=MUTED, spaceAfter=7),
}


def rich(text):
    value = html.escape(text)
    value = re.sub(r'`([^`]+)`', r'<font face="Courier">\1</font>', value)
    value = re.sub(r'\*\*([^*]+)\*\*', r'<b>\1</b>', value)
    value = re.sub(r'\[([^\]]+)\]\((https?://[^)]+)\)',
                   r'<link href="\2" color="#087E8B">\1</link>', value)
    return value


class Diagram(Flowable):
    def __init__(self, kind):
        super().__init__()
        self.kind = kind
        self.width = WIDTH
        self.height = 202 if kind == 'architecture' else 130

    def draw(self):
        c = self.canv
        c.saveState()
        if self.kind == 'architecture':
            boxes = [(0, 144, 145, 'Operator + React UI', 'Scope and approvals'),
                     (176, 144, 155, 'FastAPI control plane', 'Policy and revision checks'),
                     (362, 144, 145, 'SQLite + job queue', 'Attempts and campaign state'),
                     (0, 51, 145, 'Local / Docker / SSH', 'Reviewed scanner tools'),
                     (176, 51, 155, 'OmniRoute :20128', 'Independent local target'),
                     (362, 51, 145, 'Evidence + report', 'Encrypted originals; retests')]
            arrows = [(145,167,176,167),(331,167,362,167),
                      (145,75,176,75),(331,75,362,75),(434,144,434,99)]
        elif self.kind == 'attack-chain':
            boxes = [(0, 66, 113, 'HTTP caller', 'No management session'),
                     (130, 66, 113, 'ACP registration', 'Input reaches version probe'),
                     (260, 66, 113, 'node.exe -e', 'Harmless arithmetic only'),
                     (390, 66, 117, 'Evidence / denial', 'Derived result + correlation')]
            arrows = [(113,89,130,89),(243,89,260,89),(373,89,390,89)]
        else:
            boxes = [(0,66,113,'Scope + plan','Freeze target and rules'),
                     (130,66,113,'Approve + run','Capture each attempt'),
                     (260,66,113,'Review + fix','Evidence-based decisions'),
                     (390,66,117,'Retest + close','Same test; fresh evidence')]
            arrows = [(113,89,130,89),(243,89,260,89),(373,89,390,89)]
        for x, y, w, label, detail in boxes:
            c.setFillColor(PALE)
            c.setStrokeColor(LINE)
            c.roundRect(x, y, w, 48, 7, fill=1, stroke=1)
            c.setFillColor(NAVY)
            c.setFont(BOLD, 8.4)
            c.drawCentredString(x+w/2, y+29, label)
            c.setFont(BODY, 7.05)
            c.setFillColor(MUTED)
            c.drawCentredString(x+w/2, y+14, detail)
        c.setStrokeColor(TEAL)
        c.setLineWidth(1.35)
        if self.kind == 'architecture':
            c.line(252,144,252,122)
            c.line(252,122,72,122)
            c.line(72,122,72,99)
            c.line(72,99,69,104)
            c.line(72,99,75,104)
        for x1,y1,x2,y2 in arrows:
            c.line(x1,y1,x2,y2)
            if x1 == x2:
                c.line(x2,y2,x2-3,y2+5)
                c.line(x2,y2,x2+3,y2+5)
            else:
                sign = 1 if x2>x1 else -1
                c.line(x2,y2,x2-sign*5,y2+3)
                c.line(x2,y2,x2-sign*5,y2-3)
        c.setFillColor(MUTED)
        c.setFont(BODY, 8)
        note = ('Execution and publication share evidence receipts and workflow revisions.'
                if self.kind == 'architecture' else
                'Every transition requires its own evidence; a response alone is not compromise.')
        c.drawString(0, 21, note)
        c.restoreState()


class Cover(Flowable):
    def __init__(self):
        super().__init__()
        self.width = WIDTH
        self.height = 700

    def draw(self):
        c = self.canv
        c.saveState()
        c.setFillColor(TEAL)
        c.rect(0, 625, 62, 5, fill=1, stroke=0)
        c.setFont(BOLD, 10)
        c.setFillColor(TEAL)
        c.drawString(0, 603, 'RED TEAM CONTROL CENTER / CASE STUDY 01')
        c.setFillColor(NAVY)
        c.setFont(BOLD, 34)
        for y, line in [(536,'AI-Assisted'), (493,'Red Teaming'), (450,'Framework')]:
            c.drawString(0, y, line)
        c.setFillColor(TEAL)
        c.setFont(BOLD, 22)
        c.drawString(0, 397, 'OmniRoute case study')
        c.setFont(BODY, 13)
        c.setFillColor(MUTED)
        c.drawString(0, 367, 'Controlled exploitation, evidence, remediation')
        c.drawString(0, 346, 'and a working scanner setup for Windows')
        c.setFillColor(PALE)
        c.roundRect(0, 205, WIDTH, 98, 9, fill=1, stroke=0)
        c.setFont(BOLD, 10)
        c.setFillColor(NAVY)
        c.drawString(18, 277, 'EXISTING LOCAL INSTALLATION')
        c.setFont(BODY, 10)
        c.drawString(18, 254, 'Target: http://127.0.0.1:20128  |  Installed package: 3.8.49')
        c.drawString(18, 234, 'Observed results, proposed proofs and source review are identified separately.')
        c.setStrokeColor(LINE)
        c.line(0, 161, WIDTH, 161)
        c.setFont(BOLD, 10)
        c.setFillColor(NAVY)
        c.drawString(0, 136, 'Implementation and operator guide')
        c.setFont(BODY, 9.5)
        c.setFillColor(MUTED)
        c.drawString(0, 115, 'Prepared 11 November 2026  |  Framework 4.0 working tree')
        c.drawString(0, 94, 'Primary sources: installed application, project code and upstream GitHub.')
        c.setFont(BODY, 8.5)
        c.drawString(0, 46, 'Use the included scripts and reviewed plan files for executable commands.')
        c.restoreState()


def make_table(lines):
    rows = [[item.strip() for item in line.strip().strip('|').split('|')]
            for line in lines if not re.match(r'^\s*\|?\s*:?-{3,}', line)]
    count = len(rows[0])
    ratios = {2: [.31,.69], 3: [.25,.28,.47], 4: [.20,.22,.20,.38]}.get(count)
    widths = [WIDTH * ratio for ratio in ratios] if ratios else [WIDTH/count]*count
    cells = [[Paragraph(rich(value), STYLES['headcell' if index == 0 else 'cell'])
              for value in row] for index, row in enumerate(rows)]
    table = Table(cells, colWidths=widths, repeatRows=1, hAlign='LEFT')
    table.setStyle(TableStyle([
        ('BACKGROUND',(0,0),(-1,0),NAVY), ('VALIGN',(0,0),(-1,-1),'TOP'),
        ('LEFTPADDING',(0,0),(-1,-1),9), ('RIGHTPADDING',(0,0),(-1,-1),9),
        ('TOPPADDING',(0,0),(-1,-1),8), ('BOTTOMPADDING',(0,0),(-1,-1),8),
        ('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,PALE]),
        ('LINEBELOW',(0,0),(-1,0),.5,NAVY),
        ('LINEBELOW',(0,1),(-1,-1),.4,LINE),
    ]))
    return [table, Spacer(1,11)]


def parse_page(source):
    result = []
    lines = source.strip().splitlines()
    index = 0
    while index < len(lines):
        line = lines[index].strip()
        if not line:
            index += 1
            continue
        if line.startswith('```'):
            code = []
            index += 1
            while index < len(lines) and not lines[index].strip().startswith('```'):
                raw = lines[index].rstrip()
                wrapped = textwrap.wrap(raw, width=94, break_long_words=True,
                                        break_on_hyphens=False, replace_whitespace=False,
                                        drop_whitespace=False) or ['']
                code.extend(wrapped)
                index += 1
            block = Table([[XPreformatted(html.escape('\n'.join(code)),STYLES['code'])]],
                          colWidths=[WIDTH],hAlign='LEFT')
            block.setStyle(TableStyle([
                ('BACKGROUND',(0,0),(-1,-1),PALE),
                ('LEFTPADDING',(0,0),(-1,-1),12),('RIGHTPADDING',(0,0),(-1,-1),12),
                ('TOPPADDING',(0,0),(-1,-1),12),('BOTTOMPADDING',(0,0),(-1,-1),12),
            ]))
            result.extend([Spacer(1,6),block,Spacer(1,12)])
            index += 1
            continue
        if line.startswith('|'):
            group = []
            while index < len(lines) and lines[index].strip().startswith('|'):
                group.append(lines[index])
                index += 1
            result.extend(make_table(group))
            continue
        if line.startswith('[['):
            result.append(Diagram(line.strip('[]')))
            index += 1
            continue
        if line.startswith('# '):
            result.append(Paragraph(rich(line[2:]),STYLES['h1']))
        elif line.startswith('## '):
            result.append(Paragraph(rich(line[3:]),STYLES['h2']))
        elif line.startswith('- '):
            result.append(Paragraph('&#8226; ' + rich(line[2:]),STYLES['bullet']))
        elif line.startswith('> '):
            result.append(Paragraph(rich(line[2:]),STYLES['small']))
        else:
            group = [line]
            while index+1<len(lines) and lines[index+1].strip() and not re.match(r'^(#|\||-|>|```|\[\[)',lines[index+1].strip()):
                index += 1
                group.append(lines[index].strip())
            result.append(Paragraph(rich(' '.join(group)),STYLES['body']))
        index += 1
    return result


def page_decoration(canvas, doc):
    canvas.saveState()
    if doc.page > 1:
        canvas.setFont(BOLD,7.4)
        canvas.setFillColor(TEAL)
        canvas.drawString(44,PAGE_H-30,'RED TEAM CONTROL CENTER')
        canvas.setFont(BODY,7.4)
        canvas.setFillColor(MUTED)
        canvas.drawRightString(PAGE_W-44,PAGE_H-30,'OMNIROUTE / CONTROLLED CASE STUDY')
        canvas.setStrokeColor(LINE)
        canvas.line(44,PAGE_H-39,PAGE_W-44,PAGE_H-39)
    canvas.setStrokeColor(LINE)
    canvas.line(44,37,PAGE_W-44,37)
    canvas.setFont(BODY,7.4)
    canvas.setFillColor(MUTED)
    canvas.drawString(44,23,'11 NOV 2026  |  Local installation  |  Evidence and exercise results are labeled')
    canvas.drawRightString(PAGE_W-44,23,str(doc.page))
    canvas.restoreState()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output',type=Path,default=ROOT/'output/pdf/Red_Teaming_Framework_OmniRoute_Case_Study.pdf')
    parser.add_argument('--evidence',type=Path,default=ROOT/'tmp/omniroute_case_study/preflight.json')
    args = parser.parse_args()
    source = (HERE/'report.md').read_text(encoding='utf-8')
    evidence = json.loads(args.evidence.read_text(encoding='utf-8')) if args.evidence.exists() else {}
    substitutions = {
        'LOCAL_VERSION': evidence.get('package',{}).get('version','3.8.49 (package inspection)'),
        'PREFLIGHT_TIME': evidence.get('collected_at','11 November 2026; exact timestamp in evidence file'),
        'NATIVE_TOOLS': ', '.join(k for k,v in evidence.get('native_tools',{}).items() if v) or 'curl; remaining binaries require the scanner environment',
        'SCANNER_STATUS': 'See the saved scanner inventory; installation is verified only after an executable smoke check.',
        'ZAP_STATUS': 'A completed baseline runtime smoke test has not yet been recorded.',
        'HOST_CONNECTIVITY': 'Container-to-host reachability has not yet been recorded; check it before target assessment.',
        'BACKEND_VALIDATION': 'Consult the saved backend test results for the current validation outcome.',
    }
    inventory = ROOT/'tmp/omniroute_case_study/scanner-inventory.json'
    if inventory.exists():
        details = json.loads(inventory.read_text(encoding='utf-8'))
        tools = details.get('tools',{})
        count = sum(bool(value) for value in tools.values())
        failures = [name for name,check in details.get('smoke_checks',{}).items()
                    if not check.get('passed',check.get('exit_code',0)==0 and not check.get('error'))]
        substitutions['SCANNER_STATUS'] = f'{count} of {len(tools)} listed scanner executables found. ' + ('Version smoke checks passed.' if not failures else 'Smoke-check exceptions: '+', '.join(failures)+'.')
    smoke_path = ROOT/'tmp/omniroute_case_study/zap-smoke.json'
    if smoke_path.exists():
        smoke = json.loads(smoke_path.read_text(encoding='utf-8'))
        if smoke.get('summary_present') and smoke.get('return_code') in (0,1,2):
            substitutions['ZAP_STATUS'] = (
                'The packaged baseline completed against an owned synthetic in-container HTTP page. '
                f'Process exit: {smoke["return_code"]}; baseline alert summary recorded in zap-smoke.json. '
                'This validates scanner operation, not the security of OmniRoute.')
        else:
            substitutions['ZAP_STATUS'] = 'The saved baseline runtime smoke test did not complete successfully; inspect zap-smoke.json.'
    connectivity_path = ROOT/'tmp/omniroute_case_study/host-connectivity.json'
    if connectivity_path.exists():
        connectivity = json.loads(connectivity_path.read_text(encoding='utf-8'))
        substitutions['HOST_CONNECTIVITY'] = (
            f'Worker-to-host preparation: HEAD returned HTTP {connectivity["status_code"]} from the registered Docker host origin; no redirect was followed.'
            if connectivity.get('reachable') else
            'Worker-to-host preparation could not reach the existing gateway. Preserve its listener and use the native worker for loopback requests.')
    tests_path = ROOT/'tmp/omniroute_case_study/backend-tests.xml'
    if tests_path.exists():
        suites = ET.parse(tests_path).getroot()
        totals = {name:sum(int(suite.get(name,0)) for suite in suites.iter('testsuite'))
                  for name in ('tests','failures','errors','skipped')}
        passed = totals['tests'] - totals['failures'] - totals['errors'] - totals['skipped']
        substitutions['BACKEND_VALIDATION'] = (
            f'Current backend validation: {passed} passed, {totals["failures"]} failed, '
            f'{totals["errors"]} errors and {totals["skipped"]} skipped. '
            'The project virtual environment now includes its required Paramiko and Alembic packages. '
            'These are implementation tests, not live exploitation results.')
    for key,value in substitutions.items():
        source = source.replace('{{'+key+'}}',str(value))
    args.output.parent.mkdir(parents=True,exist_ok=True)
    doc = BaseDocTemplate(str(args.output),pagesize=A4,leftMargin=44,rightMargin=44,
                          topMargin=56,bottomMargin=49,title='AI-Assisted Red Teaming Framework - OmniRoute Case Study',
                          author='Red Team Control Center',subject='Controlled exploitation, evidence, remediation, and scanner installation')
    doc.addPageTemplates(PageTemplate(id='standard',frames=[Frame(44,49,WIDTH,PAGE_H-105,
                                  leftPadding=0,rightPadding=0,topPadding=0,bottomPadding=0)],onPage=page_decoration))
    story = [Cover(),PageBreak()]
    sections = source.split('\n---page---\n')
    for i,page in enumerate(sections):
        story.extend(parse_page(page))
        if i<len(sections)-1:
            story.append(PageBreak())
    doc.build(story)
    print(json.dumps({'pdf':str(args.output),'source_sections':len(sections)+1,'evidence':str(args.evidence)},indent=2))


if __name__ == '__main__':
    main()
