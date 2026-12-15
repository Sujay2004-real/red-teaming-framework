"""Check the written letter's extracted scope and render every page for review."""
from pathlib import Path
import hashlib
import json
import sys

import pymupdf
from PIL import Image, ImageDraw
from pypdf import PdfReader


ROOT = Path(__file__).resolve().parents[2]
PDF = ROOT / 'output/pdf/OmniRoute_Red_Teaming_Engagement_Letter.pdf'
OUT = ROOT / 'tmp/pdfs/omniroute-engagement'
sys.path.insert(0, str(ROOT / 'backend'))
from modules.engagement_parser import parse_engagement


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    extracted = '\n'.join(page.extract_text() or '' for page in PdfReader(PDF).pages)
    brief = parse_engagement(extracted)
    (OUT / 'import-preview.json').write_text(json.dumps(brief, indent=2), encoding='utf-8')
    (OUT / 'extracted.txt').write_text(extracted, encoding='utf-8')
    errors = []
    targets = brief.get('targets', [])
    if len(targets) != 1 or targets[0].get('address') != 'host.docker.internal:20128':
        errors.append('The extracted letter must identify exactly the intended asset.')
    else:
        target = targets[0]
        if not target.get('exploitation_authorized'):
            errors.append('The controlled-verification authorization did not survive extraction.')
        expected = {'nmap', 'traceroute', 'dig', 'nslookup', 'sslscan', 'nuclei', 'sqlmap', 'searchsploit', 'msfconsole'}
        if set(target.get('restricted_tools', [])) != expected:
            errors.append('The known-tool restriction set differs from the intended allowlist.')
    if brief.get('engagement_ref') != 'RT/OMNI/2026/002':
        errors.append('Missing engagement reference.')
    if len(brief.get('objectives', [])) != 4:
        errors.append('Expected four readable assessment objectives.')
    required = ['Problem statement', '11723', 'HTTP 401', 'controlled verification',
                'Owner approval', 'signature', 'retest']
    errors.extend('Missing content: ' + word for word in required if word.lower() not in extracted.lower())
    document = pymupdf.open(PDF)
    records, images = [], []
    for index, page in enumerate(document):
        violations = []
        for block in page.get_text('dict')['blocks']:
            for line in block.get('lines', []):
                for span in line['spans']:
                    x0, y0, x1, y1 = span['bbox']
                    if x0 < 42 or x1 > page.rect.width - 42 or y0 < 14 or y1 > page.rect.height - 13:
                        violations.append({'text': span['text'][:90], 'bbox': span['bbox']})
        if any(glyph in page.get_text() for glyph in ('\ufffd', '\u25a0', '{{', '}}')):
            violations.append({'text': 'Unresolved placeholder or unsupported glyph.'})
        path = OUT / f'page-{index + 1:02d}.png'
        page.get_pixmap(matrix=pymupdf.Matrix(1.5, 1.5), alpha=False).save(path)
        images.append(path)
        records.append({'page': index + 1, 'margin_violations': violations, 'render': str(path)})
    if len(document) != 3:
        errors.append(f'Expected three composed pages; found {len(document)}.')
    if any(record['margin_violations'] for record in records):
        errors.append('Text exceeds the page bounds.')
    sheet = Image.new('RGB', (1200, 620 * ((len(images) + 2) // 3)), '#DDE5EB')
    draw = ImageDraw.Draw(sheet)
    for index, path in enumerate(images):
        thumbnail = Image.open(path)
        thumbnail.thumbnail((375, 555))
        x, y = 15 + (index % 3) * 400, (index // 3) * 620
        sheet.paste(thumbnail, (x, y + 15))
        draw.text((x, y + 580), f'Page {index + 1}', fill='#16263D')
    sheet.save(OUT / 'contact.png')
    manifest = {
        'pdf': str(PDF), 'pages': len(document),
        'sha256': hashlib.sha256(PDF.read_bytes()).hexdigest(),
        'checks': errors, 'page_checks': records,
        'import_review': 'The importer normalizes URL scope; manually register the exact HTTP origin and review saved permissions.',
        'visual_review': 'Rendered pages await visual inspection.',
    }
    (OUT / 'verification.json').write_text(json.dumps(manifest, indent=2), encoding='utf-8')
    print(json.dumps({'pages': len(document), 'sha256': manifest['sha256'], 'checks': errors,
                      'parsed_targets': len(targets), 'objectives': len(brief.get('objectives', [])),
                      'renders': str(OUT)}, indent=2))
    if errors:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
