"""Render all PDF pages and check margins, expected content and artifact identity."""
import hashlib
import json
from pathlib import Path

import pymupdf
from PIL import Image, ImageDraw

ROOT=Path(__file__).resolve().parents[2]
PDF=ROOT/'output/pdf/Red_Teaming_Framework_OmniRoute_Case_Study.pdf'
OUT=ROOT/'tmp/pdfs/omniroute'


def main():
    OUT.mkdir(parents=True,exist_ok=True)
    document=pymupdf.open(PDF)
    pages=[]
    images=[]
    for index,page in enumerate(document):
        text=page.get_text()
        violations=[]
        for block in page.get_text('dict')['blocks']:
            for line in block.get('lines',[]):
                for span in line['spans']:
                    x0,y0,x1,y1=span['bbox']
                    if x0<42 or x1>page.rect.width-42 or y0<14 or y1>page.rect.height-13:
                        violations.append({'text':span['text'][:100],'bbox':span['bbox']})
        if '{{' in text or '}}' in text or '\ufffd' in text or '\u25a0' in text:
            violations.append({'text':'Unresolved placeholder or unsupported glyph'})
        path=OUT/f'page-{index+1:02d}.png'
        page.get_pixmap(matrix=pymupdf.Matrix(1.35,1.35),alpha=False).save(path)
        images.append(path)
        pages.append({'page':index+1,'characters':len(text),'margin_violations':violations,
                      'render':str(path)})
    for start in range(0,len(images),8):
        sheet=Image.new('RGB',(1200,900),'#DDE5EB')
        draw=ImageDraw.Draw(sheet)
        for offset,path in enumerate(images[start:start+8]):
            im=Image.open(path)
            im.thumbnail((285,405))
            x=15+(offset%4)*300
            y=15+(offset//4)*445
            # Large thumbnails retain a complete-page view; each original PNG
            # is separately available for detailed visual inspection.
            im=Image.open(path)
            im.thumbnail((285,800))
            sheet.paste(im,(x,y))
            draw.text((x,y+im.height+12),f'Page {start+offset+1}',fill='#16263D')
        sheet.save(OUT/f'contact-{start//8+1}.png')
    all_text='\n'.join(page.get_text() for page in document)
    required=['11723','CVE-2026-88062','HTTP 401','timed out','Remediation','Retest','Sources and provenance']
    missing=[value for value in required if value not in all_text]
    manifest={'pdf':str(PDF),'pages':len(document),'renderer':'PyMuPDF',
              'sha256':hashlib.sha256(PDF.read_bytes()).hexdigest(),
              'missing_required_text':missing,'page_checks':pages,
              'visual_review':'Rendered pages require final visual inspection.'}
    (OUT/'verification.json').write_text(json.dumps(manifest,indent=2),encoding='utf-8')
    print(json.dumps({'pages':len(document),'sha256':manifest['sha256'],
                      'margin_violations':sum(len(page['margin_violations']) for page in pages),
                      'missing_required_text':missing,'renders':str(OUT)},indent=2))
    if len(document)!=24 or missing or any(page['margin_violations'] for page in pages):
        raise SystemExit(1)


if __name__=='__main__':
    main()
