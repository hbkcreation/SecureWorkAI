from pathlib import Path
from reportlab.pdfgen.canvas import Canvas
from reportlab.lib.pagesizes import A4
from reportlab.pdfbase import pdfmetrics as pm
from reportlab.pdfbase.ttfonts import TTFont
from docx import Document
from docx.shared import Pt,RGBColor
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from PIL import Image
from reportlab.lib.utils import simpleSplit
base=Path("academic_deliverables")
for key,name in [("L","arial"),("B","arialbd")]:
    pm.registerFont(TTFont(key,"C:/Windows/Fonts/"+name+".ttf"))
W,H=A4
ink,teal,text="#133052","#086761","#24394e"
def publish(key,output,kind):
    pages=(base/"source"/(key+".md")).read_text(encoding="utf8").strip().split("\n---\n")
    titles=[p.splitlines()[0] for p in pages]
    file=base/("SecureWork_AI_"+output)
    c=Canvas(str(file)+".pdf",pagesize=A4)
    c.setTitle("SecureWork AI   "+kind)
    doc=Document()
    sec=doc.sections[0]
    sec.page_width=Pt(W);sec.page_height=Pt(H)
    sec.left_margin=sec.right_margin=Pt(54)
    sec.top_margin=Pt(65);sec.bottom_margin=Pt(55)
    sec.header.paragraphs[0].text="SECUREWORK AI      /      "+kind.upper()
    footer=sec.footer.paragraphs[0]
    footer.add_run("WINDOWS DESKTOP     1.0.66                                         ")
    number=OxmlElement("w:fldSimple");number.set(qn("w:instr"),"PAGE");footer._p.append(number)
    for style,size,color in [("Normal",10.5,text),("Heading 1",20,ink),("Heading 2",12,teal),("Header",8,teal),("Footer",8,ink)]:
        st=doc.styles[style]
        st.font.name="Arial";st.font.size=Pt(size);st.font.color.rgb=RGBColor.from_string(color[1:])
        st.paragraph_format.line_spacing=1.14
        st.paragraph_format.space_before=Pt(4 if style=="Heading 2" else 0)
        st.paragraph_format.space_after=Pt(7)
    for no,raw in enumerate(pages,1):
        lines=raw.splitlines()
        c.setFillColor(teal);c.setFont("B",9)
        c.drawString(54,H-40,"SECUREWORK AI    /    "+kind.upper())
        c.setStrokeColor("#becece");c.line(54,H-52,W-54,H-52)
        c.setFillColor(ink);c.setFont("L",9)
        c.drawString(54,30,"Windows desktop   1.0.66")
        c.drawRightString(W-54,30,f"{no:02d}    /    {len(pages):02d}")
        y=H-81
        def para(s,size,step,font,color,space=10):
            nonlocal y
            c.setFillColor(color);c.setFont(font,size)
            for l in simpleSplit(s,font,size,W-108):
                assert pm.stringWidth(l,font,size)<=W-107,(no,l)
                c.drawString(54,y,l)
                y-=step
            y-=space
        title=lines[0]
        head=doc.add_heading(title,1);head.paragraph_format.page_break_before=no>1
        if no==1 and key=="Report":
            y-=80;head.paragraph_format.space_before=Pt(76)
            para(title,35,42,"B",ink,12)
        else:para(title,21,27,"B",ink,10)
        for k,l in enumerate(lines[1:]):
            if not l.strip():continue
            if l=="@contents":
                for pos,t in enumerate(titles):
                    if pos<5:continue
                    c.setFillColor(text);c.setFont("L",10.4)
                    c.drawString(54,y,t);c.drawRightString(W-56,y,str(pos+1));y-=19
                    q=doc.add_paragraph(t+"\t"+str(pos+1))
                    q.paragraph_format.tab_stops.add_tab_stop(Pt(446));q.paragraph_format.space_after=Pt(2)
                continue
            if l.startswith("@"):
                f=base/(l[1:]+".png") if "/" in l else next((base/"diagrams").glob(l[1:]+"*.png"))
                with Image.open(f) as img:w,h=img.size
                sc=min((W-108)/w,(320 if no not in [10,28,29,30] else 420)/h)
                w*=sc;h*=sc
                y-=h-4
                c.drawImage(str(f),(W-w)/2,y,w,h)
                q=doc.add_paragraph();q.alignment=1
                q.add_run().add_picture(str(f),width=Pt(w*.94))
                y-=23
            elif l.startswith("#"):
                y-=3
                para(l[1:],13,17,"B",teal,4)
                doc.add_heading(l[1:],2)
            elif no==1 and key=="Report" and k==0:
                para(l,18,24,"B",teal,28)
                doc.add_heading(l,2)
            else:
                url=l.startswith("https:")
                prev=y
                para(l,9.5 if url else 11.3,16.2,"L",teal if url else text,13)
                if url:c.linkURL(l,(54,prev-3,W-54,prev+11))
                doc.add_paragraph(l)
        if y<40:print("TIGHT",no,title,y)
        assert y>23,(no,title,y)
        c.showPage()
    c.save()
    if key=="Report":doc.save(str(file)+".docx")
    print(key,len(pages))
for k,title,kind in [("Report","Project_Report","Project report"),("Viva","Viva_Questions","Viva preparation"),("Demo","Demonstration_Guide","Demonstration guide")]:
    if (base/"source"/(k+".md")).exists():publish(k,title,kind)
