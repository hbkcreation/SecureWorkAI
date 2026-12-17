"""Render exact confusion counts and class-normalized error rates from D62."""
import json
import os
from pathlib import Path
os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
from PySide6.QtGui import QGuiApplication,QFont,QFontDatabase,QColor,QPainter,QImage
from PySide6.QtCore import Qt,QRect

app=QGuiApplication([])
for font in ("segoeui","segoeuib"):
    QFontDatabase.addApplicationFont("C:/Windows/Fonts/"+font+".ttf")
out=Path("academic_deliverables/graphs")
out.mkdir(parents=True,exist_ok=True)
rows=json.loads(Path("docs/ml_evaluation.json").read_text())


def chart(row, labels, title, filename):
    n=len(labels)
    image=QImage(1320,810,QImage.Format_RGB32)
    image.fill(QColor("white"))
    p=QPainter(image)
    def label(x,y,w,h,s,size=16,color="#193154",bold=False):
        f=QFont("Segoe UI",size)
        f.setBold(bold)
        p.setFont(f)
        p.setPen(QColor(color))
        p.drawText(QRect(x,y,w,h),Qt.AlignCenter,s)
    label(0,18,1320,75,title,27,bold=True)
    label(0,93,1320,50,f"{row['test']:,} test rows    /    Actual classes down    /    Predicted classes across")
    width=1000//n
    height=460//n
    for i,name in enumerate(labels):
        label(270+i*width,155,width,60,name,15,bold=True)
        label(0,220+i*height,260,height,name,15,bold=True)
        for j,count in enumerate(row['matrix'][i]):
            x,y=270+j*width,220+i*height
            p.fillRect(x+3,y+3,width-6,height-6,QColor("#126b74" if i==j else "#fce6d3"))
            label(x,y,width,height,f"{count:,}",24,"white" if i==j else "#903914",True)
    label(0,703,1320,62,f"False positive rate {row['fpr']:.2%}     /     False negative rate {row['fnr']:.2%}     /     Attack vs normal",17)
    p.end()
    assert image.save(str(out/filename))


chart(rows[0],["Normal","Attack"],"UNSW-NB15   /   Official test partition","unsw.png")
chart(rows[1],["Normal","Port scan","DoS flood","Exfiltration"],"Synthetic profiles   /   Offline experiment only","profiles.png")
