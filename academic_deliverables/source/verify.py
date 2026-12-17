"""Check the academic directory from a separate authoring environment."""
from pathlib import Path
import re
import xml.etree.ElementTree as ET
from zipfile import ZipFile

from docx import Document
from PIL import Image
from pptx import Presentation
from pypdf import PdfReader


def verify():
    base = Path(__file__).resolve().parents[1]
    for file in [*base.glob("*.docx"), *base.glob("*.pptx")]:
        with ZipFile(file) as z:
            assert z.testzip() is None
            for part in z.namelist():
                if part.endswith((".xml", ".rels")):
                    ET.fromstring(z.read(part))
    report = Document(base / "SecureWork_AI_Project_Report.docx")
    assert len(report.inline_shapes) == 18
    assert sum(p.style.name == "Heading 1" for p in report.paragraphs) == 35
    slides = Presentation(base / "SecureWork_AI_Presentation.pptx").slides
    assert len(slides) == 17
    assert all(s.has_notes_slide and s.notes_slide.notes_text_frame.text for s in slides)
    for name, count in (("Project_Report", 35), ("Viva_Questions", 21), ("Demonstration_Guide", 4)):
        pages = PdfReader(base / ("SecureWork_AI_" + name + ".pdf")).pages
        assert len(pages) == count
        assert all(len(page.extract_text().strip()) > 200 for page in pages)
    viva = (base / "source/Viva.md").read_text(encoding="utf8")
    assert [int(n) for n in re.findall(r"^#(\d+)\.", viva, re.M)] == list(range(1, 106))
    for folder, count in (("diagrams", 21), ("screenshots", 7), ("graphs", 2)):
        images = list((base / folder).glob("*.png"))
        assert len(images) == count
        for image in images:
            with Image.open(image) as data:
                data.verify()
            if folder == "diagrams":
                assert image.with_suffix(".dot").stat().st_size > 100
                ET.parse(image.with_suffix(".svg"))
    print("Verified Office structures, 60 PDF pages, 105 questions, 17 slides and 30 images.")


if __name__ == "__main__":
    verify()
