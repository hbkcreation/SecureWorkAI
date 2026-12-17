# SecureWork AI academic materials

Start with SecureWork_AI_Project_Report.pdf. Its editable companion is the DOCX. Complete the bracketed details on the cover, certificate and declaration, follow your institution's disclosure rules and obtain genuine signatures. The title slide has editable student details. Check pagination and update contents after edits. The PDF is the reference layout.

| File or directory | Use |
|---|---|
| SecureWork_AI_Presentation.pptx | 17 slides with presenter notes for the defense |
| SecureWork_AI_Demonstration_Guide.pdf | Four pages of lab setup, demonstration steps and repeatable tests |
| SecureWork_AI_Viva_Questions.pdf | 105 questions with answers in 21 topics |
| diagrams | 21 numbered Graphviz drawings with DOT, SVG and PNG copies. Open 07 and 08 in a zoomable viewer. Schema.md contains the fresh database definitions. |
| screenshots | Seven captures of the actual desktop using isolated accounts. Only the offline UNSW screen uses privately supplied model and dataset files. |
| graphs | Two confusion matrices from the evaluation. Read rows as actual and columns as predicted. |
| testing | Measured ML results, feature contract, performance, integration, security and test evidence |
| source | Editable text and classroom helper |

For the lab, extract the final source ZIP to a private new folder and place academic_deliverables inside it, beside app. Existing matching graph files may be retained. Follow the demonstration guide. Its helper creates a fresh lab on each run, with generated accounts and synthetic traffic. The source package supplies the tests imported by the helper. Use only the lab steps. Never substitute a production account or device.

The Markdown sources use a small publishing convention. A line of three hyphens starts a page, the first line names that page, a leading # marks a subheading, and @ selects an image or generated contents. In a separate authoring copy, run python academic_deliverables/source/publish.py from the parent with Windows Arial fonts, python-docx, Pillow and ReportLab installed. This regenerates all three PDFs and the DOCX and overwrites those outputs. Use source/verify.py with python-docx, python-pptx, Pillow and pypdf to check document structure and counts. These authoring libraries are separate from desktop requirements.
