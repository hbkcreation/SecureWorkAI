# D67 academic verification

The distribution needed an editable submission, evidence from the application and a safe defense exercise. The academic directory now accompanies the D66 binaries and source archive. Its README indexes the outputs and the source conventions. The editable report includes templates for institutional and personal details. No identity, approval or signature was inferred.

## Evidence

- The report covers the 42 requested topics in 35 designed pages. The DOCX includes 35 top-level headings and 18 image placements. The independent PDF is the fixed layout reference. The Word renderer could not find LibreOffice, so native Word pagination remains unverified.
- All 35 report, 21 viva and four demonstration PDF pages rendered through Poppler and were reviewed in contact sheets. All pages contain extractable text. The source has 105 consecutively numbered questions with answers.
- The editable presentation has a cover and 16 content slides. Artifact Tool imported the final package. Layout, fonts and package checks returned zero findings. Reviewed all 17 rendered slides. Native Microsoft PowerPoint was not run.
- The 21 numbered diagrams have editable Graphviz source, scalable SVG and PNG. Schema and ER assets use a fresh version 5 schema. The seven screenshots came from actual offscreen Qt windows using isolated accounts. Two matrices document offline results.
- Structural verification in academic_deliverables/source/verify.py parsed Office XML, presentation notes, document headings and images, checked the PDF pages and question sequence and validated all PNGs and SVG syntax.
- The source-based demo_lab.py --check used fresh accounts, a temporary adapter registration, an in-memory rule event, simulated flow, backup and Qt sign-in. The check ran the actual synthetic evaluation button, confirmed 5,000 rows and checked the live-disabled message. Missing original UNSW files were expected in that isolated run. The manual walkthrough remains a script for the presenter.
- The extracted final source integrated test passed in 5.875 seconds. Warning-enabled discovery on the extracted source ran 317 in 113.954 seconds. 316 passed, one skipped with Windows error 1314 and no ResourceWarning appeared. Academic-only files are distributed separately.

The academic ZIP was read back and all 92 members matched the working files. Compare its separate SHA-256 with FINAL_COMPLETE_PROJECT_DELIVERY_REPORT.md. Keep the original restricted datasets and credentials out of the demonstration.
