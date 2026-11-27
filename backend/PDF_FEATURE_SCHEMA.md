# PDF static feature schema

The PDF Random Forest consumes the following 41 numeric fields, in this fixed order (also defined by `app/pdf_analysis.py::SCHEMA`). Raw author, creator, producer and date strings are only included in the report; they are never sent to the classifier. Missing numeric inputs are imputed with the training median by the saved scikit-learn pipeline.

| Fields | Inference extraction |
|---|---|
| `pdfsize` | Rounded PDF size in KiB; the supplied corpus uses KiB. |
| `metadata size` | Byte length of the document Info dictionary where available, otherwise normalized metadata text length. |
| `pages` | Parsed page count. |
| `xref length` | Cross-reference table length reported by PyMuPDF. |
| `title length` | Character count of the parsed title, or zero. |
| `isEncrypted` | 0/1; encrypted files are rejected before feature extraction. |
| `embedded files`, `images`, `contains_text` | Embedded attachment count, image references across pages, and whether any page has extractable text. |
| `pdf_ver` | Numeric PDF header version. |
| `obj`, `endobj`, `stream`, `endstream`, `trailer`, `xref`, `startxref` | Bounded, case-sensitive whole-token counts in the file bytes. |
| `page_command` | Whole-token count for `Page` (the corpus field name is retained for compatibility). |
| `Encrypt`, `ObjStm`, `JS`, `JavaScript`, `AA`, `OpenAction`, `Acroform`, `JBIG2Decode`, `RichMedia`, `Launch`, `EmbeddedFile`, `XFA`, `Colors`, `URI`, `BaseEncoding`, `Encoding`, `ProcSet`, `Registry`, `Resources`, `www`, `server`, `Root`, `BitsPerComponent` | Whole-token counts of the corresponding PDF names/strings; `Acroform` maps to PDF name `AcroForm`. |

Additional report-only structure fields include object/stream counts, best-effort compressed stream count, action and JavaScript counts, attachment counts, and decoded stream byte totals. Entropy uses Shannon entropy in bits/byte for the entire file and decoded streams. Empty streams report zero. No one field or indicator independently decides the verdict.

The training script checks that every schema column and binary `Label` exists, uses stratified 80/20 train/test separation (seed 42), median imputation and a class-weighted Random Forest. `Label=0` is treated as benign and `Label=1` as malicious. Metrics are a held-out split within the supplied dataset and do not establish generalization to other sources.
