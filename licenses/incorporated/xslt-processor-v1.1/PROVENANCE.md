# XSLT Processor v1.1 report stylesheets

The two files below contain code from XSLT Processor v1.1, also known as DA Metadata Transformer. These third-party-derived stylesheets retain their original LGPL 2.1 or later terms. Retain the [verbatim upstream copyright and license notice](UPSTREAM-NOTICE.txt) and the [full GNU LGPL 2.1 text](../../texts/LGPL-2.1.txt) with these files. Upstream credits Seth Shaw, © 2014, 2017. The editable source is distributed in this repository. [Upstream notice at v1.1](https://github.com/DataAccessioner/XSLTProcessor/blob/v1.1/license.txt)

| Current source | Upstream source | Identical Git blob at import |
| --- | --- | --- |
| [files.csv.xslt](../../../resources/xslt/files.csv.xslt) | [v1.1 CSV stylesheet](https://github.com/DataAccessioner/XSLTProcessor/blob/v1.1/xslt/files.csv.xslt) | `6180853d11d58a9830617a2f0a583330ea0294f4` |
| [files.html.xslt](../../../resources/xslt/files.html.xslt) | [v1.1 HTML stylesheet](https://github.com/DataAccessioner/XSLTProcessor/blob/v1.1/xslt/files.html.xslt) | `a3279ed4b6639b9399ffbe29b2b64dad28d17a6d` |

Both files entered Archives Pipeline in commit `09d15b3` on 2025-10-28. The import matches the upstream v1.1 blobs byte for byte. The pipeline uses lxml to run these stylesheets.

## Archives Pipeline modifications

| Date and commits | Changes |
| --- | --- |
| 2026-05-19, `26a1604`, `40f35f6` | Corrected stylesheet XML declarations and closing-tag formatting. |
| 2026-09-16, `90fc779` | Adjusted FITS/PREMIS reporting, including multiple identification values and format registry entries. |
| 2026-10-19, `2a69673` | Moved both files to `resources/xslt/`. |
| 2026-10-19, `8e2b956`, `44e26e5` | Updated fixity reporting for SHA-256 and historical MD5. The CSV output includes columns for recorded algorithms and handles multiple metadata values. The HTML output displays the SHA-256 label and includes improvements to format and registry presentation. |
