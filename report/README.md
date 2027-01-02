# University of Basel project report template
Adapted from the supplied LLNCS course template for standalone university projects. Default course: Personal Replication Seminar, Autumn Semester 2026. This is an adaptation, not an official seminar-specific template.

## Overleaf
Upload the ZIP via New Project > Upload Project. Set main.tex as the main document and pdfLaTeX as compiler. Overleaf handles Biber automatically when citations are used.

## Editing
- metadata.tex: title, author(s), course, semester and running headers.
- reportContent/reportContent.tex: abstract, keywords and section order.
- reportContent/sections/: editable section files and report.bib.
- reportContent/images/: place figures here; use filenames in includegraphics.
- main.tex: formatting, packages and university logo (remove the logo block if not needed).

All section headings are suggestions, not mandatory requirements. Replace the instructional text and keywords with your own content. For other projects, change the course and semester and adapt sections and keywords.

## Local compilation
Run `latexmk -pdf main.tex` or `pdflatex main`, `biber main`, `pdflatex main` twice. The bibliography appears when cited references are added. The supplied LLNCS class and university logo are retained; the original splncs03.bst is included for optional BibTeX workflows (not used by the default biblatex/Biber configuration).

## References
Add entries to `reportContent/sections/report.bib` and cite them using `\cite{key}`. An example entry and citation are included; replace them with your own sources. The original upload did not contain a populated report.bib file, so the example entry is reconstructed from the citation key in the original guide. Use `\label{fig:example}` and `\Cref{fig:example}` for cross-references.
