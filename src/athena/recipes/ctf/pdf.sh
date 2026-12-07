# athena: title = PDF details
# athena: about = The PDF's properties and the start of its text.
# athena: when = pdf
# athena: needs = pdfinfo pdftotext
# athena: clue = (?i)^encrypted:\s+yes => The PDF is encrypted
pdfinfo {file}
echo
pdftotext -l 3 {file} - | head -n 80
