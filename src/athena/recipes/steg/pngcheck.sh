# athena: title = PNG structure (pngcheck)
# athena: about = Checks every chunk. CRC errors often mean the size was changed to hide part of the image.
# athena: when = png
# athena: needs = pngcheck
# athena: clue = (?i)crc error => A chunk's CRC is wrong, so the size or data was edited
# athena: clue = (?i)additional data after iend => Data after the end of the image
# athena: clue = (?i)(tEXt|zTXt|iTXt) => Text chunk in the PNG
pngcheck -vt {file}
