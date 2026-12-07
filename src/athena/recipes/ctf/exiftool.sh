# athena: title = Metadata (exiftool)
# athena: about = Comments, authors, GPS and software fields often hold clues.
# athena: when = image audio video pdf
# athena: needs = exiftool
# athena: clue = (?i)^(comment|user comment|xp comment|artist|author|creator|copyright|image description|description|title|subject|keywords|gps position|warning)\s*: => Notable metadata field
exiftool -a -u {file} | grep -vE '^(File (Name|Size|Modification|Access|Inode|Permissions)|Directory|ExifTool Version)'
