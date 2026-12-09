# athena: title = Readable strings
# athena: about = Text inside a binary file. Its output is kept in the history (h), and only flags and likely secrets are listed.
# athena: when = binary
# athena: needs = strings
# athena: show = clues
# athena: clue = (?i)\b(pass(word|wd|phrase)?|secret|api[_-]?key|token)\b\s*[:=]\s*\S => Possible secret in the strings
strings -a -n 6 {file} | head -n 5000
