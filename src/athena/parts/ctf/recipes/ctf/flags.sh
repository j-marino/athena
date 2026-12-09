# athena: title = Flag search
# athena: about = Searches the readable text in the file, including UTF-16 text, for flags: plain, reversed, ROT13, base64 and hex. Its output is in the history (h).
# athena: needs = strings grep
# athena: timeout = 120
# athena: show = clues
# athena: replaces = flags
#
# strings and grep are far faster than Python on large files. Only lines that could hold a flag
# are printed: ones with braces, then long base64 or hex runs. Athena decodes those itself.
{ strings -a -n 6 {file}; strings -a -n 6 -e l {file}; } > /work/text
grep -a '[{}]' /work/text | cut -c1-4000 | head -n 2000
grep -aoE '[A-Za-z0-9+/]{16,}={0,2}' /work/text | head -n 500
grep -aoE '([0-9a-fA-F]{2}){8,}' /work/text | head -n 500
