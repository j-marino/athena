# athena: title = Archive contents
# athena: about = What's inside, without extracting it. Encrypted entries need a password: try john or a wordlist.
# athena: when = archive
# athena: needs = 7z
# athena: clue = ^Encrypted = \+ => Encrypted entry in the archive
# athena: clue = ^Comment = \S => The archive has a comment
7z l -slt -p {file} | grep -E '^(Path|Size|Encrypted|Comment|Method) = |ERROR'
