# athena: title = Embedded files (binwalk)
# athena: about = Files hidden inside this one. Anything found after offset 0 is worth extracting, in a VM if you don't trust it.
# athena: when = binary
# athena: needs = binwalk
# athena: timeout = 60
# athena: clue = ^[1-9][0-9]*\s+0x[0-9A-Fa-f]+\s+\S => Something is embedded after the start
binwalk {file} | grep -vE '^-+$|^\s*$'
