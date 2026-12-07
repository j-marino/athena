# athena: title = How the program checks its input (objdump)
# athena: about = The instructions that test your input, and the program's read-only data. A cmp right after a strlen call is a length check. A cmp against [address] reads a table at that address, which is often the encoded answer: work out the operation applied to each byte (xor, add, rotate) and reverse it. Ghidra or Cutter shows the same as readable code.
# athena: when = elf
# athena: needs = objdump
# athena: timeout = 60
# athena: category = rev
# athena: clue = ^Length check: => The program checks how long your input is
# athena: clue = cmp\s+\w+,\s*BYTE PTR \[\w+\+0x[0-9a-f]+\] => Your input is compared byte by byte with a table in memory
# athena: clue = call\s+\S+\s+<(strcmp|strncmp|memcmp)@plt> => It compares strings with a library function, so a debugger can show both sides
# athena: clue = \bxor\s+\w+,\s*0x[0-9a-f]+ => It XORs bytes with a constant key
objdump -d -M intel --no-show-raw-insn {file} \
    | grep -E '<(strlen|strcmp|strncmp|memcmp|puts|printf|fgets|scanf|read)@plt>|\bcmp\b|\bxor\b|\btest\b' \
    | grep -vE 'xor +(e|r)?([a-d]x|[sd]i|bp|r[0-9]+d?), *(e|r)?\2$' \
    | head -n 80
objdump -d -M intel --no-show-raw-insn {file} \
    | awk '/call .*<strlen@plt>/ {after = 1; next} after && /cmp/ {print; exit}' \
    | grep -oE '0x[0-9a-f]+$' \
    | while read -r hex; do echo "Length check: the input must be $((hex)) characters long"; done
echo
echo "Read-only data (strings, and tables your input may be compared with):"
objdump -s -j .rodata {file} | head -n 40
