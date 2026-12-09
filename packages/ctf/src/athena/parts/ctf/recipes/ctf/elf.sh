# athena: title = Binary protections
# athena: about = Which protections the binary has, which suggests the kind of exploit to try.
# athena: when = elf
# athena: category = pwn
# athena: needs = checksec readelf python3
# athena: clue = ^Stack canary: no$ => No stack canary, so a buffer overflow may work
# athena: clue = ^PIE: no$ => No PIE, so the binary's addresses are fixed
# athena: clue = ^NX: no$ => NX is off, so shellcode on the stack can run
# athena: clue = ^RELRO: (no|partial)$ => The GOT is writable, so a GOT overwrite may work
checksec --format=json --file={file} | python3 -c '
import json, sys
report = next(iter(json.load(sys.stdin).values()), {})
names = {"relro": "RELRO", "canary": "Stack canary", "nx": "NX", "pie": "PIE",
         "rpath": "RPATH", "runpath": "RUNPATH", "symbols": "Symbols", "fortify_source": "Fortify"}
for key, name in names.items():
    if key in report:
        print(f"{name}: {report[key]}")
'
echo
readelf -h {file} | grep -E 'Class|Machine|Type|Entry'
