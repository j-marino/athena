# athena: title = Files carved out (binwalk)
# athena: about = binwalk extracts files it finds embedded inside this one, like a ZIP after the end of an image. Only things found after the start of the file are kept, since what's at the start is the file itself.
# athena: when = binary
# athena: needs = binwalk
# athena: timeout = 120
# athena: clue = ^Carved: => Something embedded was extracted
binwalk -q -e -C /work/carved {file} >/dev/null 2>&1
find /work/carved -type f -size +0 2>/dev/null | head -n 100 | while IFS= read -r item; do
    offset=$(basename "$(dirname "$item")")
    case "$offset" in 0|0x0|0x00000000) continue ;; esac
    mkdir -p /work/out
    cp -- "$item" "/work/out/${offset}-$(basename "$item")" && echo "Carved: $(basename "$item") (at offset $offset)"
done
