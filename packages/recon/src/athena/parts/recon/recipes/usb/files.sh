# athena: title = Files, including deleted ones
# athena: about = fls lists every file and folder, including deleted ones, which it marks with a *. It only reads the image: nothing is mounted or opened.
# athena: when = any
# athena: needs = mmls fls
# athena: timeout = 120
# athena: category = forensics
# athena: clue = ^[-a-z]/[-a-z] \* => A deleted file
# athena: clue = (?i)\t(autorun\.inf|[^/]*\.lnk|[^/]*\.desktop)$ => A file made to run when the stick is opened
offsets=$(cat /context/offsets.txt 2>/dev/null || mmls {file} 2>/dev/null | awk '$2 ~ /^[0-9][0-9][0-9]:[0-9][0-9][0-9]$/ {print $3+0}')
[ -n "$offsets" ] || offsets=0
for offset in $offsets; do
  case $offset in ''|*[!0-9]*) continue ;; esac
  echo "== offset $offset =="
  fls -r -p -o "$offset" {file} 2>&1 | head -n 5000
done
