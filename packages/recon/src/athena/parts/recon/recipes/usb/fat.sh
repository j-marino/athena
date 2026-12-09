# athena: title = FAT listing (mtools)
# athena: about = A second opinion for FAT sticks, the most common kind. mdir lists every folder, hidden files included, reading the image as data.
# athena: when = any
# athena: needs = mmls mdir
# athena: timeout = 60
# athena: category = forensics
export MTOOLS_SKIP_CHECK=1
offsets=$(cat /context/offsets.txt 2>/dev/null || mmls {file} 2>/dev/null | awk '$2 ~ /^[0-9][0-9][0-9]:[0-9][0-9][0-9]$/ {print $3+0}')
[ -n "$offsets" ] || offsets=0
for offset in $offsets; do
  case $offset in ''|*[!0-9]*) continue ;; esac
  echo "== offset $offset =="
  mdir -/ -a -i {file}@@$((offset * 512)) :: 2>&1 | head -n 3000
done
