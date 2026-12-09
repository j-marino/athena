# athena: title = Filesystem details
# athena: about = fsstat names each filesystem's type and label, and when it was made and last written. A label or a date can say who used the stick, and when.
# athena: when = any
# athena: needs = mmls fsstat
# athena: timeout = 60
# athena: category = forensics
# athena: clue = ^Volume Label.*:\s*\S => The filesystem has a label
# Each start sector is a plain number: from Athena's own reading of the partition table when it
# gives one in /context, or from mmls here. Anything that isn't only digits is skipped.
offsets=$(cat /context/offsets.txt 2>/dev/null || mmls {file} 2>/dev/null | awk '$2 ~ /^[0-9][0-9][0-9]:[0-9][0-9][0-9]$/ {print $3+0}')
[ -n "$offsets" ] || offsets=0
for offset in $offsets; do
  case $offset in ''|*[!0-9]*) continue ;; esac
  echo "== offset $offset =="
  fsstat -o "$offset" {file} 2>&1 | head -n 80
done
