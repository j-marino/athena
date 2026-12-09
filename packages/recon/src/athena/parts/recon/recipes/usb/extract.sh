# athena: title = Pull files out
# athena: about = icat copies each file out of the image as plain data, deleted ones too: at most 200 files of 20 MB each. Each is named by its partition and number, so nothing on the stick chooses where it goes. Don't open them outside the sandbox.
# athena: when = any
# athena: needs = mmls fls icat
# athena: timeout = 180
# athena: category = forensics
offsets=$(cat /context/offsets.txt 2>/dev/null || mmls {file} 2>/dev/null | awk '$2 ~ /^[0-9][0-9][0-9]:[0-9][0-9][0-9]$/ {print $3+0}')
[ -n "$offsets" ] || offsets=0
mkdir -p /work/out
count=0
for offset in $offsets; do
  case $offset in ''|*[!0-9]*) continue ;; esac
  while IFS=$'\t' read -r meta name; do
    [ "$count" -lt 200 ] || break
    inode=${meta##* }
    inode=${inode%:}
    inode=${inode%(realloc)}
    [[ $inode =~ ^[0-9]+(-[0-9]+-[0-9]+)?$ ]] || continue
    case $name in '$'*|*'(Volume Label Entry)') continue ;; esac
    state=file
    [[ $meta == *'*'* ]] && state=deleted
    safe=${name##*/}
    safe=${safe//[^A-Za-z0-9._-]/_}
    safe=${safe:0:80}
    out="p${offset}-${inode}-${state}-${safe}"
    icat -r -o "$offset" {file} "$inode" 2>/dev/null | head -c 20000000 > "/work/out/$out"
    echo "$out"
    count=$((count + 1))
  done < <(fls -r -p -F -o "$offset" {file} 2>/dev/null)
done
echo "Pulled out $count files."
