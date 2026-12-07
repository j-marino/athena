# athena: title = steghide with no passphrase
# athena: about = steghide hides data in JPEG, BMP, WAV and AU files. Many challenges use an empty passphrase. If this finds nothing, try stegseek with a wordlist.
# athena: when = jpeg bmp wav .au
# athena: needs = steghide
# athena: clue = wrote extracted data => Data was hidden with steghide, with no passphrase
steghide info -p '' {file} 2>&1 | grep -v '^Corrupt JPEG'
if steghide extract -sf {file} -p '' -xf /work/hidden -f 2>&1 | grep -v '^Corrupt JPEG'; then
    echo
    echo "Extracted data (start):"
    head -c 4000 /work/hidden
fi
