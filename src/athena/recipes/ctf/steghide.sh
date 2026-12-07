# athena: title = steghide with no passphrase
# athena: about = steghide hides data in JPEG, BMP, WAV and AU files. Many challenges use an empty passphrase. If this finds nothing, the guesses recipe tries words from the challenge, and stegseek tries a wordlist.
# athena: when = jpeg bmp wav .au
# athena: needs = steghide
# athena: clue = ^Extracted with no passphrase => Data was hidden with steghide, with no passphrase
mkdir -p /work/out
steghide info -p '' {file} 2>&1 | grep -v '^Corrupt JPEG'
if steghide extract -sf {file} -p '' -xf /work/out/hidden -f -q 2>/dev/null; then
    echo
    echo "Extracted with no passphrase. The data starts:"
    head -c 4000 /work/out/hidden
else
    echo
    echo "No data came out with an empty passphrase."
fi
