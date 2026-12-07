# athena: title = steghide with words from the challenge
# athena: about = Challenges often hide the passphrase in plain sight: the file's name, its metadata, or the challenge text. This tries each of those words, in a few capitalisations. Read the metadata and README yourself too: the hint is often a sentence, not a word.
# athena: when = jpeg bmp wav .au
# athena: needs = steghide
# athena: timeout = 150
# athena: clue = ^Passphrase found: => The passphrase was a word from the challenge
mkdir -p /work/out
if command -v stegseek >/dev/null; then
    found=$(stegseek --crack {file} {context} /work/out/hidden 2>&1 | grep -oE 'Found passphrase: ".*"')
    if [ -n "$found" ] && [ -f /work/out/hidden ]; then
        echo "Passphrase found: ${found#Found passphrase: }"
        echo "The data starts:"
        head -c 4000 /work/out/hidden
        exit 0
    fi
fi
while IFS= read -r word; do
    if steghide extract -sf {file} -p "$word" -xf /work/out/hidden -f -q 2>/dev/null; then
        echo "Passphrase found: $word"
        echo "The data starts:"
        head -c 4000 /work/out/hidden
        exit 0
    fi
done < {context}
echo "None of the $(wc -l < {context}) words from the challenge worked."
