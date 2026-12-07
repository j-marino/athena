# athena: title = stegseek with a wordlist
# athena: about = Tries every password in your passwords wordlist (rockyou by default) against steghide. Get it with: athena wordlists get rockyou
# athena: when = jpeg bmp wav .au
# athena: needs = stegseek
# athena: timeout = 180
# athena: clue = (?i)found passphrase => stegseek found the passphrase
stegseek --crack -q {file} {wordlist:passwords} /work/hidden 2>&1 | grep -v '^Corrupt JPEG'
[ -f /work/hidden ] && head -c 4000 /work/hidden
