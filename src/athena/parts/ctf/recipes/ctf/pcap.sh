# athena: title = Capture overview (tshark)
# athena: about = The protocols in the capture, and any HTTP requests. Open it in Wireshark for more.
# athena: when = capture
# athena: needs = tshark
# athena: timeout = 90
# athena: clue = (?i)\b(ftp|telnet|smtp|pop|imap)\b => A plain-text protocol, which may show passwords
tshark -r {file} -q -z io,phs 2>/dev/null | head -n 60
echo
echo "HTTP requests:"
tshark -r {file} -Y http.request -T fields -e http.host -e http.request.uri 2>/dev/null | head -n 50
