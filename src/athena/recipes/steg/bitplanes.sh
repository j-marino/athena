# athena: title = Lowest-bit planes of the image
# athena: about = Each colour channel's lowest bit, as a black and white picture. A hidden picture or text in the least significant bits shows up in one of them, while the rest looks like noise. Open them in your image viewer.
# athena: when = png bmp gif tiff
# athena: needs = magick
# athena: timeout = 90
# athena: clue = ^Structured: => One bit plane holds a picture or text, not noise
mkdir -p /work/out
for channel in Red Green Blue Alpha; do
    name=$(echo "$channel" | tr 'A-Z' 'a-z')
    magick {file} -channel "$channel" -separate -evaluate And 1 -evaluate Multiply 65535 \
        "/work/out/${name}-bit0.png" 2>/dev/null && echo "Saved the $name channel's lowest bit."
done
magick {file} -colorspace Gray -evaluate And 2 -evaluate Multiply 32768 /work/out/gray-bit1.png \
    2>/dev/null && echo "Saved the second-lowest bit, in grey."
# Noise doesn't compress, but a hidden picture or text does. A plane is compared with the size of
# pure noise, not only the other planes, because a hidden picture can be in all of them at once.
read -r width height < <(magick identify -format '%w %h\n' {file}'[0]' 2>/dev/null)
noise=$((${width:-0} * ${height:-0} / 8))
largest=$(stat -c %s /work/out/*-bit0.png 2>/dev/null | sort -n | tail -1)
for plane in /work/out/*-bit0.png; do
    [ -f "$plane" ] || continue
    size=$(stat -c %s "$plane")
    colours=$(magick "$plane" -format %k info: 2>/dev/null)
    [ "$colours" = "1" ] && continue  # All one colour, like the alpha of a picture without one.
    if { [ -n "$largest" ] && [ "$size" -lt $((largest * 2 / 5)) ]; } ||
        [ "$size" -lt $((noise * 2 / 5)) ]; then
        echo "Structured: open $(basename "$plane") and zoom in, because it has a pattern that noise wouldn't. Small repeating blocks can be QR codes."
    fi
done
