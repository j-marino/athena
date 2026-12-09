# athena: title = Spectrogram of the audio
# athena: about = A picture of the sound's frequencies over time. Hidden images, text and Morse often show up here. Look at it in your image viewer.
# athena: when = audio .au .flac .ogg .wav .mp3
# athena: needs = sox
# athena: timeout = 90
mkdir -p /work/out
if sox {file} -n spectrogram -x 1600 -y 800 -o /work/out/spectrogram.png 2>/dev/null; then
    echo "Made a spectrogram with sox."
elif command -v ffmpeg >/dev/null; then
    ffmpeg -loglevel error -i {file} -lavfi showspectrumpic=s=1600x800 /work/out/spectrogram.png \
        && echo "Made a spectrogram with ffmpeg."
else
    echo "sox couldn't read this file, and ffmpeg isn't installed."
fi
