# athena: title = Streams and tags (ffprobe)
# athena: about = The streams and tags in an audio or video file. Extra or odd streams can hold hidden data.
# athena: when = audio video
# athena: needs = ffprobe
# athena: clue = (?i)^\s*(comment|title|artist|description|lyrics|encoder)\s*: => Notable tag
ffprobe -hide_banner {file} 2>&1
