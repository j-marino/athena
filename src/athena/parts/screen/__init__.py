"""The Screen part."""

from pathlib import Path

from athena.core.parts import Part

PART = Part(
    name='screen',
    title='Screen',
    summary='Capture the screen, and read QR codes and text from it.',
    root=Path(__file__).resolve().parent,
    tools=('screen',),
)
