"""make_test_files.py - creates the three test files required by the project.

    test_files/test_25MB.txt   25 MB text file
    test_files/test_1GB.wav    1 GB audio file (valid WAV header, silent audio)
    test_files/test_2GB.mp4    2 GB video-named file (random bytes)

Run from the repository root:   python tools/make_test_files.py
Needs about 3 GB of free disk space. The files are NOT committed to GitHub
(test_files/ is in .gitignore).
"""
import os
import struct
from pathlib import Path

MIB = 1024 * 1024
OUT = Path("test_files")
OUT.mkdir(exist_ok=True)


def make_txt(path: Path, size: int) -> None:
    line = b"The quick brown fox jumps over the lazy dog. Networks project test line.\n"
    block = line * (MIB // len(line))
    with open(path, "wb") as f:
        written = 0
        while written < size:
            part = block[: min(len(block), size - written)]
            f.write(part)
            written += len(part)


def make_wav(path: Path, size: int) -> None:
    """Valid 16-bit mono 44.1 kHz WAV (silence) of exactly `size` bytes."""
    data_len = size - 44
    header = b"RIFF" + struct.pack("<I", size - 8) + b"WAVEfmt " + struct.pack(
        "<IHHIIHH", 16, 1, 1, 44100, 44100 * 2, 2, 16) + b"data" + struct.pack("<I", data_len)
    zeros = bytes(MIB)
    with open(path, "wb") as f:
        f.write(header)
        left = data_len
        while left > 0:
            n = min(MIB, left)
            f.write(zeros[:n])
            left -= n


def make_random(path: Path, size: int) -> None:
    block = os.urandom(MIB)
    with open(path, "wb") as f:
        left = size
        while left > 0:
            n = min(MIB, left)
            f.write(block[:n])
            left -= n


if __name__ == "__main__":
    make_txt(OUT / "test_25MB.txt", 25 * MIB)
    make_wav(OUT / "test_1GB.wav", 1024 * MIB)
    make_random(OUT / "test_2GB.mp4", 2048 * MIB)
    for p in sorted(OUT.iterdir()):
        print(f"{p}  {p.stat().st_size / MIB:.0f} MB")
