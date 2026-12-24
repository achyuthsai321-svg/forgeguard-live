"""Assemble a narrated-by-captions walkthrough of the lab's actual browser frames."""

import subprocess
import sys
import tempfile
from pathlib import Path

frames = Path(sys.argv[1]).resolve()
output = Path(sys.argv[2]).resolve()
scenes = [
    (
        "01   /   SIGN IN",
        "The analyst signs in to the local ForgeGuard console.",
        "The API rejects anonymous access. Session cookies protect the dashboard.",
    ),
    (
        "02   /   WATCH",
        "One Linux endpoint reports over verified HTTPS.",
        "The live feed shows process, network and system observations from the agent.",
    ),
    (
        "03   /   DETECT",
        "A monitored test file changes.",
        "The agent compares the new fingerprint with its baseline. Rule FG-LINUX-003 opens an incident.",
    ),
    (
        "04   /   CORRELATE",
        "A second edit raises the hit count to two.",
        "Both edits belong to one incident. Only the first one sends a notification.",
    ),
    (
        "05   /   TRIAGE",
        "The analyst marks the incident as investigating.",
        "The dashboard saves the status through the API. No endpoint action is executed.",
    ),
    (
        "06   /   ESCALATE",
        "Deleting the test file opens a critical incident.",
        "Rule FG-LINUX-004 sends a second notification to the isolated webhook receiver.",
    ),
    (
        "07   /   RESOLVE",
        "The analyst resolves the deletion alert.",
        "The original modification remains under investigation. Resolution changes the incident record only.",
    ),
]
with tempfile.TemporaryDirectory() as tmp:
    tmp = Path(tmp)
    parts = []
    for i, (stage, caption, body) in enumerate(scenes):
        filters = [
            "scale=1280:720",
            "pad=1440:900:80:0:color=0x09121e",
            "drawbox=x=80:y=728:w=1280:h=2:c=0x22394d:t=fill",
            f"drawbox=x=80:y=728:w={int(1280 * (i + 1) / 7)}:h=3:c=0x53dfbf:t=fill",
        ]
        for j, (label, x, y, size, color, weight) in enumerate(
            [
                (stage, 82, 750, 17, "53dfbf", "Bold"),
                (caption, 80, 786, 29, "f1f7ff", "Bold"),
                (body, 82, 837, 20, "b6cbe1", "Regular"),
            ]
        ):
            f = tmp / f"{j}.txt"
            f.write_text(label)
            filters.append(
                f"drawtext=fontfile=/usr/share/fonts/truetype/liberation/LiberationSans-{weight}.ttf:textfile={f}:x={x}:y={y}:fontsize={size}:fontcolor=0x{color}"
            )
        part = tmp / f"{i}.mp4"
        subprocess.run(
            [
                "ffmpeg",
                "-v",
                "error",
                "-loop",
                "1",
                "-framerate",
                "12",
                "-i",
                str(frames / f"{i}.png"),
                "-t",
                "5",
                "-vf",
                ",".join(filters),
                "-threads",
                "3",
                "-c:v",
                "libx264",
                "-pix_fmt",
                "yuv420p",
                "-crf",
                "16",
                "-preset",
                "veryfast",
                str(part),
            ],
            check=True,
        )
        parts.append(f"file '{part}'")
    (tmp / "concat.txt").write_text("\n".join(parts))
    subprocess.run(
        [
            "ffmpeg",
            "-y",
            "-v",
            "error",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
            str(tmp / "concat.txt"),
            "-c",
            "copy",
            "-movflags",
            "+faststart",
            str(output),
        ],
        check=True,
    )
