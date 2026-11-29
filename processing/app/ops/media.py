"""Media Studio: FFmpeg/FFprobe audio and video processing with timeouts and resource limits."""
from __future__ import annotations

import json
import shutil
import zipfile
from pathlib import Path

from ..detect import detect
from ..errors import InvalidInput, ProcessingError
from ..registry import op
from ..runner import run
from ..storage import Context

AUDIO = {"mp3", "wav", "flac", "ogg", "m4a", "aac"}
VIDEO = {"mp4", "mov", "mkv", "avi"}
MEDIA = AUDIO | VIDEO
FFMPEG = ["ffmpeg", "-nostdin", "-hide_banner", "-loglevel", "error", "-y"]
AUDIO_CODECS = {"mp3": ["-c:a", "libmp3lame"], "aac": ["-c:a", "aac"], "m4a": ["-c:a", "aac"],
                "ogg": ["-c:a", "libvorbis"], "opus": ["-c:a", "libopus"], "flac": ["-c:a", "flac"],
                "wav": ["-c:a", "pcm_s16le"]}
VIDEO_TARGETS = {"mp4": ["-c:v", "libx264", "-c:a", "aac", "-movflags", "+faststart", "-pix_fmt", "yuv420p"],
                 "webm": ["-c:v", "libvpx-vp9", "-c:a", "libopus", "-row-mt", "1"],
                 "mov": ["-c:v", "libx264", "-c:a", "aac", "-pix_fmt", "yuv420p"],
                 "mkv": ["-c:v", "libx264", "-c:a", "aac"],
                 "gif": []}


def probe(path: Path) -> dict:
    proc = run(["ffprobe", "-v", "error", "-print_format", "json", "-show_format", "-show_streams",
                "-show_chapters", str(path)], timeout=60, check=False)
    if proc.returncode != 0:
        raise InvalidInput("This media file could not be read; it may be damaged or unsupported.")
    return json.loads(proc.stdout or b"{}")


def _summary(p: dict) -> dict:
    fmt = p.get("format", {})
    out = {"container": fmt.get("format_long_name"), "duration_seconds": _f(fmt.get("duration")),
           "bitrate_kbps": round(_f(fmt.get("bit_rate")) / 1000, 1) if fmt.get("bit_rate") else None,
           "size": int(fmt.get("size", 0)), "tags": fmt.get("tags", {}), "streams": []}
    for s in p.get("streams", []):
        e = {"index": s.get("index"), "type": s.get("codec_type"), "codec": s.get("codec_name"),
             "codec_long": s.get("codec_long_name"), "profile": s.get("profile"),
             "bitrate_kbps": round(_f(s.get("bit_rate")) / 1000, 1) if s.get("bit_rate") else None,
             "language": (s.get("tags") or {}).get("language")}
        if s.get("codec_type") == "video":
            fr = s.get("avg_frame_rate") or s.get("r_frame_rate") or "0/1"
            n, _, d = fr.partition("/")
            e.update(width=s.get("width"), height=s.get("height"), pixel_format=s.get("pix_fmt"),
                     frame_rate=round(float(n) / float(d), 3) if d and float(d) else None,
                     display_aspect_ratio=s.get("display_aspect_ratio"),
                     attached_picture=bool((s.get("disposition") or {}).get("attached_pic")))
        elif s.get("codec_type") == "audio":
            e.update(sample_rate=int(s.get("sample_rate", 0)), channels=s.get("channels"),
                     channel_layout=s.get("channel_layout"))
        out["streams"].append(e)
    v = next((s for s in out["streams"] if s["type"] == "video" and not s.get("attached_picture")), None)
    out["resolution"] = f"{v['width']}×{v['height']}" if v else None
    out["frame_rate"] = v["frame_rate"] if v else None
    return out


def _f(v) -> float:
    try:
        return round(float(v), 3)
    except (TypeError, ValueError):
        return 0.0


@op("media.inspect", accepts=MEDIA, engines=("ffprobe",))
def op_inspect(ctx: Context):
    """Codecs, resolution, bitrate, frame rate, duration, streams and container tags."""
    p = probe(ctx.one())
    s = _summary(p)
    return {"summary": s, "raw": p}


@op("media.compare", accepts=MEDIA, min_inputs=2, max_inputs=2, engines=("ffprobe",))
def op_compare(ctx: Context):
    """Compare technical properties of two media files."""
    a, b = (_summary(probe(p)) for p in ctx.inputs)
    keys = ("container", "duration_seconds", "bitrate_kbps", "size", "resolution", "frame_rate")
    return {"a": a, "b": b, "differences": {k: {"a": a[k], "b": b[k]} for k in keys if a[k] != b[k]},
            "tag_differences": {k: {"a": a["tags"].get(k), "b": b["tags"].get(k)}
                                for k in set(a["tags"]) | set(b["tags"]) if a["tags"].get(k) != b["tags"].get(k)}}


@op("media.extract_audio", accepts=VIDEO, engines=("ffmpeg",))
def op_extract_audio(ctx: Context):
    """Extract the audio track from a video as MP3, AAC, WAV, FLAC or OGG."""
    fmt = ctx.params.get("format", "mp3")
    if fmt not in AUDIO_CODECS:
        raise InvalidInput("Unsupported audio format.")
    p = probe(ctx.one())
    if not any(s.get("codec_type") == "audio" for s in p.get("streams", [])):
        raise InvalidInput("This video has no audio track.")
    dst = ctx.output(f"{ctx.stem()}.{fmt}")
    br = ["-b:a", f"{int(ctx.params.get('bitrate', 192))}k"] if fmt in ("mp3", "aac", "m4a", "ogg", "opus") else []
    run([*FFMPEG, "-i", str(ctx.one()), "-vn", "-map", "0:a:0", *AUDIO_CODECS[fmt], *br, str(dst)], timeout=1800)
    return {"format": fmt, "duration_seconds": _summary(probe(dst))["duration_seconds"]}


@op("media.convert_audio", accepts=AUDIO, max_inputs=50, engines=("ffmpeg",))
def op_convert_audio(ctx: Context):
    """Convert or compress audio (format, bitrate, sample rate, channels)."""
    fmt = ctx.params.get("format", "mp3")
    if fmt not in AUDIO_CODECS:
        raise InvalidInput("Unsupported audio format.")
    out = []
    for i, src in enumerate(ctx.inputs):
        dst = ctx.output(f"{ctx.stem(i)}.{fmt}")
        args = [*FFMPEG, "-i", str(src), "-map", "0:a:0", "-map_metadata", "0", *AUDIO_CODECS[fmt]]
        if fmt not in ("wav", "flac") and ctx.params.get("bitrate"):
            args += ["-b:a", f"{int(ctx.params['bitrate'])}k"]
        if ctx.params.get("sample_rate"):
            args += ["-ar", str(int(ctx.params["sample_rate"]))]
        if ctx.params.get("channels"):
            args += ["-ac", str(int(ctx.params["channels"]))]
        run([*args, str(dst)], timeout=1800)
        out.append({"name": dst.name, "original_size": src.stat().st_size, "size": dst.stat().st_size})
    return {"files": out}


@op("media.convert_video", accepts=VIDEO, engines=("ffmpeg",))
def op_convert_video(ctx: Context):
    """Convert video to MP4 (H.264), WebM (VP9), MOV, MKV or animated GIF."""
    fmt = ctx.params.get("format", "mp4")
    if fmt not in VIDEO_TARGETS:
        raise InvalidInput("Unsupported target format.")
    dst = ctx.output(f"{ctx.stem()}.{fmt}")
    src = str(ctx.one())
    if fmt == "gif":
        fps, width = int(ctx.params.get("fps", 10)), int(ctx.params.get("width", 480))
        dur = ["-t", str(min(float(ctx.params.get("duration", 15)), 60))]
        run([*FFMPEG, *dur, "-i", src, "-vf",
             f"fps={fps},scale={width}:-1:flags=lanczos,split[a][b];[a]palettegen[p];[b][p]paletteuse", str(dst)],
            timeout=900)
    else:
        run([*FFMPEG, "-i", src, *VIDEO_TARGETS[fmt], "-crf", str(int(ctx.params.get("crf", 23))),
             "-preset", "medium" if fmt != "webm" else "good", str(dst)] if fmt != "webm" else
            [*FFMPEG, "-i", src, *VIDEO_TARGETS[fmt], "-crf", str(int(ctx.params.get("crf", 32))), "-b:v", "0", str(dst)],
            timeout=3600, memory_mb=4096)
    return {"format": fmt, "size": dst.stat().st_size}


@op("media.compress_video", accepts=VIDEO, engines=("ffmpeg",))
def op_compress_video(ctx: Context):
    """Compress with H.264 CRF (low/medium/high) and optional max height. Never returns a larger file."""
    level = ctx.params.get("level", "medium")
    crf = {"low": 23, "medium": 28, "high": 33}.get(level, 28)
    src = ctx.one()
    dst = ctx.output(f"{ctx.stem()}.mp4")
    vf = []
    if ctx.params.get("max_height"):
        vf = ["-vf", f"scale=-2:'min({int(ctx.params['max_height'])},ih)'"]
    run([*FFMPEG, "-i", str(src), *vf, "-c:v", "libx264", "-crf", str(crf), "-preset", "medium",
         "-c:a", "aac", "-b:a", "128k", "-movflags", "+faststart", "-pix_fmt", "yuv420p", str(dst)],
        timeout=3600, memory_mb=4096)
    orig, size = src.stat().st_size, dst.stat().st_size
    improved = size < orig
    if not improved and detect(src).format == "mp4":
        shutil.copyfile(src, dst)
        size = orig
        ctx.warnings.append("Compression did not reduce the size; the original was kept.")
    return {"original_size": orig, "optimized_size": size, "improved": improved,
            "reduction_percent": round((1 - size / orig) * 100, 2) if improved else 0.0, "crf": crf}


@op("media.extract_frames", accepts=VIDEO, engines=("ffmpeg",))
def op_extract_frames(ctx: Context):
    """Extract frames at an interval (seconds) or specific timestamps, as JPG/PNG (zipped)."""
    fmt = "png" if ctx.params.get("format") == "png" else "jpg"
    p = _summary(probe(ctx.one()))
    duration = p["duration_seconds"] or 0
    times = ctx.params.get("timestamps")
    if not times:
        interval = max(float(ctx.params.get("interval", max(duration / 10, 1))), 0.1)
        times = [round(t * interval, 3) for t in range(int(duration // interval) + 1)][:200]
    times = [float(t) for t in times if 0 <= float(t) <= duration][:200]
    if not times:
        raise InvalidInput("No valid timestamps within the video duration.")
    tmp = ctx.out_dir / ".frames"
    tmp.mkdir(exist_ok=True)
    files = []
    for t in times:
        f = tmp / f"{ctx.stem()}-{t:09.3f}s.{fmt}"
        run([*FFMPEG, "-ss", str(t), "-i", str(ctx.one()), "-frames:v", "1", "-q:v", "2", str(f)], timeout=120)
        if f.exists():
            files.append(f)
    if len(files) == 1:
        shutil.move(files[0], ctx.output(files[0].name))
    else:
        with zipfile.ZipFile(ctx.output(f"{ctx.stem()}-frames.zip"), "w") as z:
            for f in files:
                z.write(f, f.name)
    shutil.rmtree(tmp, ignore_errors=True)
    return {"frames": len(files), "timestamps": times[:len(files)]}


@op("media.thumbnail", accepts=VIDEO, engines=("ffmpeg",))
def op_thumbnail(ctx: Context):
    """Representative thumbnail (scene-aware) of a video."""
    dst = ctx.output(f"{ctx.stem()}-thumbnail.jpg")
    width = int(ctx.params.get("width", 640))
    at = ctx.params.get("at")
    if at is not None:
        run([*FFMPEG, "-ss", str(float(at)), "-i", str(ctx.one()), "-frames:v", "1", "-vf", f"scale={width}:-2", str(dst)])
    else:
        run([*FFMPEG, "-i", str(ctx.one()), "-vf", f"thumbnail=120,scale={width}:-2", "-frames:v", "1", str(dst)],
            timeout=300)
    return {"width": width}


@op("media.extract_streams", accepts=VIDEO, engines=("ffmpeg",))
def op_extract_streams(ctx: Context):
    """Demux every stream into its own file without re-encoding (zipped)."""
    p = probe(ctx.one())
    ext = {"h264": "h264", "hevc": "hevc", "aac": "aac", "mp3": "mp3", "opus": "opus", "vorbis": "ogg",
           "vp9": "ivf", "vp8": "ivf", "av1": "ivf", "subrip": "srt", "ass": "ass", "mov_text": "srt", "flac": "flac",
           "ac3": "ac3", "eac3": "eac3", "mjpeg": "jpg", "png": "png"}
    tmp = ctx.out_dir / ".streams"
    tmp.mkdir(exist_ok=True)
    files = []
    for s in p.get("streams", []):
        codec = s.get("codec_name", "")
        e = ext.get(codec, "mka" if s.get("codec_type") == "audio" else "mkv")
        f = tmp / f"stream{s['index']}-{s.get('codec_type', 'data')}-{codec}.{e}"
        extra = ["-c:s", "srt"] if codec == "mov_text" else ["-c", "copy"]
        try:
            run([*FFMPEG, "-i", str(ctx.one()), "-map", f"0:{s['index']}", *extra, str(f)], timeout=900)
            files.append(f)
        except ProcessingError as exc:
            ctx.warnings.append(f"Stream {s['index']} ({codec}) could not be extracted: {exc.message[:120]}")
    with zipfile.ZipFile(ctx.output(f"{ctx.stem()}-streams.zip"), "w") as z:
        for f in files:
            z.write(f, f.name)
    shutil.rmtree(tmp, ignore_errors=True)
    return {"streams": len(files)}


@op("media.extract_artwork", accepts=AUDIO | {"mp4", "mkv"}, engines=("ffmpeg",))
def op_extract_artwork(ctx: Context):
    """Extract embedded cover art."""
    p = probe(ctx.one())
    pic = next((s for s in p.get("streams", []) if (s.get("disposition") or {}).get("attached_pic")), None)
    if not pic:
        raise InvalidInput("This file has no embedded artwork.")
    ext = "png" if pic.get("codec_name") == "png" else "jpg"
    dst = ctx.output(f"{ctx.stem()}-artwork.{ext}")
    run([*FFMPEG, "-i", str(ctx.one()), "-map", f"0:{pic['index']}", "-c", "copy", "-frames:v", "1", str(dst)])
    return {"width": pic.get("width"), "height": pic.get("height")}
