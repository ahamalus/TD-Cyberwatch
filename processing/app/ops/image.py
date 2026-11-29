"""Image Studio (Pillow; ImageMagick/libvips optional). Decompression-bomb protection via MAX_IMAGE_PIXELS."""
from __future__ import annotations

import io
import math
import shutil
import zipfile
from pathlib import Path

from ..config import get_settings
from ..detect import detect
from ..errors import EngineUnavailable, InvalidInput, SecurityViolation
from ..registry import op
from ..storage import Context

IMAGES = {"jpeg", "png", "tiff", "webp", "bmp", "gif", "heic", "heif", "avif"}
SAVE_FORMATS = {"jpg": "JPEG", "jpeg": "JPEG", "png": "PNG", "webp": "WEBP", "tiff": "TIFF", "bmp": "BMP",
                "gif": "GIF", "pdf": "PDF", "avif": "AVIF", "ico": "ICO"}


def _register_heif():
    try:
        import pillow_heif  # optional (BSD) - enables HEIC/HEIF decoding
        pillow_heif.register_heif_opener()
    except ImportError:
        pass


def load(path: Path):
    from PIL import Image, ImageOps
    _register_heif()
    Image.MAX_IMAGE_PIXELS = get_settings().max_image_pixels
    try:
        im = Image.open(path)
        im.load()
    except Image.DecompressionBombError as exc:
        raise SecurityViolation("Image dimensions exceed the safety limit (decompression bomb protection).") from exc
    except Exception as exc:
        fmt = detect(path).format
        if fmt in ("heic", "heif"):
            raise EngineUnavailable("HEIC decoding requires the pillow-heif engine on this node.") from exc
        raise InvalidInput(f"The image could not be decoded: {exc}") from exc
    return im


def _target(ctx: Context, src: Path) -> tuple[str, str]:
    fmt = str(ctx.params.get("format") or "").lower() or {"jpeg": "jpg"}.get(detect(src).format, detect(src).format)
    if fmt not in SAVE_FORMATS:
        fmt = "png"
    return fmt, SAVE_FORMATS[fmt]


def save(im, path: Path, pil_fmt: str, quality: int = 85, keep_exif: bytes | None = None, icc: bytes | None = None):
    kw = {}
    if pil_fmt == "JPEG":
        if im.mode not in ("RGB", "L"):
            bg = _flatten_alpha(im)
            im = bg
        kw.update(quality=quality, optimize=True, progressive=True)
    elif pil_fmt == "PNG":
        kw.update(optimize=True)
    elif pil_fmt == "WEBP":
        kw.update(quality=quality, method=6)
    elif pil_fmt == "AVIF":
        kw.update(quality=quality)
    elif pil_fmt == "GIF" and im.mode not in ("P", "L"):
        im = im.convert("P", palette=1, colors=256)
    elif pil_fmt == "BMP" and im.mode not in ("RGB", "L", "P", "1"):
        im = _flatten_alpha(im)
    if keep_exif and pil_fmt in ("JPEG", "WEBP", "PNG", "TIFF"):
        kw["exif"] = keep_exif
    if icc and pil_fmt in ("JPEG", "PNG", "WEBP", "TIFF"):
        kw["icc_profile"] = icc
    im.save(path, pil_fmt, **kw)


def _flatten_alpha(im):
    from PIL import Image
    rgba = im.convert("RGBA")
    bg = Image.new("RGB", rgba.size, (255, 255, 255))
    bg.paste(rgba, mask=rgba.split()[-1])
    return bg


def _each(ctx: Context, fn, suffix: str = ""):
    """Apply fn(image, path)->image to every input; outputs zipped when >1."""
    results = []
    for i, src in enumerate(ctx.inputs):
        im = load(src)
        icc = im.info.get("icc_profile")
        exif = im.info.get("exif") if ctx.params.get("keep_metadata") else None
        fmt, pil_fmt = _target(ctx, src)
        out = fn(im, src)
        name = f"{ctx.stem(i)}{suffix}.{fmt}"
        dst = ctx.output(name)
        save(out, dst, pil_fmt, int(ctx.params.get("quality", 85)), exif, icc)
        results.append({"name": dst.name, "width": out.width, "height": out.height,
                        "original_size": src.stat().st_size, "size": dst.stat().st_size})
    return results


@op("image.compress", accepts=IMAGES, max_inputs=100)
def op_compress(ctx: Context):
    """Re-encode at a target quality; optional max dimension. Keeps the original if it is smaller."""
    max_dim = ctx.params.get("max_dimension")
    results = []
    for i, src in enumerate(ctx.inputs):
        from PIL import ImageOps
        im = ImageOps.exif_transpose(load(src))
        if max_dim:
            im.thumbnail((int(max_dim), int(max_dim)))
        fmt, pil_fmt = _target(ctx, src)
        dst = ctx.output(f"{ctx.stem(i)}.{fmt}")
        save(im, dst, pil_fmt, int(ctx.params.get("quality", 72)), icc=im.info.get("icc_profile"))
        orig = src.stat().st_size
        kept = False
        if dst.stat().st_size >= orig and detect(src).format == detect(dst).format:
            shutil.copyfile(src, dst)
            kept = True
        results.append({"name": dst.name, "original_size": orig, "size": dst.stat().st_size,
                        "reduction_percent": round((1 - dst.stat().st_size / orig) * 100, 2) if not kept else 0.0,
                        "original_kept": kept})
    return {"files": results}


@op("image.resize", accepts=IMAGES, max_inputs=100)
def op_resize(ctx: Context):
    """Resize by width/height (keeping aspect ratio by default) or percentage."""
    from PIL import Image, ImageOps
    w, h = ctx.params.get("width"), ctx.params.get("height")
    pct = ctx.params.get("percent")
    keep = ctx.params.get("keep_aspect", True)
    if not (w or h or pct):
        raise InvalidInput("Provide width, height or percent.")

    def fn(im, _):
        im = ImageOps.exif_transpose(im)
        if pct:
            nw, nh = round(im.width * float(pct) / 100), round(im.height * float(pct) / 100)
        elif keep:
            ratio = min(int(w) / im.width if w else math.inf, int(h) / im.height if h else math.inf)
            nw, nh = round(im.width * ratio), round(im.height * ratio)
        else:
            nw, nh = int(w or im.width), int(h or im.height)
        if not (1 <= nw <= 20000 and 1 <= nh <= 20000):
            raise InvalidInput("Resulting dimensions must be between 1 and 20000 pixels.")
        return im.resize((nw, nh), Image.LANCZOS)
    return {"files": _each(ctx, fn)}


@op("image.crop", accepts=IMAGES)
def op_crop(ctx: Context):
    """Crop to x, y, width, height (pixels)."""
    from PIL import ImageOps
    def fn(im, _):
        im = ImageOps.exif_transpose(im)
        x, y = int(ctx.params.get("x", 0)), int(ctx.params.get("y", 0))
        cw, ch = int(ctx.params.get("width", im.width - x)), int(ctx.params.get("height", im.height - y))
        if x < 0 or y < 0 or cw < 1 or ch < 1 or x + cw > im.width or y + ch > im.height:
            raise InvalidInput(f"Crop box is outside the image ({im.width}×{im.height}).")
        return im.crop((x, y, x + cw, y + ch))
    return {"files": _each(ctx, fn)}


@op("image.rotate", accepts=IMAGES, max_inputs=100)
def op_rotate(ctx: Context):
    """Rotate by any angle or flip horizontally/vertically."""
    from PIL import Image, ImageOps
    angle = float(ctx.params.get("angle", 90))
    flip = ctx.params.get("flip")

    def fn(im, _):
        im = ImageOps.exif_transpose(im)
        if flip == "horizontal":
            im = ImageOps.mirror(im)
        elif flip == "vertical":
            im = ImageOps.flip(im)
        if angle % 360:
            im = im.rotate(-angle, expand=True, resample=Image.BICUBIC,
                           fillcolor=(255, 255, 255, 0) if im.mode == "RGBA" else None)
        return im
    return {"files": _each(ctx, fn)}


@op("image.convert", accepts=IMAGES, max_inputs=100)
def op_convert(ctx: Context):
    """Convert between JPG, PNG, WebP, TIFF, BMP, GIF, AVIF, ICO and PDF."""
    if str(ctx.params.get("format", "")).lower() not in SAVE_FORMATS:
        raise InvalidInput(f"Choose a target format: {', '.join(sorted(SAVE_FORMATS))}.")
    from PIL import ImageOps
    return {"files": _each(ctx, lambda im, _: ImageOps.exif_transpose(im) if ctx.params.get("format") != "gif" else im)}


@op("image.watermark", accepts=IMAGES, max_inputs=100)
def op_watermark(ctx: Context):
    """Tiled or positioned text watermark."""
    from PIL import Image, ImageDraw, ImageFont, ImageOps
    text = str(ctx.params.get("text", "© TrustData"))[:100]
    opacity = int(max(0.05, min(float(ctx.params.get("opacity", 0.3)), 1)) * 255)
    pos = ctx.params.get("position", "tiled")

    def fn(im, _):
        im = ImageOps.exif_transpose(im).convert("RGBA")
        size = max(14, int(min(im.size) / 14))
        try:
            font = ImageFont.truetype("DejaVuSans-Bold.ttf", size)
        except OSError:
            font = ImageFont.load_default(size=size)
        layer = Image.new("RGBA", im.size, (0, 0, 0, 0))
        d = ImageDraw.Draw(layer)
        tw, th = d.textbbox((0, 0), text, font=font)[2:]
        if pos == "tiled":
            tile = Image.new("RGBA", (tw + size * 3, th + size * 3), (0, 0, 0, 0))
            ImageDraw.Draw(tile).text((size, size), text, font=font, fill=(255, 255, 255, opacity),
                                      stroke_width=max(1, size // 20), stroke_fill=(0, 0, 0, opacity // 2))
            tile = tile.rotate(30, expand=True)
            for yy in range(-tile.height, im.height + tile.height, tile.height):
                for xx in range(-tile.width, im.width + tile.width, tile.width):
                    layer.alpha_composite(tile, (max(xx, 0), max(yy, 0))) if xx >= 0 and yy >= 0 else None
        else:
            m = size
            xy = {"bottom-right": (im.width - tw - m, im.height - th - m), "bottom-left": (m, im.height - th - m),
                  "top-left": (m, m), "top-right": (im.width - tw - m, m),
                  "center": ((im.width - tw) // 2, (im.height - th) // 2)}.get(pos, (m, m))
            d.text(xy, text, font=font, fill=(255, 255, 255, opacity), stroke_width=max(1, size // 20),
                   stroke_fill=(0, 0, 0, opacity // 2))
        return Image.alpha_composite(im, layer)
    return {"files": _each(ctx, fn, "-watermarked")}


@op("image.thumbnail", accepts=IMAGES, max_inputs=100)
def op_thumbnail(ctx: Context):
    """Generate square or fitted thumbnails."""
    from PIL import ImageOps
    size = max(16, min(int(ctx.params.get("size", 256)), 2048))
    square = ctx.params.get("square", True)
    def fn(im, _):
        im = ImageOps.exif_transpose(im)
        return ImageOps.fit(im, (size, size)) if square else ImageOps.contain(im, (size, size))
    return {"files": _each(ctx, fn, f"-thumb{size}")}


@op("image.enhance", accepts=IMAGES, max_inputs=100)
def op_enhance(ctx: Context):
    """Auto-contrast, brightness, contrast, saturation, sharpness, denoise."""
    from PIL import ImageEnhance, ImageFilter, ImageOps
    p = ctx.params

    def fn(im, _):
        im = ImageOps.exif_transpose(im)
        base = im.convert("RGB") if im.mode not in ("RGB", "L") else im
        if p.get("auto", True):
            base = ImageOps.autocontrast(base, cutoff=1)
        if p.get("denoise"):
            base = base.filter(ImageFilter.MedianFilter(3))
        for key, cls in (("brightness", ImageEnhance.Brightness), ("contrast", ImageEnhance.Contrast),
                         ("saturation", ImageEnhance.Color), ("sharpness", ImageEnhance.Sharpness)):
            if p.get(key) is not None:
                base = cls(base).enhance(float(p[key]))
        return base
    return {"files": _each(ctx, fn, "-enhanced")}


@op("image.remove_background", accepts=IMAGES)
def op_remove_background(ctx: Context):
    """Remove background. method=solid (flood-fill from borders; for plain backgrounds) or ai (rembg, if installed)."""
    from PIL import Image, ImageDraw, ImageFilter, ImageOps
    method = ctx.params.get("method", "auto")
    src = ctx.one()
    im = ImageOps.exif_transpose(load(src)).convert("RGBA")
    used = None
    if method in ("ai", "auto"):
        try:
            from rembg import remove  # optional MIT dependency, downloads its model on first use
            out = remove(im)
            used = "ai (rembg)"
        except ImportError:
            if method == "ai":
                raise EngineUnavailable("AI background removal (rembg) is not installed on this node.")
    if used is None:
        tol = int(ctx.params.get("tolerance", 30))
        rgb = im.convert("RGB")
        mask = Image.new("L", im.size, 0)
        work = rgb.copy()
        marker = (1, 254, 3)
        corners = [(0, 0), (im.width - 1, 0), (0, im.height - 1), (im.width - 1, im.height - 1)]
        for c in corners:
            if work.getpixel(c) != marker:
                ImageDraw.floodfill(work, c, marker, thresh=tol)
        px_w, px_m = work.load(), mask.load()
        for y in range(im.height):
            for x in range(im.width):
                if px_w[x, y] != marker:
                    px_m[x, y] = 255
        mask = mask.filter(ImageFilter.GaussianBlur(0.8))
        out = im.copy()
        out.putalpha(mask)
        used = "solid-colour flood fill"
        if mask.getbbox() is None:
            raise InvalidInput("No foreground was found; try a lower tolerance.")
    dst = ctx.output(f"{ctx.stem()}-no-bg.png")
    out.save(dst, "PNG", optimize=True)
    return {"method": used, "width": out.width, "height": out.height}


def _quality(im) -> dict:
    from PIL import ImageFilter, ImageStat
    g = im.convert("L")
    if max(g.size) > 1600:
        g.thumbnail((1600, 1600))
    lap = g.filter(ImageFilter.Kernel((3, 3), [0, 1, 0, 1, -4, 1, 0, 1, 0], 1, 128))
    st = ImageStat.Stat(lap)
    sharp = st.var[0]
    bright = ImageStat.Stat(g).mean[0]
    contrast = ImageStat.Stat(g).stddev[0]
    issues = []
    if sharp < 50: issues.append("Image appears blurry or out of focus.")
    if bright < 50: issues.append("Image is underexposed (dark).")
    if bright > 205: issues.append("Image is overexposed (bright).")
    if contrast < 30: issues.append("Low contrast.")
    score = max(0, min(100, round(min(sharp, 600) / 6 * 0.5 + (100 - abs(bright - 128) / 1.28) * 0.25 + min(contrast, 80) / 0.8 * 0.25)))
    return {"sharpness_variance": round(sharp, 1), "mean_brightness": round(bright, 1),
            "contrast_stddev": round(contrast, 1), "score": score, "issues": issues,
            "method": "Heuristic (Laplacian variance, luminance statistics). Not a perceptual AI model."}


@op("image.analyze", accepts=IMAGES)
def op_analyze(ctx: Context):
    """Dimensions, colour mode, DPI, alpha, dominant colours and quality assessment."""
    im = load(ctx.one())
    small = im.convert("RGB")
    small.thumbnail((200, 200))
    q = small.quantize(colors=6, method=2)
    palette = q.getpalette()[:18]
    counts = sorted(q.getcolors(), reverse=True)
    total = sum(c for c, _ in counts)
    dominant = [{"hex": "#%02x%02x%02x" % tuple(palette[i * 3:i * 3 + 3]), "share": round(c / total, 3)}
                for c, i in counts if i * 3 + 2 < len(palette)]
    return {"width": im.width, "height": im.height, "megapixels": round(im.width * im.height / 1e6, 2),
            "mode": im.mode, "format": im.format,
            "dpi": [round(float(v), 2) for v in im.info["dpi"]] if im.info.get("dpi") else None, "has_alpha": "A" in im.getbands(),
            "animated": getattr(im, "is_animated", False), "frames": getattr(im, "n_frames", 1),
            "has_icc_profile": bool(im.info.get("icc_profile")), "dominant_colors": dominant,
            "quality": _quality(im)}


@op("image.compare", accepts=IMAGES, min_inputs=2, max_inputs=2)
def op_compare(ctx: Context):
    """Pixel comparison with a difference heat-map and similarity score."""
    from PIL import Image, ImageChops, ImageOps, ImageStat
    a, b = (ImageOps.exif_transpose(load(p)).convert("RGB") for p in ctx.inputs)
    same_dims = a.size == b.size
    if not same_dims:
        b = b.resize(a.size, Image.LANCZOS)
    diff = ImageChops.difference(a, b)
    stat = ImageStat.Stat(diff)
    mse = sum(v ** 2 for v in stat.rms) / 3
    psnr = 99.0 if mse == 0 else round(10 * math.log10(255 ** 2 / mse), 2)
    gray = diff.convert("L")
    changed = sum(1 for v in gray.getdata() if v > 16)
    heat = ImageOps.autocontrast(gray).convert("RGB")
    red = Image.new("RGB", a.size, (239, 68, 68))
    overlay = Image.composite(red, a.convert("L").convert("RGB"), ImageOps.autocontrast(gray).point(lambda v: 255 if v > 40 else int(v * 4)))
    overlay.save(ctx.output("difference-overlay.png"))
    heat.save(ctx.output("difference-map.png", role="preview"))
    return {"same_dimensions": same_dims, "size_a": list(a.size), "size_b": list(ctx.inputs and load(ctx.inputs[1]).size),
            "psnr_db": psnr, "changed_pixels_percent": round(changed / (a.width * a.height) * 100, 3),
            "identical": mse == 0}
