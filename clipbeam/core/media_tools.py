"""Image post-processing: iPhone HEIC->JPG conversion, EXIF/GPS stripping, and PNG export."""

from __future__ import annotations

import os
from io import BytesIO
from pathlib import Path

from PIL import Image, ImageOps

from clipbeam.core.file_transfer import resolve_unique_path

MAX_DECODE_IMAGE_PIXELS = 40_000_000
Image.MAX_IMAGE_PIXELS = MAX_DECODE_IMAGE_PIXELS

try:
    import pillow_heif  # type: ignore[import-untyped]

    pillow_heif.register_heif_opener()
    HEIF_SUPPORTED = True
except Exception:
    HEIF_SUPPORTED = False

_HEIC_EXTS = frozenset({".heic", ".heif"})
_RASTER_EXTS = frozenset({".jpg", ".jpeg", ".png", ".webp"})


def process_received_image(
    path: Path,
    *,
    convert_heic_to_jpg: bool,
    keep_heic_original: bool,
    strip_exif: bool,
) -> Path:
    """Optionally convert HEIC->JPG and strip EXIF/GPS metadata safely."""
    src = Path(path)
    if not src.is_file():
        return src

    ext = src.suffix.lower()
    if ext in _HEIC_EXTS and convert_heic_to_jpg and HEIF_SUPPORTED:
        try:
            with Image.open(src) as img:
                transposed = ImageOps.exif_transpose(img)
                rgb = transposed.convert("RGB")
                dest = resolve_unique_path(src.parent, f"{src.stem}.jpg")
                save_kwargs: dict = {"format": "JPEG", "quality": 92, "optimize": True}
                if not strip_exif and "exif" in img.info:
                    save_kwargs["exif"] = img.info["exif"]
                rgb.save(dest, **save_kwargs)
            if not keep_heic_original:
                try:
                    src.unlink(missing_ok=True)
                except OSError:
                    pass
            return dest
        except Exception:
            return src

    if strip_exif and ext in _RASTER_EXTS:
        try:
            tmp_path = src.with_name(f".{src.name}.clean.tmp")
            with Image.open(src) as img:
                transposed = ImageOps.exif_transpose(img)
                if ext in (".jpg", ".jpeg"):
                    transposed.convert("RGB").save(tmp_path, format="JPEG", quality=93, optimize=True)
                elif ext == ".png":
                    transposed.save(tmp_path, format="PNG", optimize=True)
                elif ext == ".webp":
                    transposed.save(tmp_path, format="WEBP", quality=92)
            os.replace(tmp_path, src)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except Exception:
                pass
    return src


def image_file_to_png_bytes(path: Path) -> bytes | None:
    """Load a raster or HEIC image file and return RGBA PNG bytes for clipboard copy."""
    src = Path(path)
    if not src.is_file():
        return None
    try:
        with Image.open(src) as img:
            transposed = ImageOps.exif_transpose(img)
            buf = BytesIO()
            transposed.convert("RGBA").save(buf, format="PNG")
            return buf.getvalue()
    except Exception:
        return None
