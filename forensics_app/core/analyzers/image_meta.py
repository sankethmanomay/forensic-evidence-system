"""Image analyzer (synopsis 5.7): format, dimensions, mode and EXIF, with GPS in decimal degrees."""

import math
from pathlib import Path

from PIL import ExifTags, Image, TiffImagePlugin

EXIF_IFD = 0x8769
GPS_IFD = 0x8825
MAKER_NOTE = 0x927C  # vendor-specific binary blob: skipped (spec 8.5)
RENAME = {"ISOSpeedRatings": "ISO"}  # friendlier names for a few tags


def dms_to_decimal(dms: tuple, ref: str | None) -> float:
    """EXIF (degrees, minutes, seconds) to decimal degrees; S and W are negative."""
    degrees, minutes, seconds = (float(v) for v in dms)
    value = degrees + minutes / 60 + seconds / 3600
    return round(-value if ref in ("S", "W") else value, 6)


def json_safe(value: object) -> object:
    """EXIF values (rationals, bytes, tuples) as plain JSON values."""
    if isinstance(value, TiffImagePlugin.IFDRational | float):
        number = float(value)
        return None if math.isnan(number) or math.isinf(number) else round(number, 6)
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace").strip("\x00 ")
        return text if text.isprintable() else value.hex()
    if isinstance(value, tuple | list):
        return [json_safe(v) for v in value]
    if isinstance(value, str):
        return value.strip("\x00 ")
    return value


def _named_tags(tags: dict) -> dict:
    """{tag id: value} to {readable name: JSON-safe value}, skipping IFD pointers and MakerNote."""
    out = {}
    for tag, value in tags.items():
        if tag in (EXIF_IFD, GPS_IFD, MAKER_NOTE):
            continue
        name = ExifTags.TAGS.get(tag, f"Tag 0x{tag:04X}")
        out[RENAME.get(name, name)] = json_safe(value)
    return out


def _gps(exif: Image.Exif) -> dict | None:
    """{"lat", "lon"} in decimal degrees, or None if there is no usable GPS position."""
    gps = exif.get_ifd(GPS_IFD)
    try:
        lat = dms_to_decimal(gps[ExifTags.GPS.GPSLatitude], gps.get(ExifTags.GPS.GPSLatitudeRef))
        lon = dms_to_decimal(gps[ExifTags.GPS.GPSLongitude], gps.get(ExifTags.GPS.GPSLongitudeRef))
    except (KeyError, TypeError, ValueError, ZeroDivisionError):
        return None
    return {"lat": lat, "lon": lon}


def analyze(path: Path) -> dict:
    """Describe an image. No EXIF is a valid result (has_exif False). Never raises."""
    try:
        with Image.open(path) as img:
            img.verify()  # finds truncated/corrupt files without decoding every pixel
        with Image.open(path) as img:  # verify() leaves the image unusable, so reopen
            exif = img.getexif()
            tags = {**_named_tags(dict(exif)), **_named_tags(exif.get_ifd(EXIF_IFD))}
            return {
                "ok": True,
                "format": img.format,
                "width": img.width,
                "height": img.height,
                "mode": img.mode,
                "has_exif": bool(tags) or bool(exif.get_ifd(GPS_IFD)),
                "exif": tags,
                "gps": _gps(exif),
            }
    except Exception as exc:  # includes Pillow's DecompressionBombError
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
