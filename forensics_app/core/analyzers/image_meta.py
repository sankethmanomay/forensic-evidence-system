"""Image metadata analyzer: format, dimensions, mode and key EXIF fields incl. GPS."""

from pathlib import Path

from PIL import ExifTags, Image

TAGS = ExifTags.Base
GPS = ExifTags.GPS


def dms_to_decimal(dms, ref: str) -> float:
    """Convert EXIF (degrees, minutes, seconds) to decimal degrees; S and W are negative."""
    degrees, minutes, seconds = (float(v) for v in dms)
    value = degrees + minutes / 60 + seconds / 3600
    return round(-value if ref in ("S", "W") else value, 6)


def _text(value) -> str | None:
    """EXIF strings can be bytes or padded with NULs; return clean text or None."""
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    return str(value).strip("\x00 ") or None


def _gps(exif: Image.Exif) -> dict | None:
    """Return {"latitude", "longitude"} in decimal degrees, or None if GPS is absent."""
    gps = exif.get_ifd(TAGS.GPSInfo)
    try:
        lat = dms_to_decimal(gps[GPS.GPSLatitude], _text(gps[GPS.GPSLatitudeRef]))
        lon = dms_to_decimal(gps[GPS.GPSLongitude], _text(gps[GPS.GPSLongitudeRef]))
    except (KeyError, TypeError, ValueError, ZeroDivisionError):
        return None
    return {"latitude": lat, "longitude": lon}


def _exif_fields(exif: Image.Exif) -> dict:
    """Pick the fields CLAUDE.md asks for, as plain JSON-safe values."""
    sub_ifd = exif.get_ifd(TAGS.ExifOffset)  # DateTimeOriginal lives in the Exif sub-IFD
    return {
        "make": _text(exif.get(TAGS.Make)),
        "model": _text(exif.get(TAGS.Model)),
        "software": _text(exif.get(TAGS.Software)),
        "datetime": _text(sub_ifd.get(TAGS.DateTimeOriginal) or exif.get(TAGS.DateTime)),
        "gps": _gps(exif),
    }


def analyze(path: Path) -> dict:
    """Describe an image. Never raises: problems are returned as {"ok": False, "error": ...}."""
    try:
        with Image.open(path) as img:
            img.verify()  # detects truncated/corrupt files without decoding all pixels
        with Image.open(path) as img:  # verify() leaves the image unusable, so reopen
            exif = img.getexif()
            return {
                "ok": True,
                "format": img.format,
                "width": img.width,
                "height": img.height,
                "mode": img.mode,
                "exif": _exif_fields(exif) if exif else {},
            }
    except Exception as exc:  # includes Pillow's DecompressionBombError
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
