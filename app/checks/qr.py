"""Read a QR code from an uploaded image, in memory."""
from __future__ import annotations

import io
import threading
import warnings

import zxingcpp
from PIL import Image

MAX_PIXELS = 16_000_000                  # an ordinary phone photo is about 12 million
_two_at_once = threading.Semaphore(2)    # pictures need a lot of memory for a moment
FORMATS = ("PNG", "JPEG", "WEBP", "GIF", "BMP")


class BadImage(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def read_qr(data: bytes) -> list[str]:
    """The text of every QR code in the image (at most 5)."""
    with _two_at_once:
        return _read(data)


def _read(data: bytes) -> list[str]:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            image = Image.open(io.BytesIO(data), formats=FORMATS)
            if image.width * image.height > MAX_PIXELS:        # checked before any pixels are unpacked
                raise BadImage("image_too_big")
            image.draft("L", (2400, 2400))           # large JPEGs are decoded small to begin with
            image.seek(0)
            image = image.convert("L")
    except BadImage:
        raise
    except Exception:
        raise BadImage("not_image") from None
    image.thumbnail((2400, 2400))
    codes = zxingcpp.read_barcodes(image, formats=zxingcpp.BarcodeFormat.QRCode | zxingcpp.BarcodeFormat.MicroQRCode)
    texts = [c.text for c in codes if c.text][:5]
    if not texts:
        raise BadImage("no_qr")
    return texts
