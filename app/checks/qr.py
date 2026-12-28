"""Read a QR code from an uploaded image, in memory."""
from __future__ import annotations

import io
import warnings

import zxingcpp
from PIL import Image

MAX_PIXELS = 25_000_000
FORMATS = ("PNG", "JPEG", "WEBP", "GIF", "BMP")


class BadImage(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def read_qr(data: bytes) -> list[str]:
    """The text of every QR code in the image (at most 5)."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            image = Image.open(io.BytesIO(data), formats=FORMATS)
            if image.width * image.height > MAX_PIXELS:        # checked before any pixels are unpacked
                raise BadImage("image_too_big")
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
