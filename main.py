"""
PixelVault: a steganography tool built with Drafter.

Hides an (optionally encrypted) text message or small file inside the least
significant bits (LSBs) of an image's pixels, and reveals it again.

Install:   pip install drafter pillow cryptography
Run:       python main.py

IMPORTANT - what this is and is not:
  * Encryption (AES-256-GCM) protects the CONTENT of the message.
  * LSB hiding only makes the message hard to NOTICE by eye. Statistical
    tools can still detect it. This is an entertainment/learning project,
    not real security.
  * Output is always PNG. If the PNG is re-compressed (social media,
    messaging apps, JPEG conversion) the hidden message is destroyed.

ADVANCED TECHNIQUES USED (not covered in CISC106), each also documented
where it appears in the code:
  * Bitwise operators (&, |, >>, <<, ^) to read/write single bits.
  * bytes / bytearray: raw binary data instead of str.
  * struct: packs numbers into a fixed binary layout (the hidden header).
  * zlib: compresses the message so more fits in the image.
  * hashlib / hmac / os.urandom: password -> key derivation (PBKDF2) and
    random salts/nonces.
  * cryptography (AESGCM): real authenticated encryption.
  * try/except ImportError: the app still runs if `cryptography` is missing.
  * A custom exception class (StegoError) that inherits from Exception.
  * Generator expressions, e.g. bytes(x ^ y for x, y in zip(a, b)).
  * Union types written with `|` (e.g. Picture | None) and typing.Callable.
  * Pillow (PIL): reading and writing pixel data.
"""

import hashlib
import hmac
import io
import os
import struct
import zlib
from dataclasses import dataclass
from typing import Callable

from PIL import Image as PILImage

from drafter import *

# Drafter calls its visual divider component HorizontalRule.
Divider = HorizontalRule

# try/except ImportError: if the optional `cryptography` package is missing,
# we record that fact in a constant instead of crashing.
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.exceptions import InvalidTag
    HAS_AES = True
except ImportError:
    HAS_AES = False


# =============================================================================
# PART 1: STEGANOGRAPHY + ENCRYPTION CORE (no Drafter code in here)
# =============================================================================

METHOD_AES = "AES-256-GCM (recommended)"
METHOD_XOR = "XOR keystream (educational, weak)"
METHOD_NONE = "None (plain text)"

if HAS_AES:
    METHODS = [METHOD_AES, METHOD_XOR, METHOD_NONE]
else:
    METHODS = [METHOD_XOR, METHOD_NONE]

METHOD_IDS = {METHOD_NONE: 0, METHOD_XOR: 1, METHOD_AES: 2}
ID_TO_METHOD = {number: name for name, number in METHOD_IDS.items()}

# Header stored in the first 6 bytes of the hidden data. struct format
# ">BBI" means: big-endian, 1 unsigned byte, 1 unsigned byte, 4-byte unsigned
# int:
#   1 byte  encryption method id
#   1 byte  kind (0 = text, 1 = file)
#   4 bytes length of the body that follows
HEADER_FORMAT = ">BBI"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)  # 6

SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
AES_OVERHEAD = SALT_SIZE + NONCE_SIZE + TAG_SIZE  # 44
XOR_OVERHEAD = SALT_SIZE  # 16

MAX_PIXELS = 25_000_000  # reject absurdly large covers (memory)
KDF_ITERATIONS = 100_000


class StegoError(Exception):
    """Raised for any user-facing problem (bad image, too big, bad password).

    Advanced technique: a custom exception is a class that inherits from the
    built-in Exception class, so we can `except StegoError` separately from
    unexpected errors.
    """


def overhead_for(method: str) -> int:
    """Return the bytes of extra data the chosen encryption method adds."""
    if method == METHOD_AES:
        return AES_OVERHEAD
    if method == METHOD_XOR:
        return XOR_OVERHEAD
    return 0


def capacity_bytes(width: int, height: int, method: str) -> int:
    """Return how many bytes of (compressed) payload fit in an image."""
    total_bits = width * height * 3  # 1 LSB in each of R, G, B
    usable = total_bits // 8 - HEADER_SIZE - overhead_for(method)
    return max(usable, 0)


def pbkdf2_sha256(password: bytes, salt: bytes, iterations: int,
                  length: int = 32) -> bytes:
    """PBKDF2-HMAC-SHA256 key derivation.

    Uses hashlib's version when present, otherwise a pure-Python version
    (some browser Python builds, like Pyodide, ship hashlib without OpenSSL,
    so neither scrypt nor pbkdf2_hmac exist there). Both give identical
    output. The fallback branch can only be run where pbkdf2_hmac is missing,
    so it is not covered by a unit test.
    """
    if hasattr(hashlib, "pbkdf2_hmac"):
        return hashlib.pbkdf2_hmac("sha256", password, salt, iterations,
                                   length)

    # Fallback (length must be <= 32: one SHA-256 block is all we need).
    base_mac = hmac.new(password, digestmod=hashlib.sha256)
    mac = base_mac.copy()
    mac.update(salt + b"\x00\x00\x00\x01")
    block = mac.digest()
    # int.from_bytes turns bytes into one big integer so we can XOR them.
    result = int.from_bytes(block, "big")
    for _ in range(iterations - 1):
        mac = base_mac.copy()
        mac.update(block)
        block = mac.digest()
        result ^= int.from_bytes(block, "big")
    return result.to_bytes(32, "big")[:length]


def derive_key(password: str, salt: bytes) -> bytes:
    """Turn a password and salt into a 32-byte key."""
    return pbkdf2_sha256(password.encode("utf-8"), salt, KDF_ITERATIONS, 32)


def xor_keystream(key: bytes, length: int) -> bytes:
    """Return `length` pseudo-random bytes (SHA-256 in counter mode).

    Educational only; not a vetted cipher.
    """
    stream = bytearray()  # bytearray = a bytes object we can grow
    counter = 0
    while len(stream) < length:
        stream += hashlib.sha256(key + counter.to_bytes(8, "big")).digest()
        counter += 1
    return bytes(stream[:length])


def xor_bytes(data: bytes, stream: bytes) -> bytes:
    """XOR each byte of `data` with the matching byte of `stream`.

    Advanced technique: `^` is the bitwise XOR operator, and the argument to
    bytes() is a generator expression (a loop written inline). XOR-ing twice
    with the same stream gives back the original data.
    """
    return bytes(data_byte ^ stream_byte
                 for data_byte, stream_byte in zip(data, stream))


def pack_plaintext(text: str, file_name: str,
                   file_data: bytes) -> tuple[int, bytes]:
    """Return (kind, compressed_bytes). Compress BEFORE encrypting.

    Encrypted data looks random and cannot be compressed, so compression
    has to happen first.
    """
    if file_data:
        name_bytes = file_name.encode("utf-8")
        # ">H" = 2-byte length prefix so we know where the name ends.
        raw = struct.pack(">H", len(name_bytes)) + name_bytes + file_data
        kind = 1
    else:
        raw = text.encode("utf-8")
        kind = 0
    return kind, zlib.compress(raw, 9)


def unpack_plaintext(kind: int, compressed: bytes) -> tuple[str, str, bytes]:
    """Inverse of pack_plaintext. Return (text, file_name, file_data)."""
    try:
        raw = zlib.decompress(compressed)
    except zlib.error:
        raise StegoError("Hidden data is corrupted (or the wrong password "
                         "was used with a method that cannot detect it).")
    if kind == 1:
        name_length = struct.unpack(">H", raw[:2])[0]
        file_name = raw[2:2 + name_length].decode("utf-8", errors="replace")
        return "", file_name, raw[2 + name_length:]
    return raw.decode("utf-8", errors="replace"), "", b""


def encrypt(data: bytes, password: str, method: str) -> bytes:
    """Encrypt bytes with the chosen method. Return the encrypted body."""
    if method == METHOD_NONE:
        return data
    if not password:
        raise StegoError("This encryption method needs a password.")
    salt = os.urandom(SALT_SIZE)  # random bytes from the operating system
    key = derive_key(password, salt)
    if method == METHOD_XOR:
        return salt + xor_bytes(data, xor_keystream(key, len(data)))
    if method == METHOD_AES:
        if not HAS_AES:
            raise StegoError("AES needs the 'cryptography' package "
                             "(pip install cryptography).")
        nonce = os.urandom(NONCE_SIZE)
        return salt + nonce + AESGCM(key).encrypt(nonce, data, None)
    raise StegoError("Unknown encryption method.")


def decrypt(body: bytes, password: str, method: str) -> bytes:
    """Inverse of encrypt()."""
    if method == METHOD_NONE:
        return body
    if not password:
        raise StegoError("This image was encrypted. Enter the password.")
    salt, rest = body[:SALT_SIZE], body[SALT_SIZE:]
    key = derive_key(password, salt)
    if method == METHOD_XOR:
        return xor_bytes(rest, xor_keystream(key, len(rest)))
    if method == METHOD_AES:
        if not HAS_AES:
            raise StegoError("AES needs the 'cryptography' package "
                             "(pip install cryptography).")
        nonce, ciphertext = rest[:NONCE_SIZE], rest[NONCE_SIZE:]
        try:
            return AESGCM(key).decrypt(nonce, ciphertext, None)
        except InvalidTag:
            raise StegoError("Wrong password, or the image was modified "
                             "after embedding.")
    raise StegoError("Unknown encryption method.")


def write_bits(pixel_bytes: bytearray, data: bytes) -> None:
    """Write `data` into the LSBs of `pixel_bytes`, MSB first (in place).

    Advanced technique: bitwise operators. `(byte >> shift) & 1` isolates one
    bit of the byte; `& 0xFE` clears a pixel value's last bit; `| bit` sets
    it to our bit.
    """
    if len(data) * 8 > len(pixel_bytes):
        raise StegoError("Not enough room in the image.")
    index = 0
    for byte in data:
        for shift in range(7, -1, -1):
            bit = (byte >> shift) & 1
            pixel_bytes[index] = (pixel_bytes[index] & 0xFE) | bit
            index += 1


def read_bits(pixel_bytes: bytes, start_byte: int, count_bytes: int) -> bytes:
    """Read `count_bytes` bytes out of the LSBs, from byte `start_byte`.

    Advanced technique: `<<` shifts the value left to make room, and
    `pixel & 1` reads the last bit of a pixel value.
    """
    recovered = bytearray()
    index = start_byte * 8
    for _ in range(count_bytes):
        value = 0
        for _ in range(8):
            value = (value << 1) | (pixel_bytes[index] & 1)
            index += 1
        recovered.append(value)
    return bytes(recovered)


def embed(image: PILImage.Image, text: str, file_name: str,
          file_data: bytes, password: str, method: str) -> PILImage.Image:
    """Hide a message/file in a PIL image. Return a new RGB PIL image."""
    rgb = image.convert("RGB")
    kind, packed = pack_plaintext(text, file_name, file_data)
    body = encrypt(packed, password, method)

    room = capacity_bytes(rgb.width, rgb.height, method) + overhead_for(method)
    if len(body) > room:
        over = len(body) - room
        raise StegoError(f"Payload is {over} bytes too large for this image "
                         f"({len(body)} needed, {room} available). "
                         f"Use a bigger image or a shorter message.")

    header = struct.pack(HEADER_FORMAT, METHOD_IDS[method], kind, len(body))
    pixels = bytearray(rgb.tobytes())
    write_bits(pixels, header + body)
    return PILImage.frombytes("RGB", rgb.size, bytes(pixels))


def extract(image: PILImage.Image, password: str) -> tuple[str, str, bytes]:
    """Recover (text, file_name, file_data) from a PIL image."""
    rgb = image.convert("RGB")
    pixels = rgb.tobytes()
    if len(pixels) < HEADER_SIZE * 8:
        raise StegoError("Image is too small to contain a hidden message.")

    header = read_bits(pixels, 0, HEADER_SIZE)
    method_id, kind, body_length = struct.unpack(HEADER_FORMAT, header)
    max_body = len(pixels) // 8 - HEADER_SIZE
    if (method_id not in ID_TO_METHOD or kind not in (0, 1)
            or body_length > max_body):
        raise StegoError("No hidden message found in this image.")

    body = read_bits(pixels, HEADER_SIZE, body_length)
    packed = decrypt(body, password, ID_TO_METHOD[method_id])
    return unpack_plaintext(kind, packed)


def to_png_bytes(image: PILImage.Image) -> bytes:
    """Return the PNG file bytes of a PIL image."""
    buffer = io.BytesIO()  # an in-memory file
    image.save(buffer, format="PNG")
    return buffer.getvalue()


# =============================================================================
# PART 2: DRAFTER APP
# =============================================================================

@dataclass
class Payload:
    """One embedding job in the batch."""
    message: str
    image: Picture
    encryption_method: str
    password: str
    file_name: str
    file_data: bytes
    result: Picture | None
    status: str


@dataclass
class State:
    """Everything the site remembers between pages."""
    encryption_method: str
    image: Picture | None
    message: str
    password: str
    file_name: str
    file_data: bytes
    payloads: list[Payload]
    error: str
    extracted_text: str
    extracted_file_name: str
    extracted_file_data: bytes


def blank_state() -> State:
    """Return a fresh State for a new visitor."""
    return State(METHODS[0], None, "", "", "", b"", [], "", "", "", b"")


# ----------------------------- helper functions ------------------------------

def clear_draft(state: State) -> None:
    """Reset the in-progress message fields (not the queue of payloads)."""
    state.image = None
    state.message = ""
    state.password = ""
    state.file_name = ""
    state.file_data = b""


def measure_payload(image: Picture, method: str, message: str,
                    file_name: str, file_data: bytes) -> tuple[int, int]:
    """Return (bytes used, bytes available) for this content and image."""
    pil_image = image.to_pil()
    capacity = capacity_bytes(pil_image.width, pil_image.height, method)
    _, packed = pack_plaintext(message, file_name, file_data)
    return len(packed), capacity


def storage_status(used: int, capacity: int) -> str:
    """Describe in words how full the image is."""
    if used > capacity:
        return f"Your message is {used - capacity} bytes over the limit."
    return f"Your content uses approximately {used} of {capacity} bytes."


def read_attachment(state: State,
                    attachment: DrafterBinaryFile | None) -> tuple[str, bytes]:
    """Return (file_name, file_data): the new upload, else the saved file."""
    if attachment is not None and len(attachment.content) > 0:
        return attachment.filename, attachment.content
    return state.file_name, state.file_data


def find_payload_problem(state: State, message: str, file_name: str,
                         file_data: bytes, password: str) -> str:
    """Return a user-facing reason the content can't be queued, or ''."""
    if not file_data and not message.strip():
        return "Please enter a message or attach a file."
    if state.image is None:
        return "Please upload an image first."
    if state.encryption_method != METHOD_NONE and not password:
        return "Please enter a password to protect your message."
    used, capacity = measure_payload(state.image, state.encryption_method,
                                     message, file_name, file_data)
    if used > capacity:
        return (f"Your content is {used - capacity} bytes too large for this "
                "image. Try a larger image or a smaller message.")
    return ""


def pending_summary(payload: Payload) -> str:
    """Describe one queued payload in a short line."""
    if payload.file_name:
        what = f"file '{payload.file_name}'"
    else:
        what = "text message"
    return f"{what} ({payload.encryption_method})"


def matches_original(payload: Payload, text: str, name: str,
                     data: bytes) -> bool:
    """Return True if what was read back equals what was embedded."""
    if payload.file_data:
        return (text == "" and name == payload.file_name
                and data == payload.file_data)
    return text == payload.message and not name and not data


def embed_and_verify(payload: Payload) -> Picture:
    """Embed the payload, re-read the PNG to check it, return the image."""
    result = embed(payload.image.to_pil(), payload.message,
                   payload.file_name, payload.file_data,
                   payload.password, payload.encryption_method)
    png = to_png_bytes(result)
    reloaded = PILImage.open(io.BytesIO(png))
    text, name, data = extract(reloaded, payload.password)
    if not matches_original(payload, text, name, data):
        raise StegoError("Verification failed. The saved image "
                         "could not be read back correctly.")
    return Picture(png)


def process_payload(payload: Payload) -> None:
    """Run embed_and_verify and record success or failure on the payload."""
    try:
        payload.result = embed_and_verify(payload)
        payload.status = "done"
    except Exception as problem:  # any failure becomes a message for the user
        payload.status = f"Failed: {problem}"


def payload_section(number: int, payload: Payload) -> list:
    """Return the page content that shows one processed payload."""
    content = [
        Header(f"Image {number}", 2),
        f"Encryption: {payload.encryption_method}",
        Divider(),
    ]
    if payload.status == "done":
        content.extend([
            Image(payload.result, width=400),
            "Your hidden content was successfully verified.",
            Download(f"Download PNG #{number}", f"hidden_{number}.png",
                     payload.result),
            Divider(),
        ])
    else:
        content.append(payload.status)
    return content


def pending_section(payloads: list[Payload]) -> list:
    """Return the home-page block listing queued payloads (or nothing)."""
    if not payloads:
        return []
    content = [
        Divider(),
        Header("Your pending images"),
        f"You have {len(payloads)} message(s) waiting to be embedded.",
    ]
    for number, payload in enumerate(payloads, start=1):
        content.append(f"{number}. {pending_summary(payload)}")
    content.append(Button("Create my images", image_output))
    return content


def recovered_section(name: str, text: str, data: bytes) -> list:
    """Return the page content showing a recovered file or message."""
    if name:
        # basename strips any folder parts so a hostile name can't escape.
        safe_name = os.path.basename(name) or "extracted_file"
        return [
            Header("Recovered file"),
            f"Filename: {safe_name}",
            f"File size: {len(data)} bytes",
            Download("Download recovered file", safe_name, data,
                     content_type="application/octet-stream"),
        ]
    return [Header("Your recovered message"), Pre(text)]


# ---------------------------------- routes -----------------------------------

@route
def index(state: State) -> Page:
    """Home page: choose to hide or reveal; shows any queued images."""
    content = [
        Header("PixelVault"),
        Header("Hide messages inside images."),
        "A simple way to hide private messages and small files inside "
        "ordinary images.",
        Divider(),

        Header("What would you like to do?"),
        Button("🔒 Hide a Message", encryption_method_select),
        Button("🔍 Reveal a Message", extract_input),
        Divider(),

        Header("How does it work?"),
        "1. Choose an image.",
        "2. Write a message or upload a file.",
        "3. Choose an encryption method.",
        "4. Download your image with the hidden content.",
        Divider(),

        Header("Your privacy matters"),
        "Your message is hidden inside the image's pixel data. "
        "Optional encryption adds another layer of protection.",
        Pre(
            "Important: This is an educational steganography tool. "
            "Hidden messages may be detectable through statistical "
            "analysis. Always use AES-256-GCM when encryption is needed.",
            style="white-space: pre-wrap; overflow-wrap: anywhere;"
        ),
    ]
    content.extend(pending_section(state.payloads))
    return Page(state, content)


@route
def encryption_method_select(state: State) -> Page:
    """Step 1: pick an encryption method."""
    return Page(state, [
        Header("Step 1 of 3: Choose your protection"),
        "How would you like to protect your message?",
        Divider(),

        Header("AES-256-GCM"),
        "Recommended. Strong encryption that protects your message "
        "and detects incorrect passwords or modifications.",

        Header("XOR"),
        "Educational option. Uses a basic XOR keystream and is NOT "
        "secure for real-world use.",

        Header("No encryption"),
        "Your message will be hidden without a password.",
        Divider(),

        SelectBox("method", METHODS, state.encryption_method),
        Button("Continue", save_method),
        Button("Back to Home", index),
    ])


@route
def save_method(state: State, method: str) -> Page:
    """Save the chosen encryption method, then go to the image step."""
    if method not in METHODS:
        state.error = "Please select a valid encryption method."
        return error_route(state)

    state.encryption_method = method
    return image_input(state)


@route
def image_input(state: State) -> Page:
    """Step 2: upload the cover image."""
    return Page(state, [
        Header("Step 2 of 3: Choose an image"),
        "Select the image that will carry your hidden message.",
        Divider(),

        Header("Upload your cover image"),
        "Choose a PNG, JPEG, or other supported image format.",
        "Your finished image will always be saved as PNG.",
        FileUpload("upload", accept="image/*"),
        Divider(),

        Button("Continue", save_image),
        Button("Go Back", encryption_method_select),
    ])


@route
def save_image(state: State, upload: Picture | None) -> Page:
    """Validate and save the uploaded cover image."""
    if upload is None:
        state.error = "Please select an image before continuing."
        return error_route(state)

    try:
        pil_image = upload.to_pil()
    except Exception:
        state.error = "We couldn't open that image. Please try another file."
        return error_route(state)

    if pil_image.width * pil_image.height > MAX_PIXELS:
        state.error = ("This image is too large. Please choose an image "
                       "smaller than 25 megapixels.")
        return error_route(state)

    capacity = capacity_bytes(pil_image.width, pil_image.height,
                              state.encryption_method)
    if capacity < 1:
        state.error = "This image is too small to store a message."
        return error_route(state)

    state.image = Picture(pil_image.convert("RGB"))
    state.file_name = ""
    state.file_data = b""
    return message_input(state)


@route
def message_input(state: State) -> Page:
    """Step 3: enter the message/file/password and see storage capacity."""
    if state.image is None:
        state.error = "Please upload an image first."
        return error_route(state)

    used, capacity = measure_payload(state.image, state.encryption_method,
                                     state.message, state.file_name,
                                     state.file_data)
    return Page(state, [
        Header("Step 3 of 3: Add your message"),
        "Your image is ready. Now decide what you want to hide.",
        Divider(),

        Header("Image preview"),
        Image(state.image, width=400),
        f"Selected encryption: {state.encryption_method}",
        Divider(),

        Header("Write your message"),
        "Type the text you want to hide inside your image.",
        TextArea("message", state.message),
        Divider(),

        Header("Or attach a file"),
        "Optional: Upload a small file instead of hiding text.",
        FileUpload("attachment"),
        Divider(),

        Header("Password protection"),
        "Enter a password if your selected encryption method "
        "requires one. You will need the same password to reveal "
        "your message later.",
        TextBox("password", state.password, kind="password"),
        Divider(),

        Header("Storage capacity"),
        storage_status(used, capacity),
        Meter(min(used, capacity), min=0, max=max(capacity, 1)),

        Button("Check storage capacity", check_capacity),
        Button("Add to my images", add_payload),
        Button("Choose another image", image_input),
    ])


@route
def check_capacity(state: State, message: str,
                   attachment: DrafterBinaryFile | None,
                   password: str) -> Page:
    """Save the form fields and redisplay the capacity meter."""
    state.message = message
    state.password = password
    state.file_name, state.file_data = read_attachment(state, attachment)
    return message_input(state)


@route
def add_payload(state: State, message: str,
                attachment: DrafterBinaryFile | None, password: str) -> Page:
    """Validate the form and add the content to the processing queue."""
    state.message = message
    state.password = password
    file_name, file_data = read_attachment(state, attachment)

    problem = find_payload_problem(state, message, file_name, file_data,
                                   password)
    if problem:
        state.error = problem
        return error_route(state)

    state.payloads.append(Payload(message, state.image,
                                  state.encryption_method, password,
                                  file_name, file_data, None, "queued"))
    clear_draft(state)

    return Page(state, [
        Header("Your message is ready!"),
        "Your content has been added to the processing queue.",
        f"Messages waiting: {len(state.payloads)}",
        Divider(),

        Button("Add another message", encryption_method_select),
        Button("Create my hidden images", image_output),
        Button("Return Home", index),
    ])


@route
def image_output(state: State) -> Page:
    """Embed every queued payload and show download links."""
    if not state.payloads:
        state.error = "There are no messages waiting to be embedded."
        return error_route(state)

    content = [
        Header("Your hidden images"),
        "Your images have been processed. Download each PNG below.",
        Divider(),
    ]
    for number, payload in enumerate(state.payloads, start=1):
        if payload.status != "done":  # don't redo finished work on reload
            process_payload(payload)
        content.extend(payload_section(number, payload))

    content.extend([
        Header("Important reminder"),
        "Always send the finished PNG as a file or document. "
        "Do not convert it to JPEG or send it through services "
        "that compress images, because this can destroy the "
        "hidden information.",
        Button("Finish", finished),
    ])
    return Page(state, content)


@route
def finished(state: State) -> Page:
    """Clear the queue and say goodbye."""
    state.payloads = []
    clear_draft(state)

    return Page(state, [
        Header("All finished!"),
        "Your hidden images are ready. Keep your password safe "
        "and remember that the original image should not be "
        "shared alongside the modified image.",
        Button("Start Again", index),
    ])


@route
def extract_input(state: State) -> Page:
    """Ask for the image and password to reveal a hidden message."""
    return Page(state, [
        Header("Reveal a hidden message"),
        "Upload an image created with PixelVault to recover "
        "its hidden message or file.",
        Divider(),

        Header("Select your image"),
        FileUpload("upload", accept="image/png"),
        Divider(),

        Header("Enter your password"),
        "If the image was encrypted, enter the original password. "
        "Leave blank if encryption was not used.",
        TextBox("password", "", kind="password"),

        Button("Reveal Hidden Content", extract_result),
        Button("Back to Home", index),
    ])


@route
def extract_result(state: State, upload: Picture | None,
                   password: str) -> Page:
    """Extract the hidden content from the upload and display it."""
    if upload is None:
        state.error = "Please upload an image first."
        return error_route(state)

    try:
        text, name, data = extract(upload.to_pil(), password)
    except StegoError as problem:
        state.error = str(problem)
        return error_route(state)

    state.extracted_text = text
    state.extracted_file_name = name
    state.extracted_file_data = data

    content = [Header("Hidden content successfully recovered!"), Divider()]
    content.extend(recovered_section(name, text, data))
    content.extend([
        Divider(),
        Button("Reveal another image", extract_input),
        Button("Return Home", index),
    ])
    return Page(state, content)


@route
def error_route(state: State) -> Page:
    """Show the saved error message once, then clear it."""
    message = state.error
    state.error = ""

    return Page(state, [
        Header("Something went wrong"),
        message,
        Divider(),
        "Please check your input and try again.",
        Button("Return Home", index),
    ])


# =============================================================================
# UNIT TESTS
# Routes that take a file upload (FileUpload -> DrafterBinaryFile) are tested
# with `None` (no upload) or with a Picture, because a real uploaded file
# can't be created outside the browser. The pure-Python fallback in
# pbkdf2_sha256 can't run where hashlib.pbkdf2_hmac exists, so it's untested.
# =============================================================================

def make_test_picture(width: int = 64, height: int = 64) -> Picture:
    """Return a small all-white Picture for tests."""
    return Picture(PILImage.new("RGB", (width, height), "white"))


def make_test_state(method: str = METHOD_NONE, size: int = 64) -> State:
    """Return a State that already has a cover image chosen."""
    state = blank_state()
    state.encryption_method = method
    state.image = make_test_picture(size, size)
    return state


def make_test_payload() -> Payload:
    """Return a queued Payload for tests."""
    return Payload("hello", make_test_picture(), METHOD_NONE, "", "", b"",
                   None, "queued")


def raises_stego_error(function: Callable, *arguments) -> bool:
    """Return True if calling function(*arguments) raises StegoError."""
    try:
        function(*arguments)
    except StegoError:
        return True
    return False


# --- core helpers ---
# Note: Drafter's assert_equal can't compare bytes objects, so tests on bytes
# compare with == and assert that the result is True.
assert_equal(overhead_for(METHOD_NONE), 0)
assert_equal(overhead_for(METHOD_XOR), 16)
assert_equal(overhead_for(METHOD_AES), 44)
assert_equal(capacity_bytes(100, 100, METHOD_NONE), 3744)
assert_equal(capacity_bytes(100, 100, METHOD_XOR), 3728)
assert_equal(capacity_bytes(1, 1, METHOD_NONE), 0)
assert_equal(len(pbkdf2_sha256(b"pw", b"salt", 1)), 32)
assert_equal(pbkdf2_sha256(b"pw", b"salt", 1)
             == pbkdf2_sha256(b"pw", b"salt", 1), True)
assert_equal(len(xor_keystream(b"key", 70)), 70)
assert_equal(xor_bytes(b"\x01\x02", b"\x03\x03") == b"\x02\x01", True)
assert_equal(xor_bytes(xor_bytes(b"abc", b"xyz"), b"xyz") == b"abc", True)

# --- bit writing/reading ---
_bits = bytearray(64)
write_bits(_bits, b"Hi")
assert_equal(read_bits(bytes(_bits), 0, 2) == b"Hi", True)
assert_equal(raises_stego_error(write_bits, bytearray(8), b"ab"), True)

# --- packing ---
_kind, _packed = pack_plaintext("hello", "", b"")
assert_equal(_kind, 0)
assert_equal(unpack_plaintext(_kind, _packed) == ("hello", "", b""), True)
_kind, _packed = pack_plaintext("", "a.txt", b"data")
assert_equal(_kind, 1)
assert_equal(unpack_plaintext(_kind, _packed) == ("", "a.txt", b"data"), True)
assert_equal(raises_stego_error(unpack_plaintext, 0, b"not zlib"), True)

# --- encryption ---
assert_equal(encrypt(b"abc", "", METHOD_NONE) == b"abc", True)
assert_equal(decrypt(b"abc", "", METHOD_NONE) == b"abc", True)
assert_equal(raises_stego_error(encrypt, b"abc", "", METHOD_XOR), True)
assert_equal(raises_stego_error(decrypt, b"x" * 20, "", METHOD_XOR), True)
assert_equal(decrypt(encrypt(b"secret", "pw", METHOD_XOR), "pw", METHOD_XOR)
             == b"secret", True)
if HAS_AES:
    assert_equal(decrypt(encrypt(b"secret", "pw", METHOD_AES), "pw",
                         METHOD_AES) == b"secret", True)
    assert_equal(raises_stego_error(
        decrypt, encrypt(b"secret", "pw", METHOD_AES), "bad", METHOD_AES),
        True)

# --- embed / extract ---
_white = PILImage.new("RGB", (64, 64), "white")
_with_text = embed(_white, "hi", "", b"", "", METHOD_NONE)
assert_equal(extract(_with_text, "") == ("hi", "", b""), True)
_with_file = embed(_white, "", "a.txt", b"data", "", METHOD_NONE)
assert_equal(extract(_with_file, "") == ("", "a.txt", b"data"), True)
assert_equal(raises_stego_error(extract, _white, ""), True)
assert_equal(raises_stego_error(
    embed, PILImage.new("RGB", (8, 8)), "", "big.bin", os.urandom(200), "",
    METHOD_NONE), True)
assert_equal(to_png_bytes(_white)[:4] == b"\x89PNG", True)

# --- app helpers ---
assert_equal(storage_status(5, 10),
             "Your content uses approximately 5 of 10 bytes.")
assert_equal(storage_status(15, 10),
             "Your message is 5 bytes over the limit.")
assert_equal(read_attachment(blank_state(), None) == ("", b""), True)
assert_equal(pending_summary(make_test_payload()),
             "text message (None (plain text))")
assert_equal(matches_original(make_test_payload(), "hello", "", b""), True)
assert_equal(matches_original(make_test_payload(), "nope", "", b""), False)
assert_equal(pending_section([]), [])
assert_equal(find_payload_problem(blank_state(), " ", "", b"", ""),
             "Please enter a message or attach a file.")
assert_equal(find_payload_problem(blank_state(), "hi", "", b"", ""),
             "Please upload an image first.")
assert_equal(find_payload_problem(make_test_state(METHOD_XOR), "hi", "", b"",
                                  ""),
             "Please enter a password to protect your message.")
assert_equal(find_payload_problem(make_test_state(), "hi", "", b"", ""), "")
assert_equal(find_payload_problem(make_test_state(size=8),
                                  os.urandom(100).hex(), "", b"", "")[:16],
             "Your content is ")
_draft = make_test_state()
_draft.message = "x"
clear_draft(_draft)
assert_equal(_draft.image is None and _draft.message == "", True)
_done = make_test_payload()
process_payload(_done)
assert_equal(_done.status, "done")

# --- routes ---
assert_equal(index(blank_state()).state == blank_state(), True)
_busy = blank_state()
_busy.payloads.append(make_test_payload())
assert_equal(len(index(_busy).content) > len(index(blank_state()).content),
             True)
assert_equal(encryption_method_select(blank_state()).state == blank_state(), True)
assert_equal(save_method(blank_state(), METHOD_NONE).state.encryption_method,
             METHOD_NONE)
assert_equal(save_method(blank_state(), "bogus").content[1],
             "Please select a valid encryption method.")
assert_equal(image_input(blank_state()).state == blank_state(), True)
assert_equal(save_image(blank_state(), None).content[1],
             "Please select an image before continuing.")
assert_equal(save_image(blank_state(), make_test_picture(1, 1)).content[1],
             "This image is too small to store a message.")
assert_equal(save_image(blank_state(), make_test_picture()).state.image
             is not None, True)
assert_equal(message_input(blank_state()).content[1],
             "Please upload an image first.")
assert_equal(message_input(make_test_state()).state.encryption_method,
             METHOD_NONE)
_checked = check_capacity(make_test_state(), "hello", None, "pw").state
assert_equal(_checked.message, "hello")
assert_equal(_checked.password, "pw")
assert_equal(add_payload(make_test_state(), "", None, "").content[1],
             "Please enter a message or attach a file.")
assert_equal(add_payload(blank_state(), "hi", None, "").content[1],
             "Please upload an image first.")
assert_equal(add_payload(make_test_state(METHOD_XOR), "hi", None, "")
             .content[1], "Please enter a password to protect your message.")
_added = add_payload(make_test_state(), "hello", None, "").state
assert_equal(len(_added.payloads), 1)
assert_equal(_added.payloads[0].status, "queued")
assert_equal(_added.image is None and _added.message == "", True)
assert_equal(image_output(blank_state()).content[1],
             "There are no messages waiting to be embedded.")
_queued = blank_state()
_queued.payloads.append(make_test_payload())
assert_equal(image_output(_queued).state.payloads[0].status, "done")
assert_equal(finished(_queued).state.payloads, [])
assert_equal(extract_input(blank_state()).state == blank_state(), True)
assert_equal(extract_result(blank_state(), None, "").content[1],
             "Please upload an image first.")
assert_equal(extract_result(blank_state(), make_test_picture(), "").content[1],
             "No hidden message found in this image.")
_hidden = Picture(to_png_bytes(embed(_white, "secret", "", b"", "",
                                     METHOD_NONE)))
assert_equal(extract_result(blank_state(), _hidden, "").state.extracted_text,
             "secret")
_failing = blank_state()
_failing.error = "boom"
assert_equal(error_route(_failing).content[1], "boom")
assert_equal(_failing.error, "")


# =============================================================================
# SITE SETUP + START
# =============================================================================

set_website_title("PixelVault | Image Message Hider")
set_site_information(
    author="Ethan Montellese",
    description="PixelVault hides encrypted text messages and small files "
                "inside PNG images using least-significant-bit "
                "steganography, and reveals them again.",
    sources=[
        "https://pillow.readthedocs.io/",
        "https://cryptography.io/",
        "https://docs.python.org/3/library/struct.html",
    ],
    planning=["Copy of CS1 Final Project 1_ Design(1).docx"],  # TODO: match your uploaded file name
    links=["https://github.com/GitCat3/stego-app"],
)
hide_debug_information()

start_server(blank_state())