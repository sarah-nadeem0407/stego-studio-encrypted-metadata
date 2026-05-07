# metadata_stego_suit.py
# Stego Studio — Encrypt text and hide it in JPEG/MP3/MP4 metadata
# Colorful, simple UI using ttkbootstrap. CLI supported.

import os
import base64
import argparse
import tkinter as tk
from tkinter import filedialog
from tkinter import messagebox

# UI
import ttkbootstrap as tb
from ttkbootstrap.constants import *

# Crypto / media libs
from cryptography.fernet import Fernet
from PIL import Image
import piexif
from mutagen.id3 import ID3, ID3NoHeaderError, TXXX
from mutagen.mp4 import MP4


# -----------------------------
# Crypto helpers
# -----------------------------
def generate_key_to_file(path: str) -> bytes:
    key = Fernet.generate_key()
    with open(path, "wb") as f:
        f.write(key)
    return key


def load_key_from_file(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def fernet_encrypt(key: bytes, plaintext: str) -> bytes:
    return Fernet(key).encrypt(plaintext.encode("utf-8"))


def fernet_decrypt(key: bytes, ciphertext: bytes) -> str:
    return Fernet(key).decrypt(ciphertext).decode("utf-8")


# -----------------------------
# JPEG (EXIF UserComment)
# -----------------------------
_EXIF_UC_MARKER = b"ASCII\x00\x00\x00"  # EXIF UserComment marker


def jpeg_embed_message(cover_path: str, out_path: str, ciphertext_b64: bytes) -> None:
    img = Image.open(cover_path)
    exif_dict = {"0th": {}, "Exif": {}, "GPS": {}, "1st": {}, "thumbnail": None}
    if "exif" in img.info:
        try:
            exif_dict = piexif.load(img.info["exif"])
        except Exception:
            pass
    exif_dict["Exif"][piexif.ExifIFD.UserComment] = _EXIF_UC_MARKER + ciphertext_b64
    exif_bytes = piexif.dump(exif_dict)
    img.save(out_path, "jpeg", exif=exif_bytes)


def jpeg_extract_message(stego_path: str) -> bytes:
    img = Image.open(stego_path)
    if "exif" not in img.info:
        raise ValueError("No EXIF present")
    exif_dict = piexif.load(img.info["exif"])
    tag = piexif.ExifIFD.UserComment
    if tag not in exif_dict["Exif"]:
        raise ValueError("EXIF UserComment not found")
    raw = exif_dict["Exif"][tag]
    if not isinstance(raw, (bytes, bytearray)) or len(raw) <= 8:
        raise ValueError("UserComment too short or invalid")
    return raw[8:]  # strip ASCII marker → base64 payload


# -----------------------------
# MP3 (ID3 TXXX frame)
# -----------------------------
_TXXX_DESC = "STEGOMSG"


def mp3_embed_message(cover_path: str, out_path: str, ciphertext_b64: bytes) -> None:
    # Copy first so source is never mutated
    if os.path.abspath(cover_path) != os.path.abspath(out_path):
        with open(cover_path, "rb") as src, open(out_path, "wb") as dst:
            dst.write(src.read())
    try:
        id3 = ID3(out_path)
    except ID3NoHeaderError:
        id3 = ID3()
    id3.add(TXXX(encoding=3, desc=_TXXX_DESC, text=[ciphertext_b64.decode("ascii")]))
    id3.save(out_path)


def mp3_extract_message(stego_path: str) -> bytes:
    try:
        id3 = ID3(stego_path)
    except ID3NoHeaderError:
        raise ValueError("No ID3 header present")
    for fr in id3.getall("TXXX"):
        if getattr(fr, "desc", "") == _TXXX_DESC and fr.text:
            return fr.text[0].encode("ascii")
    raise ValueError("STEGOMSG TXXX frame not found")


# -----------------------------
# MP4/M4A/MOV (freeform tag)
# -----------------------------
_MP4_FREEFORM_KEY = "----:com.apple.iTunes:STEGOMSG"


def mp4_embed_message(cover_path: str, out_path: str, ciphertext_b64: bytes) -> None:
    if os.path.abspath(cover_path) != os.path.abspath(out_path):
        with open(cover_path, "rb") as src, open(out_path, "wb") as dst:
            dst.write(src.read())
    mp4 = MP4(out_path)
    mp4[_MP4_FREEFORM_KEY] = [ciphertext_b64]  # list[bytes]
    mp4.save()


def mp4_extract_message(stego_path: str) -> bytes:
    mp4 = MP4(stego_path)
    if _MP4_FREEFORM_KEY not in mp4.tags:
        raise ValueError("Freeform MP4 tag not found")
    values = mp4.tags[_MP4_FREEFORM_KEY]
    if not values or not isinstance(values[0], (bytes, bytearray)):
        raise ValueError("Freeform tag empty/invalid")
    return values[0]


# -----------------------------
# High-level API
# -----------------------------
def embed_auto(cover_path: str, out_path: str, key_path: str, message: str) -> None:
    if not os.path.exists(key_path):
        raise FileNotFoundError("Key file not found")
    if not os.path.exists(cover_path):
        raise FileNotFoundError("Input file not found")
    if not message:
        raise ValueError("Secret message is empty")

    key = load_key_from_file(key_path)
    cipher = fernet_encrypt(key, message)
    b64 = base64.b64encode(cipher)

    ext = os.path.splitext(cover_path)[1].lower()
    if ext in [".jpg", ".jpeg"]:
        jpeg_embed_message(cover_path, out_path, b64)
    elif ext == ".mp3":
        mp3_embed_message(cover_path, out_path, b64)
    elif ext in [".mp4", ".m4a", ".m4v", ".mov"]:
        mp4_embed_message(cover_path, out_path, b64)
    else:
        raise ValueError("Unsupported file type. Use JPEG, MP3, or MP4/M4A/MOV.")


def extract_auto(stego_path: str, key_path: str) -> str:
    if not os.path.exists(key_path):
        raise FileNotFoundError("Key file not found")
    if not os.path.exists(stego_path):
        raise FileNotFoundError("Stego file not found")

    key = load_key_from_file(key_path)
    ext = os.path.splitext(stego_path)[1].lower()

    if ext in [".jpg", ".jpeg"]:
        b64 = jpeg_extract_message(stego_path)
    elif ext == ".mp3":
        b64 = mp3_extract_message(stego_path)
    elif ext in [".mp4", ".m4a", ".m4v", ".mov"]:
        b64 = mp4_extract_message(stego_path)
    else:
        raise ValueError("Unsupported file type. Use JPEG, MP3, or MP4/M4A/MOV.")

    encrypted = base64.b64decode(b64)
    return fernet_decrypt(key, encrypted)


# -----------------------------
# Pretty UI (ttkbootstrap)
# -----------------------------
class App(tb.Window):
    def __init__(self):
        # LOCKED THEME (ONLY SUPERHERO)
        self._default_theme = "superhero"
        super().__init__(
            title="Stego Studio — Metadata (JPEG • MP3 • MP4)",
            themename=self._default_theme
        )

        self.geometry("900x700")
        self.resizable(False, False)

        # keep references to all per-tab inputs to support reset
        self._controls = []

        self._build_header()
        self._build_keybar()
        self._build_tabs()
        self._build_statusbar()

    # Header banner
    def _build_header(self):
        hdr = tb.Frame(self, padding=16)
        hdr.pack(fill=X)
        tb.Label(hdr, text="Stego Studio", font=("Segoe UI", 22, "bold")).pack(anchor=W)
        tb.Label(hdr, text="Encrypt → Embed in Metadata → Share → Extract", font=("Segoe UI", 10)).pack(anchor=W)

    # Key section
    def _build_keybar(self):
        bar = tb.Labelframe(self, text="Key", padding=12, bootstyle=PRIMARY)
        bar.pack(fill=X, padx=16, pady=(0, 12))

        self.key_var = tk.StringVar()

        # Adjusted entry width so buttons fit properly
        tb.Entry(bar, textvariable=self.key_var, width=70).pack(side=LEFT, padx=(6, 6))

        tb.Button(bar, text="Browse", bootstyle=INFO, command=self._browse_key, width=10).pack(side=LEFT, padx=4)
        tb.Button(bar, text="Generate", bootstyle=SUCCESS, command=self._gen_key, width=10).pack(side=LEFT, padx=4)

    def _browse_key(self):
        path = filedialog.askopenfilename(
            title="Select key",
            filetypes=[("Key files", "*.key"), ("All files", "*.*")]
        )
        if path:
            self.key_var.set(path)

    def _gen_key(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".key",
            filetypes=[("Key files", "*.key")]
        )
        if not path:
            return
        try:
            generate_key_to_file(path)
            self.key_var.set(path)
            self._toast(f"Key saved: {path}", SUCCESS)
        except Exception as e:
            self._toast(str(e), DANGER)

    # Tabs
    def _build_tabs(self):
        nb = tb.Notebook(self, padding=(12, 0))
        nb.pack(fill=BOTH, expand=YES, padx=12, pady=4)

        self._make_tab(
            nb, "JPEG", ["*.jpg", "*.jpeg"], "EXIF UserComment",
            self._embed_jpeg, self._extract_jpeg, accent=SUCCESS
        )
        self._make_tab(
            nb, "MP3", ["*.mp3"], "ID3 TXXX (STEGOMSG)",
            self._embed_mp3, self._extract_mp3, accent=INFO
        )
        self._make_tab(
            nb, "MP4/M4A/MOV", ["*.mp4", "*.m4a", "*.m4v", "*.mov"], "MP4 freeform tag",
            self._embed_mp4, self._extract_mp4, accent=WARNING
        )

    def _make_tab(self, nb, label, patterns, subtitle, embed_cb, extract_cb, accent=PRIMARY):
        frm = tb.Frame(nb, padding=8)
        nb.add(frm, text=label)

        card = tb.Labelframe(frm, text=f"{label} • {subtitle}", bootstyle=accent, padding=12)
        card.pack(fill=BOTH, expand=YES)

        # Input file
        in_row = tb.Frame(card)
        in_row.pack(fill=X, pady=6)
        tb.Label(in_row, text="Input file", width=12, anchor="w").pack(side=LEFT, padx=(2, 6))
        in_var = tk.StringVar()
        tb.Entry(in_row, textvariable=in_var, width=75).pack(side=LEFT, padx=(0, 6))

        def browse_in():
            path = filedialog.askopenfilename(
                filetypes=[(f"{label}", " ".join(patterns)), ("All files", "*.*")]
            )
            if path:
                in_var.set(path)

        tb.Button(in_row, text="Browse", bootstyle=SECONDARY, width=10, command=browse_in).pack(side=LEFT)

        # Output file
        out_row = tb.Frame(card)
        out_row.pack(fill=X, pady=6)
        tb.Label(out_row, text="Output file", width=12, anchor="w").pack(side=LEFT, padx=(2, 6))
        out_var = tk.StringVar()
        tb.Entry(out_row, textvariable=out_var, width=75).pack(side=LEFT, padx=(0, 6))

        def browse_out():
            path = filedialog.asksaveasfilename()
            if path:
                out_var.set(path)

        tb.Button(out_row, text="Browse", bootstyle=SECONDARY, width=10, command=browse_out).pack(side=LEFT)

        # Message box + counter
        msg_row = tb.Frame(card)
        msg_row.pack(fill=BOTH, expand=YES, pady=(6, 2))
        tb.Label(msg_row, text="Secret message").pack(anchor=W)

        msg = tb.Text(msg_row, height=5, width=100)
        msg.pack(fill=BOTH, expand=YES)

        counter = tb.Label(card, text="0 chars", bootstyle=INFO)
        counter.pack(anchor=E, padx=2)

        def on_keyup(_evt=None):
            counter.configure(text=f"{len(msg.get('1.0','end-1c'))} chars")

        msg.bind("<KeyRelease>", on_keyup)

        # Buttons
        btns = tb.Frame(card)
        btns.pack(pady=(10, 6))

        def do_embed():
            infile = in_var.get().strip()
            outfile = out_var.get().strip()
            message = msg.get("1.0", "end-1c")
            if not all([infile, outfile, message]):
                self._toast("Input, output, and message are required.", WARNING)
                return
            try:
                embed_cb(infile, outfile, message)
                self._toast("Embedded successfully.", SUCCESS)
                self._set_status(f"Embedded → {outfile}")
            except Exception as e:
                self._toast(str(e), DANGER)
                self._set_status("Error during embed")

        def do_extract():
            infile = in_var.get().strip()
            if not infile:
                self._toast("Select a stego file to extract.", WARNING)
                return
            try:
                text = extract_cb(infile)
                tb.dialogs.Messagebox.ok(
                    message=text,
                    title="Extracted message",
                    alert=False,
                    parent=self
                )
                self._set_status("Message extracted")
            except Exception as e:
                self._toast(str(e), DANGER)
                self._set_status("Error during extract")

        tb.Button(btns, text="Embed", bootstyle=SUCCESS, width=16, command=do_embed).pack(side=LEFT, padx=6)
        tb.Button(btns, text="Extract", bootstyle=INFO, width=16, command=do_extract).pack(side=LEFT, padx=6)

        # store references so Reset can clear them later
        self._controls.append({"in": in_var, "out": out_var, "msg": msg, "counter": counter})

    # Status bar + toasts
    def _build_statusbar(self):
        bar = tb.Frame(self, padding=(12, 6))
        bar.pack(fill=X, side=BOTTOM)

        self.status = tb.Label(bar, text="Ready", anchor=W)
        self.status.pack(side=LEFT)

        tb.Button(bar, text="Reset", bootstyle=DANGER, command=self._reset_all).pack(side=RIGHT, padx=6)
        tb.Label(bar, text="Stego Studio", bootstyle=SECONDARY).pack(side=RIGHT)

    def _set_status(self, text: str):
        self.status.configure(text=text)

    def _toast(self, msg: str, style=INFO):
        try:
            messagebox.showinfo(title="Stego Studio", message=msg, parent=self)
        except Exception:
            print(msg)

    # Reset everything back to a fresh state
    def _reset_all(self):
        # KEEP superhero theme always
        self.style.theme_use(self._default_theme)

        self.key_var.set("")

        for c in self._controls:
            c["in"].set("")
            c["out"].set("")
            try:
                c["msg"].delete("1.0", "end")
            except Exception:
                pass
            c["counter"].configure(text="0 chars")

        self._set_status("Ready")
        self._toast("Reset complete.", SUCCESS)

    # Wrappers that use the selected key
    def _must_key(self):
        path = self.key_var.get().strip()
        if not path:
            raise ValueError("Select or generate a key first.")
        return load_key_from_file(path)

    def _embed_jpeg(self, infile, outfile, message):
        key = self._must_key()
        b64 = base64.b64encode(fernet_encrypt(key, message))
        jpeg_embed_message(infile, outfile, b64)

    def _extract_jpeg(self, infile):
        key = self._must_key()
        b64 = jpeg_extract_message(infile)
        return fernet_decrypt(key, base64.b64decode(b64))

    def _embed_mp3(self, infile, outfile, message):
        key = self._must_key()
        b64 = base64.b64encode(fernet_encrypt(key, message))
        mp3_embed_message(infile, outfile, b64)

    def _extract_mp3(self, infile):
        key = self._must_key()
        b64 = mp3_extract_message(infile)
        return fernet_decrypt(key, base64.b64decode(b64))

    def _embed_mp4(self, infile, outfile, message):
        key = self._must_key()
        b64 = base64.b64encode(fernet_encrypt(key, message))
        mp4_embed_message(infile, outfile, b64)

    def _extract_mp4(self, infile):
        key = self._must_key()
        b64 = mp4_extract_message(infile)
        return fernet_decrypt(key, base64.b64decode(b64))


# -----------------------------
# CLI
# -----------------------------
def build_cli():
    p = argparse.ArgumentParser(description="Metadata steganography (JPEG/MP3/MP4) with colorful UI")
    sub = p.add_subparsers(dest="cmd", required=False)

    gk = sub.add_parser("gen-key", help="Generate a new Fernet key")
    gk.add_argument("-o", "--out", required=True, help="Path to write .key file")

    emb = sub.add_parser("embed", help="Encrypt and embed a message into media metadata")
    emb.add_argument("-i", "--infile", required=True, help="Cover file (JPEG/MP3/MP4)")
    emb.add_argument("-o", "--outfile", required=True, help="Output stego file")
    emb.add_argument("-k", "--key", required=True, help="Path to .key file")
    emb.add_argument("-m", "--message", required=True, help="Secret plaintext to hide")

    ext = sub.add_parser("extract", help="Extract and decrypt the hidden message")
    ext.add_argument("-i", "--infile", required=True, help="Stego file (JPEG/MP3/MP4)")
    ext.add_argument("-k", "--key", required=True, help="Path to .key file")

    p.add_argument("--gui", action="store_true", help="Launch colorful GUI (default if no subcommand)")
    return p


def main():
    parser = build_cli()
    args = parser.parse_args()

    # Default to GUI when no subcommand is provided
    if args.gui or args.cmd is None:
        App().mainloop()
        return

    if args.cmd == "gen-key":
        generate_key_to_file(args.out)
        print(f"Key saved to {args.out}")
    elif args.cmd == "embed":
        embed_auto(args.infile, args.outfile, args.key, args.message)
        print(f"Embedded into {args.outfile}")
    elif args.cmd == "extract":
        message = extract_auto(args.infile, args.key)
        print(message)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
