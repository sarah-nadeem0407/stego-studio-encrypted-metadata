# Stego Studio – Encrypted Metadata Steganography Tool

![Stego Studio UI](screenshot.png)

A Python-based tool that allows users to securely hide encrypted messages within metadata of media files such as images, audio, and video.

## Features

* Encrypts messages before embedding using secure cryptographic techniques
* Hides data inside metadata of JPEG, MP3, and MP4 files
* Supports both embedding and extraction of hidden messages
* Provides a user-friendly GUI interface
* Ensures secure key handling by generating keys dynamically

## Tech Stack

* Python
* Cryptography (Fernet)
* Pillow
* piexif
* mutagen
* Tkinter

## How to Run

Run the script:
python stego.py

Then:

* Generate or load a key
* Select input media file
* Enter secret message
* Embed or extract data

## Use Case

Demonstrates secure communication using a combination of encryption and steganography, useful in privacy-focused applications.

## Future Improvements

* Support for more file formats
* Enhanced UI design
* Real-time preview of embedded data

