# pwcheck

A training CLI utility for demonstrating password cracking methods:
brute‑force, dictionary and hybrid attacks, hash cracking.

> ⚠️ **For educational purposes only.** Use on your own
> test data, in CTFs and training sandboxes (HackTheBox, TryHackMe,
> PicoCTF, local VMs). Using it on other people’s systems without written
> permission is a criminal offence.

## Features

- `brute` — full character brute force
- `dict` — dictionary attack
- `hybrid` — dictionary + rules (case, suffixes)
- `stdin` — accepting candidates from a pipe
- `hash` — finding the md5/sha1/sha256/... preimage
- `--estimate` — assessing password strength

## Installation

```bash
git clone https://github.com/USERNAME/pwcheck.git
cd pwcheck
chmod +x pwcheck.py
sudo cp pwcheck.py /usr/local/bin/pwcheck
