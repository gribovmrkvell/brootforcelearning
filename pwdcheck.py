#!/usr/bin/env python3
"""
pwcheck.py — учебная утилита для демонстрации методов подбора паролей.

Использование ТОЛЬКО на собственных тестовых данных и в учебных средах
(CTF, HackTheBox, TryHackMe, локальные ВМ).

Примеры:
    pwcheck.py plain "hello" -m brute -l 5
    pwcheck.py plain "password123" -m dict -w /usr/share/wordlists/rockyou.txt
    pwcheck.py plain "Summer2024!" -m hybrid -w small.txt
    pwcheck.py hash 5ebe2294ecd0e0f08eab7690d2a6ee69 -a md5 -w small.txt
    cat words.txt | pwcheck.py plain "secret" -m stdin
"""

import argparse
import hashlib
import itertools
import os
import string
import sys
import time


# ----------------------------- Цветной вывод -----------------------------

class C:
    RESET = "\033[0m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    CYAN = "\033[96m"
    BOLD = "\033[1m"


def _supports_color():
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


if not _supports_color():
    for _attr in ("RESET", "RED", "GREEN", "YELLOW", "CYAN", "BOLD"):
        setattr(C, _attr, "")


def info(msg):
    print(f"{C.CYAN}[*]{C.RESET} {msg}")


def ok(msg):
    print(f"{C.GREEN}[+]{C.RESET} {msg}")


def warn(msg):
    print(f"{C.YELLOW}[!]{C.RESET} {msg}")


def fail(msg):
    print(f"{C.RED}[-]{C.RESET} {msg}")


# ----------------------------- Методы атаки -----------------------------

def attack_brute_force(target, max_length=5, charset=None, verbose=False):
    """Полный перебор символов."""
    chars = charset or (string.ascii_letters + string.digits)
    info(f"Брутфорс: алфавит={len(chars)} символов, макс. длина={max_length}")

    attempts = 0
    for length in range(1, max_length + 1):
        total = len(chars) ** length
        if verbose:
            info(f"  длина {length}: {total:,} комбинаций")
        for guess in itertools.product(chars, repeat=length):
            attempts += 1
            candidate = "".join(guess)
            if candidate == target:
                return candidate, attempts
    return None, attempts


def attack_dictionary(target, wordlist_path, verbose=False):
    """Перебор по словарю."""
    if not os.path.isfile(wordlist_path):
        raise FileNotFoundError(f"Словарь не найден: {wordlist_path}")

    info(f"Словарь: {wordlist_path}")
    attempts = 0
    with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            candidate = line.rstrip("\r\n")
            if not candidate:
                continue
            attempts += 1
            if candidate == target:
                return candidate, attempts
            if verbose and attempts % 100000 == 0:
                info(f"  проверено: {attempts:,}")
    return None, attempts


def attack_hybrid(target, wordlist_path, verbose=False):
    """Словарь + типичные модификации слов."""
    if not os.path.isfile(wordlist_path):
        raise FileNotFoundError(f"Словарь не найден: {wordlist_path}")

    info(f"Гибридная атака с правилами: {wordlist_path}")

    def rules(word):
        yield word
        yield word.lower()
        yield word.upper()
        yield word.capitalize()
        yield word[::-1]
        for suffix in ("1", "12", "123", "1234", "2023", "2024", "2025",
                       "!", "@", "#", "!!", "1!"):
            yield word + suffix
            yield word.capitalize() + suffix
        for prefix in ("1", "12", "!", "@"):
            yield prefix + word

    attempts = 0
    with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            base = line.strip()
            if not base:
                continue
            for candidate in rules(base):
                attempts += 1
                if candidate == target:
                    return candidate, attempts
            if verbose and attempts % 100000 == 0:
                info(f"  проверено: {attempts:,}")
    return None, attempts


def attack_stdin(target, verbose=False):
    """Читает кандидатов из stdin (pipe-режим)."""
    info("Чтение кандидатов из stdin...")
    attempts = 0
    for line in sys.stdin:
        candidate = line.rstrip("\r\n")
        if not candidate:
            continue
        attempts += 1
        if candidate == target:
            return candidate, attempts
        if verbose and attempts % 100000 == 0:
            info(f"  проверено: {attempts:,}")
    return None, attempts


def attack_hash(target_hash, wordlist_path, algo="md5", verbose=False):
    """Подбор прообраза хэша по словарю."""
    if not os.path.isfile(wordlist_path):
        raise FileNotFoundError(f"Словарь не найден: {wordlist_path}")

    try:
        hasher = getattr(hashlib, algo)
    except AttributeError:
        raise ValueError(f"Алгоритм не поддерживается: {algo}")

    target_hash = target_hash.lower().strip()
    info(f"Подбор хэша {algo}: {target_hash}")
    info(f"Словарь: {wordlist_path}")

    attempts = 0
    with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            candidate = line.rstrip("\r\n")
            if not candidate:
                continue
            attempts += 1
            if hasher(candidate.encode()).hexdigest() == target_hash:
                return candidate, attempts
            if verbose and attempts % 100000 == 0:
                info(f"  проверено: {attempts:,}")
    return None, attempts


# ----------------------------- Оценка стойкости -----------------------------

def estimate_crack_time(password, guesses_per_second=1_000_000):
    """Оценка времени полного перебора для данного пароля."""
    alphabet = 0
    if any(c.islower() for c in password):
        alphabet += 26
    if any(c.isupper() for c in password):
        alphabet += 26
    if any(c.isdigit() for c in password):
        alphabet += 10
    if any(not c.isalnum() for c in password):
        alphabet += 32

    if alphabet == 0:
        return "n/a"

    space = alphabet ** len(password)
    seconds = space / guesses_per_second

    units = [("сек", 1), ("мин", 60), ("ч", 3600), ("дн", 86400),
             ("лет", 31_536_000)]
    for name, div in reversed(units):
        if seconds >= div:
            return f"{seconds / div:,.0f} {name}"
    return f"{seconds:.2f} сек"


# ----------------------------- CLI -----------------------------

def build_parser():
    p = argparse.ArgumentParser(
        prog="pwcheck",
        description="Учебная утилита подбора паролей. Только для своих данных!",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("target",
                   help="пароль (для plain/stdin) или хэш (для hash)")
    p.add_argument("-m", "--mode",
                   choices=["brute", "dict", "hybrid", "stdin", "hash"],
                   default="dict", help="метод атаки (по умолчанию: dict)")
    p.add_argument("-w", "--wordlist",
                   default="/usr/share/wordlists/rockyou.txt",
                   help="путь к словарю (по умолчанию: rockyou.txt)")
    p.add_argument("-l", "--max-length", type=int, default=5,
                   help="макс. длина для брутфорса (по умолчанию: 5)")
    p.add_argument("-c", "--charset", default=None,
                   help="явный набор символов для брутфорса")
    p.add_argument("-a", "--algo", default="md5",
                   help="алгоритм хэша для mode=hash (md5, sha1, sha256...)")
    p.add_argument("-q", "--quiet", action="store_true",
                   help="не показывать промежуточный прогресс")
    p.add_argument("--estimate", action="store_true",
                   help="только оценить стойкость пароля и выйти")
    return p


def main():
    args = build_parser().parse_args()

    if args.estimate:
        info(f"Оценка стойкости: {args.target!r}")
        print(f"  длина: {len(args.target)}")
        print(f"  ~время перебора (1M попыток/с): "
              f"{estimate_crack_time(args.target)}")
        return 0

    verbose = not args.quiet
    start = time.time()

    try:
        if args.mode == "brute":
            found, attempts = attack_brute_force(
                args.target, args.max_length, args.charset, verbose)
        elif args.mode == "dict":
            found, attempts = attack_dictionary(
                args.target, args.wordlist, verbose)
        elif args.mode == "hybrid":
            found, attempts = attack_hybrid(
                args.target, args.wordlist, verbose)
        elif args.mode == "stdin":
            found, attempts = attack_stdin(args.target, verbose)
        elif args.mode == "hash":
            found, attempts = attack_hash(
                args.target, args.wordlist, args.algo, verbose)
        else:
            fail(f"Неизвестный режим: {args.mode}")
            return 2
    except (FileNotFoundError, ValueError) as e:
        fail(str(e))
        return 2

    elapsed = time.time() - start

    if found is not None:
        ok(f"Пароль найден: {C.BOLD}{found}{C.RESET}")
        print(f"    попыток: {attempts:,}")
        print(f"    время:   {elapsed:.2f} сек")
        print(f"    скорость: {attempts / elapsed:,.0f} попыток/с")
        return 0
    else:
        fail("Пароль не найден в заданных пределах")
        print(f"    попыток: {attempts:,}")
        print(f"    время:   {elapsed:.2f} сек")
        return 1


if __name__ == "__main__":
    sys.exit(main())
