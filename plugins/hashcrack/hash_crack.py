#!/usr/bin/env python3
"""RangeForge hash cracker — dictionary attack (hash-and-compare).
Keeps the original interactive input() style on purpose: the shell feeds the
three answers via stdin, so prompt-based scripts run without being rewritten.
Order of prompts MUST match the manifest's stdinPrompts: algo, wordlist, hash."""
import hashlib
import sys

ALGOS = sorted(hashlib.algorithms_available)

algo = input("Algorithm (e.g. md5, sha1, sha256): ").strip().lower()
wordlist = input("Enter wordlist file location: ").strip()
target = input("Enter hash to be cracked: ").strip().lower()

if algo not in hashlib.algorithms_available:
    print(f"Unknown algorithm '{algo}'. Available: {', '.join(ALGOS)}", file=sys.stderr)
    sys.exit(2)

try:
    with open(wordlist, "r", errors="ignore") as f:
        for line in f:
            word = line.strip()
            digest = hashlib.new(algo, word.encode()).hexdigest()
            if digest == target:
                print("Found cleartext password! " + word)
                sys.exit(0)
    print("No match found in wordlist.")
except FileNotFoundError:
    print(f"Wordlist not found: {wordlist}", file=sys.stderr)
    sys.exit(2)
