#!/usr/bin/env python3

import argparse
import csv
import hashlib
import itertools
import random
import string
import time
from pathlib import Path

MIN_LENGTH = 3
MAX_LENGTH = 20

DEFAULT_PASSWORDS = "passwords.txt"
DEFAULT_DICTIONARY = "dictionary.txt"
OUTPUT_FILE = "cracked_results.csv"

COMMON_NUMERIC = [
    "000", "0000", "00000", "000000",
    "1111", "11111", "111111",
    "123", "1234", "12345", "123456",
    "1234567", "12345678", "123456789",
    "1234567890", "0123", "01234",
    "012345", "0123456", "01234567",
    "2222", "22222", "222222",
    "1212", "123123", "654321",
    "987654", "2024", "2025", "2026"
]


def sha1_hex(password):
    return hashlib.sha1(password.encode("utf-8")).hexdigest()


def load_targets(path):
    targets = {}

    with open(path, "r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, 1):
            fields = line.strip().split()

            if not fields:
                continue

            if len(fields) != 2:
                raise ValueError(
                    f"Invalid line {line_number} in {path}"
                )

            user_id, digest = fields
            digest = digest.lower()

            if len(digest) != 40 or any(
                c not in string.hexdigits for c in digest
            ):
                raise ValueError(
                    f"Invalid SHA-1 hash on line {line_number}"
                )

            targets.setdefault(digest, set()).add(user_id)

    return targets


def load_dictionary(path):
    words = []
    seen = set()

    with open(path, "r", encoding="utf-8-sig") as file:
        for line in file:
            word = line.strip()

            if (
                MIN_LENGTH <= len(word) <= MAX_LENGTH
                and word.isascii()
                and word.isalpha()
                and word.islower()
                and word not in seen
            ):
                words.append(word)
                seen.add(word)

    return words


def numeric_guesses(max_length):
    for length in range(MIN_LENGTH, max_length + 1):
        for number in range(10 ** length):
            yield str(number).zfill(length)


def word_guesses(words):
    yield from words


def word_suffix_guesses(words, max_digits):
    for word in words:
        for digit_count in range(1, max_digits + 1):
            for number in range(10 ** digit_count):
                candidate = word + str(number).zfill(digit_count)

                if len(candidate) <= MAX_LENGTH:
                    yield candidate


def multiword_guesses(words, word_count):
    for combination in itertools.product(words, repeat=word_count):
        candidate = "".join(combination)

        if MIN_LENGTH <= len(candidate) <= MAX_LENGTH:
            yield candidate

def crack_triples_fast(words, targets, cracked, output_path, progress_every):
    encoded_words = [(word, word.encode("ascii")) for word in words]

    remaining = set(targets) - set(cracked)
    attempts = 0
    newly_cracked = 0
    start = time.time()

    print(f"\n[triples] Starting. {len(remaining)} hashes remain.")

    for first, first_bytes in encoded_words:
        if not remaining:
            break

        first_hash = hashlib.sha1()
        first_hash.update(first_bytes)

        for second, second_bytes in encoded_words:
            if not remaining:
                break

            base_length = len(first) + len(second)

            if base_length + 3 > MAX_LENGTH:
                continue

            second_hash = first_hash.copy()
            second_hash.update(second_bytes)

            for third, third_bytes in encoded_words:
                if base_length + len(third) > MAX_LENGTH:
                    continue

                final_hash = second_hash.copy()
                final_hash.update(third_bytes)

                digest = final_hash.hexdigest()
                attempts += 1

                if digest in remaining:
                    password = first + second + third

                    cracked[digest] = (password, "triples")
                    remaining.remove(digest)

                    user_ids = sorted(targets[digest])
                    newly_cracked += len(user_ids)

                    print(
                        f"FOUND user(s) {', '.join(user_ids)}: "
                        f"{password} [triples]"
                    )

                    save_results(targets, cracked, output_path)

                if attempts % progress_every == 0:
                    elapsed = time.time() - start
                    rate = attempts / max(elapsed, 0.001)

                    print(
                        f"  Tried {attempts:,} triples. "
                        f"Rate: {rate:,.0f} guesses/sec. "
                        f"Remaining hashes: {len(remaining)}."
                    )

    print(
        f"[triples] Finished. "
        f"Attempts: {attempts:,}. "
        f"New users found: {newly_cracked}. "
        f"Time: {time.time() - start:.1f}s."
    )

    return attempts, newly_cracked


def multiword_suffix_guesses(words, word_count, max_digits):
    for combination in itertools.product(words, repeat=word_count):
        base = "".join(combination)

        if len(base) >= MAX_LENGTH:
            continue

        for digit_count in range(1, max_digits + 1):
            if len(base) + digit_count > MAX_LENGTH:
                continue

            for number in range(10 ** digit_count):
                suffix = str(number).zfill(digit_count)
                yield base + suffix


def save_results(targets, cracked, output_path):
    with open(
        output_path, "w", newline="", encoding="utf-8"
    ) as file:

        writer = csv.writer(file)

        writer.writerow([
            "user_id",
            "sha1_hash",
            "recovered_password",
            "strategy"
        ])

        for digest, user_ids in targets.items():
            if digest in cracked:
                password, strategy = cracked[digest]

                for user_id in sorted(user_ids):
                    writer.writerow([
                        user_id,
                        digest,
                        password,
                        strategy
                    ])


def main():

    parser = argparse.ArgumentParser(
        description="SHA-1 dictionary and pattern password search"
    )

    parser.add_argument(
        "--passwords",
        default=DEFAULT_PASSWORDS
    )

    parser.add_argument(
        "--dictionary",
        default=DEFAULT_DICTIONARY
    )

    parser.add_argument(
        "--output",
        default=OUTPUT_FILE
    )

    parser.add_argument(
        "--numeric-max-length",
        type=int,
        default=10
    )

    parser.add_argument(
        "--suffix-max",
        type=int,
        default=5
    )

    parser.add_argument(
        "--progress-every",
        type=int,
        default=1_000_000
    )

    args = parser.parse_args()

    if not 3 <= args.numeric_max_length <= 10:
        parser.error("Numeric maximum must be between 3 and 10.")

    if not 1 <= args.suffix_max <= 5:
        parser.error("Suffix maximum must be between 1 and 5.")

    if args.progress_every < 1:
        parser.error("Progress interval must be positive.")

    password_path = Path(args.passwords)
    dictionary_path = Path(args.dictionary)

    if not password_path.is_file():
        parser.error("Could not find passwords.txt.")

    if not dictionary_path.is_file():
        parser.error("Could not find dictionary.txt.")

    targets = load_targets(password_path)
    words = load_dictionary(dictionary_path)

    combo_words = words.copy()
    random.Random(449).shuffle(combo_words)

    total_users = sum(len(ids) for ids in targets.values())

    print(f"Loaded {total_users} user records.")
    print(f"Loaded {len(words)} dictionary words.")
    print("Password length: 3-20 characters.")
    print("Numeric maximum: 10 digits.")
    print("Word suffix maximum: 5 digits.")
    print("Combination limits: NONE.")
    print()

    cracked = {}
    total_attempts = 0
    start_time = time.time()

    strategies = [
        #("common", lambda: iter(COMMON_NUMERIC)),
        #("words", lambda: word_guesses(words)),
        #("suffix", lambda: word_suffix_guesses(
         #   words, args.suffix_max
        #)),
        #("pairs", lambda: multiword_guesses(
        #    combo_words, 2
        #)),
        #("pair_suffix", lambda: multiword_suffix_guesses(
        #    combo_words, 2, args.suffix_max
        #)),
        #("triples", lambda: multiword_guesses(
         #   combo_words, 3
        #)),
        #("triple_suffix", lambda: multiword_suffix_guesses(
        #    combo_words, 3, args.suffix_max
        #)),
        #("numeric", lambda: numeric_guesses(
        #    args.numeric_max_length
        #))
    ]

    for strategy, generator_function in strategies:

        remaining = set(targets) - set(cracked)

        if not remaining:
            print("All passwords have been recovered.")
            break

        print(
            f"\n[{strategy}] Starting. "
            f"{len(remaining)} hashes remain."
        )

        stage_start = time.time()
        stage_attempts = 0
        newly_cracked = 0

        for candidate in generator_function():

            if not MIN_LENGTH <= len(candidate) <= MAX_LENGTH:
                continue

            digest = sha1_hex(candidate)

            stage_attempts += 1
            total_attempts += 1

            if digest in remaining:

                cracked[digest] = (candidate, strategy)
                remaining.remove(digest)

                user_ids = sorted(targets[digest])
                newly_cracked += len(user_ids)

                print(
                    f"FOUND user(s) {', '.join(user_ids)}: "
                    f"{candidate} [{strategy}]"
                )

                # Save immediately whenever a password is found.
                save_results(
                    targets,
                    cracked,
                    args.output
                )

                if not remaining:
                    break

            if stage_attempts % args.progress_every == 0:

                elapsed = time.time() - start_time
                rate = total_attempts / max(elapsed, 0.001)

                print(
                    f"  Tried {stage_attempts:,} in this strategy. "
                    f"Overall: {total_attempts:,}. "
                    f"Rate: {rate:,.0f} guesses/sec. "
                    f"Remaining hashes: {len(remaining)}."
                )

        print(
            f"[{strategy}] Finished. "
            f"Attempts: {stage_attempts:,}. "
            f"New users found: {newly_cracked}. "
            f"Time: {time.time() - stage_start:.1f}s."
        )

        save_results(targets, cracked, args.output)

    triple_attempts, triple_newly_cracked = crack_triples_fast(
        combo_words,
        targets,
        cracked,
        args.output,
        args.progress_every
    )

    total_attempts += triple_attempts

    save_results(targets, cracked, args.output)

    cracked_users = sum(
        len(targets[digest])
        for digest in cracked
    )

    percentage = (
        cracked_users / total_users * 100
        if total_users else 0
    )

    elapsed = time.time() - start_time

    print("\n========== SUMMARY ==========")
    print(f"Users matched: {cracked_users}/{total_users}")
    print(f"Percentage: {percentage:.1f}%")
    print(f"Unique hashes matched: {len(cracked)}/{len(targets)}")
    print(f"Total candidates tested: {total_attempts:,}")
    print(f"Elapsed time: {elapsed:.1f} seconds")
    print(f"Results saved to: {Path(args.output).resolve()}")

    if cracked_users < total_users:
        print(
            "Some hashes remain unmatched. "
            "The configured search patterns were exhausted."
        )


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(
            "\nSearch interrupted. Passwords found so far "
            "are saved in the CSV file."
        )
