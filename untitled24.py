# password_tool.py
# Educational demo: check password strength + show how brute-force works (on a hash)

import argparse, hashlib, itertools, string, time
from math import log2

# Estimate entropy based on character variety
def entropy(password):
    pool = 0
    if any(c.islower() for c in password): pool += 26
    if any(c.isupper() for c in password): pool += 26
    if any(c.isdigit() for c in password): pool += 10
    if any(c in string.punctuation for c in password): pool += len(string.punctuation)
    return len(password) * log2(pool) if pool else 0

# Give a quick human-readable strength score
def score(password):
    e = entropy(password)
    if e < 28: return 1, "Very weak"
    elif e < 36: return 2, "Weak"
    elif e < 60: return 3, "Reasonable"
    elif e < 80: return 4, "Strong"
    else: return 5, "Very strong"

# Simple brute force demo (educational, keep maxlen small!)
def brute_force_demo(target_hash, alphabet, maxlen):
    start, tried = time.time(), 0
    for length in range(1, maxlen+1):
        for combo in itertools.product(alphabet, repeat=length):
            tried += 1
            guess = ''.join(combo)
            if hashlib.md5(guess.encode()).hexdigest() == target_hash:
                return guess, tried, time.time()-start
    return None, tried, time.time()-start

# Suggestions to improve passwords
def advice(password):
    tips = []
    if len(password) < 8: tips.append("Use at least 8 characters (12+ is better).")
    if not any(c.islower() for c in password): tips.append("Add lowercase letters.")
    if not any(c.isupper() for c in password): tips.append("Add uppercase letters.")
    if not any(c.isdigit() for c in password): tips.append("Add numbers.")
    if not any(c in string.punctuation for c in password): tips.append("Add symbols (!@#$%).")
    return tips if tips else ["Looks good — consider using a passphrase or password manager."]

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("-p", "--password", required=True, help="Password to analyze")
    parser.add_argument("-b", "--bruteforce", action="store_true", help="Run brute force demo")
    parser.add_argument("-m", "--maxlen", type=int, default=4, help="Max length for brute force demo")
    args = parser.parse_args()

    pw = args.password
    e = entropy(pw)
    sc, label = score(pw)

    print(f"Password: {pw}")
    print(f"Length: {len(pw)}")
    print(f"Entropy: {e:.1f} bits")
    print(f"Strength: {label}")
    print("Advice:")
    for tip in advice(pw):
        print(" -", tip)

    if args.bruteforce:
        h = hashlib.md5(pw.encode()).hexdigest()
        print(f"\nBrute force demo: MD5 hash = {h}")
        guess, tried, elapsed = brute_force_demo(h, "abc123", args.maxlen)
        if guess:
            print(f"Found '{guess}' in {tried} tries, {elapsed:.2f}s")
        else:
            print(f"Tried {tried} guesses in {elapsed:.2f}s — not cracked with given settings.")

if __name__ == "_main_":
    main()