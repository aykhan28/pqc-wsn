#!/usr/bin/env python3
"""Goal-ranking oracle for formal/kem_auth.spthy (Tamarin heuristic 'O').

Tamarin passes the open goals on stdin, one per line as '<index>: <goal>',
and reads the indices back in the order they should be solved. The ranking
resolves protocol state first, then the adversary's knowledge of fresh
values, key-derivation outputs and MACs (where the [reuse] secrecy lemmas
close a branch immediately), and only then the knowledge of hashes,
ciphertexts and other public message parts, whose many equivalent sources
otherwise multiply the search space without deciding the lemma.

The oracle only reorders goals; it cannot affect soundness.
"""
import re
import sys

RANKS = [
    re.compile(r"▶|St[IR]\(|EphKey\(|!Ltk\(|!Pk\(|!Policy\("),  # rule premises
    re.compile(r"KU\( ~"),                                      # fresh values
    re.compile(r"KU\( kdf\("),
    re.compile(r"KU\( hk\("),
    re.compile(r"KU\( mac\("),
    re.compile(r"KU\( (h\(|encaps\(|pk\()"),
]


def rank(goal):
    for i, pattern in enumerate(RANKS):
        if pattern.search(goal):
            return i
    return len(RANKS)


def main():
    goals = []
    for line in sys.stdin:
        m = re.match(r"\s*(\d+)\s*:(.*)", line)
        if m:
            goals.append((int(m.group(1)), m.group(2)))
    for idx, _ in sorted(goals, key=lambda g: (rank(g[1]), g[0])):
        print(idx)


if __name__ == "__main__":
    main()
