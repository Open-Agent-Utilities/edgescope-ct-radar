"""Compare a supplied hostname with one verified registrable reference."""
from __future__ import annotations

import ctypes
from ctypes.util import find_library
from functools import lru_cache
from itertools import islice
import os
from pathlib import Path
import unicodedata

import idna

from . import release_proof
from .public_utility import RESERVED_SUFFIXES, utc_now


UNICODE_VERSION = "16.0.0"
MAX_REFERENCE_LENGTH = 253 - len(release_proof.PROOF_PREFIX)
DESCRIPTION = "Compare one supplied hostname with an owner-verified registrable domain and explain supported lookalike signals."
SCHEMA = {
    "type": "object", "required": ["reference", "candidate"], "additionalProperties": False,
    "properties": {
        "reference": {"type": "string", "maxLength": MAX_REFERENCE_LENGTH},
        "candidate": {"type": "string", "maxLength": 254},
    },
}


class ComparisonUnavailable(Exception):
    """The local comparison data is unavailable."""


@lru_cache(maxsize=1)
def _suffix_list():
    source = Path(__file__).with_name("public-suffix-list.dat")
    try:
        with source.open(encoding="utf-8") as file:
            version = next(line.removeprefix("// VERSION: ").strip()
                           for line in islice(file, 16) if line.startswith("// VERSION: "))
        lib = ctypes.CDLL(find_library("psl") or "libpsl.so.5")
        lib.psl_load_file.argtypes = [ctypes.c_char_p]
        lib.psl_load_file.restype = ctypes.c_void_p
        lib.psl_registrable_domain.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        lib.psl_registrable_domain.restype = ctypes.c_char_p
        context = lib.psl_load_file(os.fsencode(source))
    except (OSError, AttributeError, StopIteration, UnicodeError) as error:
        raise ComparisonUnavailable("suffix_data_unavailable") from error
    if not context:
        raise ComparisonUnavailable("suffix_data_unavailable")
    return lib, context, version


@lru_cache(maxsize=1)
def _confusables():
    source = Path(__file__).with_name(f"confusables-{UNICODE_VERSION}.txt")
    table = {}
    try:
        for line in source.read_text(encoding="utf-8").splitlines():
            content = line.partition("#")[0].strip()
            if content:
                point, replacement, _ = content.split(";")
                table[int(point, 16)] = "".join(chr(int(code, 16)) for code in replacement.split())
    except (OSError, ValueError) as error:
        raise ComparisonUnavailable("unicode_data_unavailable") from error
    if not table:
        raise ComparisonUnavailable("unicode_data_unavailable")
    # These contextual joiners can survive nontransitional IDNA processing.
    table[0x200C] = ""
    table[0x200D] = ""
    return table


def _hostname(value, limit):
    if not isinstance(value, str) or not 1 <= len(value) <= limit:
        raise ValueError("Send a domain name as text, within the length shown in the tool schema.")
    try:
        hostname = idna.encode(value.strip(), uts46=True, std3_rules=True, transitional=False).decode("ascii").removesuffix(".")
    except idna.IDNAError:
        raise ValueError("Use a valid public hostname without a URL, port or path.") from None
    labels = hostname.split(".")
    if len(labels) < 2 or not labels[-1][0].isalpha() or labels[-1] in RESERVED_SUFFIXES:
        raise ValueError("Use a public hostname such as example.com.")
    return hostname


def _registrable(hostname):
    lib, context, _ = _suffix_list()
    value = lib.psl_registrable_domain(context, hostname.encode("ascii"))
    if value is None:
        raise ValueError("Use a hostname with a registrable domain below its public suffix.")
    return value.decode("ascii")


def request_values(body):
    if set(body) != {"reference", "candidate"}:
        raise ValueError("Send one owner-verified reference and one candidate hostname.")
    reference = _hostname(body["reference"], MAX_REFERENCE_LENGTH)
    candidate = _hostname(body["candidate"], 254)
    if len(reference) > MAX_REFERENCE_LENGTH or _registrable(reference) != reference:
        raise ValueError("The reference must be the exact registrable domain you control.")
    return reference, candidate, _registrable(candidate)


def _skeleton(label):
    normalized = unicodedata.normalize("NFD", label)
    return unicodedata.normalize("NFD", normalized.translate(_confusables()))


def _edit_distance_one(left, right):
    if len(left) == len(right):
        return sum(a != b for a, b in zip(left, right)) == 1
    short, long = sorted((left, right), key=len)
    if len(long) != len(short) + 1:
        return False
    index = next((i for i, (a, b) in enumerate(zip(short, long)) if a != b), len(short))
    return short[index:] == long[index + 1:]


def _adjacent_swap(left, right):
    if len(left) != len(right):
        return False
    changed = [i for i, (a, b) in enumerate(zip(left, right)) if a != b]
    if len(changed) != 2 or changed[1] != changed[0] + 1:
        return False
    i, j = changed
    return left[i] == right[j] and left[j] == right[i]


def authorize(reference, key_hash):
    return release_proof.authorize_host(reference, key_hash)


def compare(reference, candidate, candidate_domain, authorization):
    result = {"reference": reference, "candidate": candidate, "candidate_registrable": candidate_domain,
              "authorization": authorization, "observed_utc": utc_now(), "signals": []}
    if authorization["status"] != "verified":
        status = "authorization_required" if authorization["status"] == "required" else "unknown"
        return {**result, "status": status, "reason": authorization.get("reason")}
    if candidate == reference:
        return {**result, "status": "same_domain"}
    if candidate_domain == reference:
        return {**result, "status": "within_reference"}

    reference_label, reference_suffix = reference.split(".", 1)
    candidate_label, candidate_suffix = candidate_domain.split(".", 1)
    left, right = idna.decode(reference_label), idna.decode(candidate_label)
    signals = []
    if reference_label == candidate_label and reference_suffix != candidate_suffix:
        signals.append("same_label_different_suffix")
    if left != right:
        if _skeleton(left) == _skeleton(right):
            signals.append("unicode_confusable_label")
        if len(left) >= 5:
            if _adjacent_swap(left, right):
                signals.append("adjacent_transposition")
            elif _edit_distance_one(left, right):
                signals.append("one_character_edit")
            if left.replace("-", "") == right.replace("-", ""):
                signals.append("hyphenation_variant")
    subdomains = candidate.split(".")[:-len(candidate_domain.split("."))]
    reference_parts = reference.split(".")
    if any(subdomains[i:i + len(reference_parts)] == reference_parts for i in range(len(subdomains))):
        signals.append("reference_in_subdomain")
    elif len(left) >= 5 and reference_label in subdomains:
        signals.append("reference_label_in_subdomain")

    return {**result, "status": "similar" if signals else "no_signal", "signals": signals,
            "sources": {"public_suffixes": _suffix_list()[2], "unicode_confusables": UNICODE_VERSION}}
