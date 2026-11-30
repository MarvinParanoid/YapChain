# SPDX-License-Identifier: Apache-2.0
"""Independent reference for protocol v2 issuance (docs/protocol.md §9.5, §11.5; ADR-0035, ADR-0021).

Written from the specification text with plain Python integers (no shared code with the C++ engine).
"""
import hashlib

U64_MAX = 2**64 - 1


def tagged_hash(tag, msg):
    t = tag.encode("ascii")
    return hashlib.sha256(bytes([len(t)]) + t + msg).digest()


TREASURY = tagged_hash("YAP/sys-account/v1", b"treasury")
REWARDS_POOL = tagged_hash("YAP/sys-account/v1", b"rewards-pool")


def completed(params, genesis_time_ms, time_ms):
    assert time_ms >= genesis_time_ms
    return (time_ms - genesis_time_ms) // params["settlement_period_ms"]


def due(params, cs, genesis_time_ms, time_ms):
    return (completed(params, genesis_time_ms, time_ms) > cs["closed_periods"]
            and cs["total_minted"] < params["max_issuance"])


def settle(params, cs, genesis_time_ms, time_ms, validators):
    """validators: list of (address, power, reward_account) — the snapshot at the start of the block.
    Returns (credits: dict account -> amount (non-zero only), amount, closed_periods, skipped_periods)."""
    done = completed(params, genesis_time_ms, time_ms)
    n = done - cs["closed_periods"]
    assert n >= 1
    k = min(n, params["max_catchup_periods"])
    room = params["max_issuance"] - cs["total_minted"]
    assert room >= 1
    kr = k * params["issuance_per_period"]
    assert kr <= U64_MAX
    amount = min(kr, room)
    v = amount * params["reward_validators_bps"] // 10000
    p = amount * params["reward_pool_bps"] // 10000
    t = amount - v - p
    credits = {}

    def credit(acct, x):
        if x:  # ADR-0021: zero credits are no-ops
            credits[acct] = credits.get(acct, 0) + x

    w = sum(pw for _, pw, _ in validators)
    given = 0
    for _, pw, acct in sorted(validators):
        share = v * pw // w
        credit(acct, share)
        given += share
    t += v - given
    credit(REWARDS_POOL, p)
    credit(TREASURY, t)
    return credits, amount, done, cs["skipped_periods"] + (n - k)


def operator_allocation(total, validators):
    """§11.5: largest remainders; ties by ascending consensus address. validators: list of (address, power).
    Returns dict address -> amount; the sum is exactly `total`."""
    w = sum(pw for _, pw in validators)
    base = {a: total * pw // w for a, pw in validators}
    rem = sorted(((-(total * pw % w), a) for a, pw in validators))
    left = total - sum(base.values())
    for _, a in rem[:left]:
        base[a] += 1
    assert sum(base.values()) == total
    return base
