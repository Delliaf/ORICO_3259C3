"""Synthetic F05 acceptance oracle. No firmware, bus, hardware, or patch input."""
import itertools
import json
from typing import NamedTuple


class Request(NamedTuple):
    owner: int
    tag: int
    generation: int
    state: str
    outstanding: int


class Event(NamedTuple):
    owner: int
    tag: int
    generation: int
    kind: str


def expected(request, event):
    """Independent table of permitted transitions; no silicon assumptions."""
    if event[:3] != request[:3]:
        return request
    table = {
        ('pending', 'durable'): ('good', 1),
        ('pending', 'failed'): ('error', 1),
        ('pending', 'timeout'): ('error', 1),
        ('good', 'delivery'): ('retired_good', 0),
        ('error', 'delivery'): ('retired_error', 0),
    }
    state, count = table.get((request.state, event.kind), request[3:])
    return Request(*request[:3], state, count)


def reference(request, event, mutation=''):
    # Abstract proposed lifecycle, not an implementation of original firmware.
    if mutation != 'ignore_owner' and request.owner != event.owner:
        return request
    if mutation != 'ignore_tag' and request.tag != event.tag:
        return request
    if mutation != 'ignore_generation' and request.generation != event.generation:
        return request
    if request.state == 'pending':
        if event.kind == 'durable' or (mutation == 'unknown_good' and event.kind == 'unknown'):
            return request._replace(state='good')
        if event.kind in ('failed', 'timeout'):
            return request._replace(state='error')
        if mutation == 'early_retire' and event.kind == 'delivery':
            return request._replace(state='retired_good', outstanding=0)
    if request.state == 'error' and mutation == 'erase_error' and event.kind == 'durable':
        return request._replace(state='good')
    if request.state in ('good', 'error') and event.kind == 'delivery':
        return request._replace(state='retired_' + request.state, outstanding=0)
    if mutation == 'repeat_retire' and request.state.startswith('retired') and event.kind == 'delivery':
        return request._replace(outstanding=-1)
    return request


def run():
    states = ('pending', 'good', 'error', 'retired_good', 'retired_error')
    kinds = ('durable', 'failed', 'timeout', 'unknown', 'delivery')
    mutations = ('ignore_owner', 'ignore_tag', 'ignore_generation', 'unknown_good',
                 'early_retire', 'erase_error', 'repeat_retire')
    rejected = {m: 0 for m in mutations}
    events = [Event(*x) for x in itertools.product(range(2), range(2), range(2), kinds)]
    singles = sequences = 0
    for owner, tag, generation, state in itertools.product(range(2), range(2), range(2), states):
        req = Request(owner, tag, generation, state, int(not state.startswith('retired')))
        peer = Request(1-owner, tag, generation, 'pending', 1)
        pair = (req, peer)
        for event in events:
            want = tuple(expected(r, event) for r in pair)
            actual = tuple(reference(r, event) for r in pair)
            assert actual == want
            assert sum(a != b for a, b in zip(actual, pair)) <= 1
            for m in mutations:
                if tuple(reference(r, event, m) for r in pair) != want:
                    rejected[m] += 1
            singles += 1
            for later in events:
                want2 = tuple(expected(r, later) for r in want)
                actual2 = tuple(reference(r, later) for r in actual)
                assert actual2 == want2
                assert all(r.outstanding in (0, 1) for r in actual2)
                for before, after in zip(pair, actual2):
                    if before.state in ('error', 'retired_error'):
                        assert after.state in ('error', 'retired_error')
                    if before.state.startswith('retired'):
                        assert before == after
                sequences += 1
    assert all(rejected.values())
    return {'single_events': singles, 'two_event_sequences': sequences,
            'mutants_rejected': rejected, 'model_only': True,
            'original_firmware_executed': False, 'hardware_validated': False,
            'release_approved': False}


if __name__ == '__main__':
    print(json.dumps(run(), indent=2, sort_keys=True))
