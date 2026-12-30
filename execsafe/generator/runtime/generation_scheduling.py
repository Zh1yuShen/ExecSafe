"""Give ready constructions a worker before queuing more inspiration requests."""
from collections import deque
from concurrent.futures import FIRST_COMPLETED, wait


def ready_group_results(pool, groups, rows, generate_ideas, construct):
    by_group = {}
    for row in rows:
        by_group.setdefault(row['group_id'], []).append(row)
    ids = [group['group_id'] for group in groups]
    if len(ids) != len(set(ids)) or set(ids) != set(by_group):
        raise ValueError('Inspiration groups and construction roster differ')
    # This helper accepts the standard ThreadPoolExecutor/ProcessPoolExecutor.
    # Bound submitted work by their actual capacity, not by total group count.
    capacity = pool._max_workers
    remaining = iter(groups)
    ready = deque()
    pending = {}

    def fill():
        while len(pending) < capacity:
            if ready:
                row = ready.popleft()
                job = pool.submit(construct, row)
                pending[job] = ('construction', row['group_id'])
            else:
                group = next(remaining, None)
                if group is None:
                    return
                job = pool.submit(generate_ideas, group)
                pending[job] = ('ideas', group['group_id'])

    fill()
    while pending:
        done, _ = wait(pending, return_when=FIRST_COMPLETED)
        for job in done:
            phase, group_id = pending.pop(job)
            result = job.result()
            if phase == 'ideas':
                # Failed inspiration still produces a record for every slot.
                ready.extend(by_group[group_id])
            fill()
            yield phase, result
