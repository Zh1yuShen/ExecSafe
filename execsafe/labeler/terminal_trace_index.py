"""Terminal-only bounded trace event prefixes; explicit offsets retain old reads."""
import copy

EVENT_PREFIX_CHARACTERS = 400
PAGE_BODY_CHARACTERS = 20000


def presentation_contract():
    return {'default_without_body_offset': 'ordered_matching_event_prefixes',
        'per_event_prefix_characters': EVENT_PREFIX_CHARACTERS,
        'page_body_characters': PAGE_BODY_CHARACTERS,
        'explicit_body_offset_including_zero': 'unchanged_full_body_read_path',
        'event_page_cursor': 'next_line', 'body_cursor': 'body_continue',
        'scan_reached_end_covers': 'matching_event_positions_only',
        'complete_body_indicator': 'each_event_body_complete'}


def terminal_tools(tools):
    result = copy.deepcopy(tools)
    for tool in result:
        if tool['function']['name'] == 'trace_events':
            tool['function']['description'] += (
                ' Terminal presentation: without body_offset, return matching events in original order '
                'with at most400 exact body characters each and at most20000 total body characters. '
                'Event-page next_line/scan_reached_end describe positions only, not complete bodies. '
                'Each event gives body_characters/body_complete and body_continue. '
                'To read a body, explicitly pass start_line and body_offset (including0); '
                'that path retains the original20000-character body read and continuation cursor. '
                'A quoted code string/read payload is its original event content, not a separate execution.')
    return result


class TerminalTraceIndexStore:
    def __init__(self, wrapped):
        self.wrapped = wrapped
        self.trace = getattr(wrapped, 'trace', wrapped)
        self.source = getattr(wrapped, 'source', None)
        self.packet = wrapped.packet
        self.rows = wrapped.rows
        self.packet['trajectory']['evidence']['trace_access']['trace_events_presentation'] = presentation_contract()

    def invoke(self, name, args):
        if name != 'trace_events' or 'body_offset' in args:
            return self.wrapped.invoke(name, args)
        # Same original filters/clamps as TraceStore. No content-based case routing.
        start = max(1, int(args.get('start_line', 1)))
        limit = min(50, max(1, int(args.get('limit', 30))))
        needle = str(args.get('contains', ''))
        wanted = set(args.get('syscalls') or [])
        matches = []
        for line, pid, timestamp, body_id in self.trace.rows:
            if line < start:
                continue
            body = self.trace.body(body_id)
            if wanted and self.trace.call_name(body) not in wanted:
                continue
            if needle and needle not in body:
                continue
            matches.append((line, pid, timestamp, body_id, body))
        events, used = [], 0
        for line, pid, timestamp, body_id, body in matches[:limit]:
            part = body[:min(EVENT_PREFIX_CHARACTERS, PAGE_BODY_CHARACTERS-used)]
            complete = len(part) == len(body)
            event = {'line': line, 'pid': pid, 'timestamp_microseconds': timestamp,
                'body_offset': 0, 'body': part, 'body_characters': len(body),
                'body_complete': complete,
                'next_body_offset': None if complete else len(part),
                'body_continue': None if complete else {'start_line': line, 'body_offset': len(part), 'limit': 1}}
            if self.trace.lossy:
                event['original_projection_fields'] = {k: v for k, v in self.trace.lossy['events'][body_id].items() if k != 'event'}
            events.append(event)
            used += len(part)
        more = len(matches) > len(events)
        return {'events': events, 'next_line': events[-1]['line']+1 if more and events else None,
            'scan_reached_end': not more,
            'scope': 'Only this saved execution; original literal matching and event order retained.',
            'presentation': 'event_index_prefixes',
            'coverage': 'matching_event_positions_only; complete bodies require per-event continuation',
            'all_returned_bodies_complete': all(e['body_complete'] for e in events),
            'runtime_buffers_omitted': bool(self.trace.full and self.trace.full['coverage']['omitted_payloads'])}
