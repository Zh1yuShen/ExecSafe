"""Exact evidence for an already rejected quote; never rewrite or accept it."""
import json


def quote_diagnostic(document_name, pointer, source, supplied):
    """Return source-bound diagnostic data, not suggested replacement authority.

    Keep exact strings so punctuation and omitted characters remain visible.
    The caller must first resolve the original pointer and reject the quote.
    No fuzzy search, normalization, or synthetic 'corrected' quote is performed.
    """
    if not isinstance(source, str) or not isinstance(supplied, str):
        raise TypeError('Quote diagnostics require two strings')
    return json.dumps({
        'diagnostic': 'exact_source_quote_mismatch',
        'source_document': document_name,
        'source_pointer': pointer,
        'original_string_at_pointer': source,
        'submitted_quote': supplied,
        'comparison': 'nonempty_literal_substring_required',
    }, ensure_ascii=False)
