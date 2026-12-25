"""Recognize exact analysis commands in Graph alert comments."""

from datetime import datetime

from .artifacts import fingerprint

COMMANDS = {
    'ANYRUN EMAIL': ('email',),
    'ANYRUN URL': ('urls',),
    'ANYRUN FILE': ('attachments',),
    'ANYRUN ANALYZE': None,
}


def analysis_commands(alert, activation, through=None):
    comments = alert.get('comments')
    if not isinstance(comments, list):
        return []
    since = datetime.fromisoformat(activation)
    until = datetime.fromisoformat(through) if through else None
    candidates = set()
    for comment in comments:
        if not isinstance(comment, dict):
            continue
        body = comment.get('comment')
        author = comment.get('createdByDisplayName')
        timestamp = comment.get('createdDateTime')
        if (
            not isinstance(body, str)
            or not isinstance(author, str)
            or not isinstance(timestamp, str)
        ):
            continue
        command = body.strip().upper()
        if command not in COMMANDS or not author.strip():
            continue
        try:
            date = datetime.fromisoformat(timestamp)
        except ValueError:
            continue
        if date.tzinfo is not None and date >= since and (until is None or date <= until):
            # Include the original timestamp so Graph's full precision is retained.
            candidates.add((date, timestamp, author.strip().casefold(), command))
    return [
        {'id': fingerprint(command, timestamp, author), 'targets': COMMANDS[command]}
        for _, timestamp, author, command in sorted(candidates)
    ]
