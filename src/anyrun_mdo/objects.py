"""Select individual URLs and attachments from alert and mailbox evidence."""

import re
from urllib.parse import urlsplit, urlunsplit

from requests import RequestException

from . import __version__
from .artifacts import Artifact, basename, fingerprint, message_evidence
from .config import MAX_INPUT_BYTES
from .graph import GraphError

RETRIEVAL_ERRORS = (GraphError, ValueError, RequestException)


def valid_url(value):
    if not isinstance(value, str) or len(value) > 8192 or any(ord(char) < 33 for char in value):
        return None
    try:
        parts = urlsplit(value)
        if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username is not None:
            return None
        parts.port  # Accessing the port validates malformed values.
    except ValueError:
        return None
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))


def select_objects(settings, graph, alert, selection):
    if "attachments" in settings.analysis_targets and "attachments" not in selection.finished:
        if not selection.attachment_limit_confirmed:
            _select_attachments(graph, alert, selection)
        if not selection.pending_for("attachments"):
            selection.finished.append("attachments")
    if "urls" in settings.analysis_targets and "urls" not in selection.finished:
        _select_urls(settings, graph, alert, selection)
        if not selection.pending_for("urls"):
            selection.finished.append("urls")


def _select_attachments(graph, alert, selection):
    messages = message_evidence(alert)
    if not messages:
        selection.note("attachments", "no_analyzed_message_evidence", pending=True)
        return
    for evidence in messages:
        try:
            path, items = graph.mail_attachment_items(evidence)
            saw_attachment = False
            for item in items:
                saw_attachment = True
                _select_attachment(graph, path, item, selection)
                if selection.throttled or selection.attachment_limit_confirmed:
                    return
            if not saw_attachment:
                selection.note("attachments", "no_attachments_found",
                               pending=selection.manual or bool(evidence.get("attachmentsCount")))
        except RETRIEVAL_ERRORS as error:
            selection.error("attachments", error)
            if selection.throttled:
                return


def _attachment_rejection(item):
    if not isinstance(item, dict):
        return "invalid_attachment_metadata"
    if item.get("@odata.type") != "#microsoft.graph.fileAttachment":
        return "unsupported_attachment_type"
    if str(item.get("contentType", "")).lower().startswith("image/"):
        return "image_attachment_skipped"
    name = item.get("name")
    if not isinstance(name, str) or not name:
        return "attachment_name_missing"
    attachment_id = item.get("id")
    if not isinstance(attachment_id, str) or not attachment_id:
        return "attachment_id_missing"
    size = item.get("size")
    if type(size) is int and size > MAX_INPUT_BYTES:
        return "attachment_too_large"
    return None


def _select_attachment(graph, path, item, selection):
    reason = _attachment_rejection(item)
    if reason:
        if not selection.full:
            selection.note("attachments", reason)
        return
    attachment_id = item["id"]
    reference = fingerprint("attachment", path, attachment_id)
    if reference in selection.items:
        return
    if selection.full:
        selection.note_attachment_limit()
        return
    try:
        content = graph.attachment_bytes(path, attachment_id)
    except RETRIEVAL_ERRORS as error:
        if not selection.error("attachments", error):
            selection.items[reference] = None
        return
    if not content:
        selection.note("attachments", "empty_attachment", pending=True)
    elif len(content) > MAX_INPUT_BYTES:
        selection.note("attachments", "attachment_too_large")
    else:
        selection.register(
            reference, "graph_attachment", Artifact("file", basename(item["name"]), content, purpose="graph_attachment"),
            "attachments",
        )


def _valid_urls(values):
    return {url for value in values if (url := valid_url(value))}


def _analyzed_urls(graph, messages, selection, alert_created_at, diagnostics):
    identities = {}
    for evidence in messages:
        network_id = evidence.get("networkMessageId")
        recipient = evidence.get("recipientEmailAddress")
        if all(isinstance(value, str) and value.strip() and len(value) <= limit
               and all(ord(char) >= 32 for char in value)
               for value, limit in ((network_id, 200), (recipient, 320))):
            identity = (network_id.strip(), recipient.strip())
            if not identities.get(identity):
                identities[identity] = evidence.get("receivedDateTime")
    if not identities:
        selection.note("urls", "analyzed_email_identity_unavailable", pending=True)
        return set()

    urls = set()
    list_cache = {}
    for (network_id, recipient), received_at in sorted(identities.items()):
        try:
            urls.update(_valid_urls(graph.analyzed_email_urls(
                network_id, recipient, received_at, alert_created_at=alert_created_at,
                list_cache=list_cache, diagnostics=diagnostics,
            )))
        except RETRIEVAL_ERRORS as error:
            if isinstance(error, GraphError) and error.status == 403:
                selection.note("urls", "analyzed_email_access_denied", status=403)
                break
            selection.error("urls", error)
            if selection.throttled:
                break
    return urls


def _select_urls(settings, graph, alert, selection):
    urls = []
    evidence = alert.get("evidence")
    if isinstance(evidence, list):
        urls.extend(
            item.get("url") for item in evidence
            if isinstance(item, dict) and str(item.get("@odata.type", "")).endswith(".urlEvidence")
        )
    messages = message_evidence(alert)
    for item in messages:
        if isinstance(item.get("urls"), list):
            urls.extend(item["urls"])

    evidence_urls = _valid_urls(urls)
    lookup = {
        "runtime_version": __version__,
        "evidence_urls": len(evidence_urls),
    }
    selection.result["url_lookup"] = lookup
    evidence_eligible = _queue_urls(settings, selection, evidence_urls)

    analyzed_urls = set()
    if not selection.full and not selection.throttled and (messages or not evidence_urls):
        diagnostics = dict.fromkeys((
            "list_requests", "date_bounded_requests", "email_rows", "matched_emails", "url_rows",
        ), 0)
        lookup["analyzed_emails"] = diagnostics
        analyzed_urls = _analyzed_urls(graph, messages, selection, alert.get("createdDateTime"), diagnostics)
        diagnostics["valid_urls"] = len(analyzed_urls)
        extra_urls = analyzed_urls - evidence_urls
        if extra_urls:
            selection.result["url_source"] = "evidence_and_analyzed_emails" if evidence_eligible else "analyzed_emails"
            _queue_urls(settings, selection, extra_urls)

    if not evidence_eligible and not analyzed_urls and not any(
        note["operation"] == "urls" and note["reason"] != "url_excluded"
        for note in selection.result["notices"]
    ):
        if not selection.full:
            selection.note("urls", "no_urls_found", pending=True)
        elif selection.manual:
            selection.note("urls", "url_search_limit_reached")


def _queue_urls(settings, selection, urls):
    eligible = False
    for url in sorted(urls):
        reference = fingerprint("url", url)
        if reference in selection.items:
            eligible = True
            continue
        if any(re.search(pattern, url, re.IGNORECASE) for pattern in settings.url_exclusion_regex):
            selection.note("urls", "url_excluded")
            continue
        eligible = True
        artifact = Artifact("url", url, purpose="graph_url")
        if selection.full:
            if selection.engine.job_key("graph_url", artifact) in selection.job_ids:
                continue
            selection.note("urls", "object_limit_reached")
            break
        selection.register(reference, "graph_url", artifact, "urls")
    return eligible
