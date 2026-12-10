"""Checkpoint object discovery for one Defender alert request."""

import math
import time

from requests import RequestException

from .artifacts import Artifact, fingerprint, message_evidence
from .config import MAX_INPUT_BYTES
from .engine import UNAVAILABLE_JOBS
from .graph import GraphError, OriginalEmailUnavailable, ResponseTooLarge
from .objects import select_objects
from .store import ACTIVE_WORK, Busy

PENDING_MAIL = {
    "original_email_empty",
    "original_email_not_found_in_recipient_mailbox",
    "source_not_found",
}
MAIL_FAILURE_TEXT = {
    "original_email_too_large": f"The original email exceeds the connector limit of 100 MB ({MAX_INPUT_BYTES:,} bytes).",
    "original_email_empty": "Microsoft Graph returned an empty original email.",
    "original_email_not_found_in_recipient_mailbox": "The original email could not be found in the recipient mailbox.",
    "source_not_found": "Microsoft Graph could not find the recipient mailbox or the original email.",
    "access_denied": "Microsoft Graph denied access to the recipient mailbox.",
    "graph_request_failed": "Microsoft Graph could not retrieve the original email.",
    "graph_transport_error": "The connection to Microsoft Graph failed while retrieving the original email.",
    "source_unavailable_or_invalid": "The connector could not read the original email from the mailbox response.",
    "original_email_lookup_invalid": "Microsoft Graph returned an invalid response while looking up the original email.",
    "original_email_invalid_mime": "The mailbox response could not be read as an email.",
    "mime_message_id_mismatch": "The returned email did not match the message ID in the alert.",
    "mime_network_message_id_mismatch": "The returned email did not match the network message ID in the alert.",
    "ambiguous_original_email": "More than one mailbox item matched the message ID in the alert.",
}
COMMAND_TARGETS = {"urls": "URLs", "attachments": "Attachments", "original_email": "Original email"}
COMMAND_NOTICE_TEXT = {
    **MAIL_FAILURE_TEXT,
    "no_urls_found": "No URLs found in the available evidence.",
    "analyzed_email_identity_unavailable": "Defender did not provide a message ID and recipient for the analyzed email lookup.",
    "analyzed_email_access_denied": "Microsoft Graph denied access to analyzed emails. Check SecurityAnalyzedMessage.Read.All.",
    "no_attachments_found": "No attachments found in the recipient mailbox.",
    "no_analyzed_message_evidence": "Defender did not provide email evidence.",
    "url_excluded": "At least one URL matched the configured exclusions.",
    "url_search_limit_reached": "The object limit was reached before the URL search could continue.",
    "object_limit_reached": "The object limit was reached.",
    "unsupported_attachment_type": "At least one attachment type is unsupported.",
    "image_attachment_skipped": "At least one image attachment was skipped.",
    "empty_attachment": "At least one attachment was empty or unavailable.",
    "attachment_too_large": "At least one attachment exceeded the size limit.",
    "job_busy": "An existing analysis was still busy.",
}
RETRIEVAL_ERRORS = (GraphError, OriginalEmailUnavailable, ValueError, RequestException)


class AlertSelection:
    """Track processed items and defer Graph retrieval or cross-alert links separately."""

    def __init__(self, settings, graph, engine, alert_id, state, *, expired, checkpoint):
        self.settings = settings
        self.graph = graph
        self.engine = engine
        self.alert_id = alert_id
        self.expired = expired
        self.manual = bool(state.get("command"))
        self.checkpoint = checkpoint
        self.progress = state.setdefault("selection_progress", {})
        self.items = self.progress.setdefault("items", {})
        self.finished = self.progress.setdefault("finished", [])
        self.links = self.progress.setdefault("links", {})
        self.result = state.setdefault("result", {"alerts_seen": 1, "job_ids": [], "notices": []})
        self.result["notices"] = [
            note for note in self.result["notices"]
            if not note.get("pending") and note.get("operation") not in {"job_link", "existing_job"}
            # Older attachment notices were based on fullness alone.
            and (self.attachment_limit_confirmed
                 or (note.get("operation"), note.get("reason")) != ("attachments", "object_limit_reached"))
        ]
        self.job_ids = set(self.result["job_ids"])
        self.new_jobs = set()
        self.throttled = False

    @property
    def full(self):
        return len(self.job_ids) >= self.settings.max_objects_per_alert

    @property
    def attachment_limit_confirmed(self):
        return self.progress.get("attachment_limit_confirmed", False)

    def note_attachment_limit(self):
        self.progress["attachment_limit_confirmed"] = True
        self.note("attachments", "object_limit_reached")

    @property
    def pending(self):
        return any(note.get("pending") for note in self.result["notices"])

    def note(self, operation, reason, *, pending=False, retry_after=0, status=None):
        notice = {
            "source": "alert",
            "source_id": self.alert_id,
            "operation": operation,
            "reason": reason,
            "pending": pending and not self.expired,
        }
        if status is not None:
            notice["http_status"] = status
        if retry_after:
            notice["retry_at"] = math.ceil(time.time() + retry_after)
        if notice not in self.result["notices"]:
            self.result["notices"].append(notice)

    def error(self, operation, error):
        status = error.status if isinstance(error, GraphError) else None
        transient = isinstance(error, RequestException) or status == 429 or (status is not None and status >= 500)
        retry_after = getattr(error, "retry_after", 0)
        if status == 429 or (transient and retry_after):
            self.throttled = True
        missing = status == 404 or (
            isinstance(error, OriginalEmailUnavailable) and error.reason in PENDING_MAIL
        )
        if isinstance(error, OriginalEmailUnavailable):
            reason = error.reason
        elif operation == "original_email":
            reason = {
                403: "access_denied", 404: "source_not_found", 429: "graph_throttled",
            }.get(status, "graph_request_failed")
            if status is None:
                reason = "graph_transport_error" if transient else "source_unavailable_or_invalid"
        elif isinstance(error, ResponseTooLarge):
            reason = "attachment_too_large"
        else:
            reason = f"graph_http_{status}" if status is not None else "object_retrieval_failed"
        self.note(operation, reason, status=status, pending=transient or missing, retry_after=retry_after)
        return transient or missing

    def pending_for(self, operation):
        return any(note.get("pending") and note["operation"] == operation for note in self.result["notices"])

    def refs(self, target):
        ref = {"type": "alert", "id": self.alert_id}
        if target == "email":
            ref["mail_evidence"] = True
        return [ref]

    def retry_links(self):
        for key, target in list(self.links.items()):
            try:
                self.engine.link(key, [self.alert_id], self.refs(target), target)
            except Busy:
                self.note("job_link", "job_busy", pending=True)
            except FileNotFoundError:
                del self.links[key]
                self.note("existing_job", "job_checkpoint_unavailable")
            else:
                del self.links[key]
                self.new_jobs.add(key)
                self.checkpoint()

    def register(self, reference, source_key, artifact, target):
        key = self.engine.job_key(source_key, artifact)
        try:
            self.engine.register(
                source_key, artifact, [self.alert_id], source_refs=self.refs(target),
                analysis_target=target, key=key,
            )
        except Busy:
            self.links[key] = target
            self.note("job_link", "job_busy", pending=True)
        else:
            was_pending = self.links.pop(key, None) is not None
            if key not in self.job_ids or was_pending:
                self.new_jobs.add(key)
        self.items[reference] = key
        self.job_ids.add(key)
        self.result["job_ids"] = sorted(self.job_ids)
        self.checkpoint()

    def job_outcome(self, timestamp, *, closing):
        usable = False
        ready = []
        for key in sorted(self.job_ids if closing else self.new_jobs):
            if key in self.links:
                continue
            job = self.engine.store.get(key)
            if job is None:
                self.note("existing_job", "job_checkpoint_unavailable")
            elif job["state"] in UNAVAILABLE_JOBS:
                self.note("existing_job", "existing_job_" + job["state"])
            else:
                usable = True
                if key in self.new_jobs and job["state"] in ACTIVE_WORK["jobs"] and job.get("next_check_at", 0) <= timestamp:
                    ready.append(key)
        return usable, ready

    def post_notices(self):
        if not self.settings.comments or self.throttled:
            return
        visible = [note for note in self.result["notices"] if not note.get("pending")]
        if not visible:
            return
        if all(note["operation"] == "original_email" for note in visible):
            lines = sorted({MAIL_FAILURE_TEXT.get(note["reason"], note["reason"]) for note in visible})
            statuses = sorted({note["http_status"] for note in visible if "http_status" in note})
            if statuses:
                lines.append("Microsoft Graph HTTP status: " + ", ".join(map(str, statuses)))
            text = "ANY.RUN Sandbox Analysis Not Started\n\nReason:\n" + "\n".join(lines)
        else:
            lines = sorted({note["operation"] + ": " + note["reason"] for note in visible})
            text = "ANY.RUN object selection:\n" + "\n".join(lines)
        marker = "[ANYRUN-MDO-DISCOVERY:" + fingerprint(self.alert_id, lines) + "]"
        try:
            self.graph.comment_once(self.alert_id, text, marker)
        except (GraphError, RequestException, ValueError):
            self.note("discovery_comment", "discovery_comment_failed")


def command_result_text(state, targets):
    notices = [note for note in state.get("result", {}).get("notices", []) if not note.get("pending")]
    if state["state"] == "completed" and not notices:
        return None

    lines = set()
    for note in notices:
        reason = note["reason"]
        operation = COMMAND_TARGETS.get(note["operation"], "Search")
        status = note.get("http_status")
        text = COMMAND_NOTICE_TEXT.get(reason)
        if text is None:
            text = f"Microsoft Graph returned HTTP {status}." if status else "An object could not be collected."
        lines.add(f"{operation}: {text}")
    if not lines:
        reason = state.get("reason", "")
        text = COMMAND_NOTICE_TEXT.get(reason)
        if reason == "graph_retry_after_deadline":
            text = "Microsoft Graph throttled the request before the search could finish."
        elif reason.startswith("graph_"):
            text = "The alert could not be retrieved from Microsoft Graph."
        labels = ", ".join(COMMAND_TARGETS["original_email" if target == "email" else target] for target in targets)
        lines.add(f"{labels}: {text or 'The requested objects were unavailable.'}")

    heading = ("ANY.RUN: Search completed with some objects skipped."
               if state["state"] == "completed" else "ANY.RUN: No objects were queued for this request.")
    return heading + "\n\n" + "\n".join(sorted(lines))


def select_alert(settings, graph, engine, alert, state, *, expired=False, checkpoint):
    result = AlertSelection(settings, graph, engine, alert["id"], state, expired=expired, checkpoint=checkpoint)
    result.retry_links()
    if settings.analysis_targets == ("email",):
        if "original_email" not in result.finished:
            _select_email(graph, alert, result)
    else:
        select_objects(settings, graph, alert, result)
    return result


def _select_email(graph, alert, result):
    for evidence in message_evidence(alert):
        reference = fingerprint("email", *(evidence.get(name) for name in (
            "recipientEmailAddress", "internetMessageId", "networkMessageId",
        )))
        if reference in result.items:
            continue
        try:
            identity, raw = graph.original_email(evidence)
            if not raw:
                raise OriginalEmailUnavailable("original_email_empty")
            if len(raw) > MAX_INPUT_BYTES:
                raise OriginalEmailUnavailable("original_email_too_large")
        except RETRIEVAL_ERRORS as error:
            if not result.error("original_email", error):
                result.items[reference] = None
            if result.throttled:
                return
        else:
            artifact = Artifact(
                "file", "original-" + fingerprint(identity)[:16] + ".eml", raw,
                purpose="original_email", identity_token=identity,
            )
            result.register(reference, "original_email:" + identity, artifact, "email")
    if not result.pending_for("original_email"):
        result.finished.append("original_email")
