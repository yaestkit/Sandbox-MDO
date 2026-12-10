"""Submit one object and checkpoint each independently available report."""

import math
import time

from .api_errors import SandboxAPIError, SandboxTransportError, SubmissionRejected
from .artifacts import basename, display_url
from .endpoint_indicators import plan_indicator_import
from .formatting import (
    clear_indicators,
    generate_analysis_summary_comment,
    generate_task_uuid_comment,
    get_task_url,
    ioc_comments,
)
from .graph import COMMENT_TEXT_LIMIT
from .store import now

REQUEST_TIMEOUT_SECONDS = 60
SUBMIT_TIMEOUT_SECONDS = 300
EXPLICIT_REJECTIONS = {400, 401, 403, 413, 422, 429}
ALERT_REOPEN_COMMENT = "status_reopened"
REOPEN_VERDICTS = {"malicious", "malicious activity", "suspicious", "suspicious activity"}


class RecoveryRequired(RuntimeError):
    """The submission may have succeeded. Resume it using its confirmed UUID."""


class SubmissionNotSent(TimeoutError):
    """The deadline expired before the transport sent the POST."""


class TaskFailed(RuntimeError):
    """Sandbox reports that the submitted task failed."""


class ReportPending(RuntimeError):
    """Resume a report after its polling delay."""

    def __init__(self, stage, *, retry_after=0, progress=None):
        self.stage = stage
        self.retry_after = retry_after
        self.progress = progress


def process_analysis(state, connector, checkpoint, *, deadline, file_bytes=None, sha256=None,
                     indicator_action="Disabled"):
    artifact = state["artifact"]
    options = state["options"]
    item = dict(state.get("analysis") or {})
    kind = artifact["kind"]
    evidence = basename(artifact["value"]) if kind == "file" else display_url(artifact["value"])[:500]
    item.update(analysis_type=kind, evidence=evidence)

    if not item.get("task_uuid"):
        if sha256 is not None:
            item["sha256"] = sha256
        item.update(submission_intent=True, submission_started_at=now())
        checkpoint("submitting_to_anyrun", item)
        try:
            if kind == "file":
                task_uuid = connector.run_file_analysis(file_content=file_bytes, filename=evidence, **options)
            else:
                task_uuid = connector.run_url_analysis(obj_url=artifact["value"], **options)
        except SubmissionNotSent:
            checkpoint("submission_deferred", {})
            raise
        except SandboxAPIError as error:
            item["submission_http_status"] = error.status_code
            if error.status_code not in EXPLICIT_REJECTIONS:
                checkpoint("submitting_to_anyrun", item)
                raise RecoveryRequired() from error
            item.update(submission_intent=False, submission_rejected=True)
            checkpoint("submission_rejected", item)
            if error.status_code == 429:
                raise
            raise SubmissionRejected(str(error)) from error
        except Exception as error:
            raise RecoveryRequired() from error
        if not task_uuid:
            raise RecoveryRequired()
        item.update(task_uuid=str(task_uuid), task_url=get_task_url(task_uuid), submitted_at=now())
        checkpoint("submitted_to_anyrun", item, {"started": generate_task_uuid_comment(evidence, task_uuid)})
    else:
        task_uuid = item["task_uuid"]
        if "started" not in state.get("messages", {}) and not item.get("reference_commented"):
            checkpoint("submitted_to_anyrun", item, {"started": generate_task_uuid_comment(evidence, task_uuid)})

    if not item.get("verdict"):
        report = _read_report(connector, task_uuid, "json", "waiting_for_verdict", deadline)
        verdict = _report_value(report, "data", "analysis", "scores", "verdict", "threatLevelText")
        status = _report_value(report, "data", "status")
        if status is None:
            status = _report_value(report, "data", "analysis", "status")
        status_text = str(status).upper()
        if status_text in {"FAILED", "-1"}:
            raise TaskFailed("ANY.RUN analysis reported a failed task.")
        remaining = _remaining_seconds(report)
        if not verdict or status_text not in {"DONE", "COMPLETED", "100"} or remaining not in (None, 0):
            raise ReportPending("waiting_for_verdict", progress={
                "anyrun_task_status": status if isinstance(status, (str, int)) else None,
                "anyrun_seconds_remaining": remaining,
            })
        report_url = _report_value(report, "data", "analysis", "permanentUrl") or item["task_url"]
        item.update(
            verdict=verdict,
            threat_score=_report_value(report, "data", "analysis", "scores", "verdict", "score"),
            task_url=display_url(str(report_url))[:500],
        )
    if "summary" not in state.get("messages", {}):
        summary = generate_analysis_summary_comment(
            evidence, item["verdict"], item.get("threat_score"), item["task_url"],
        )
        messages = {"summary": summary}
        verdict = str(item["verdict"]).strip()
        if verdict.casefold() in REOPEN_VERDICTS:
            messages[ALERT_REOPEN_COMMENT] = verdict
        checkpoint("verdict_received", item, messages)

    messages = {}
    if "indicators_count" not in item:
        try:
            indicators = clear_indicators(_read_report(connector, task_uuid, "ioc", "waiting_for_ioc", deadline))
        except SandboxAPIError as error:
            item["ioc_error"] = f"sandbox_http_{error.status_code}"
        else:
            item["indicators_count"] = len(indicators)
            messages = ioc_comments(indicators, COMMENT_TEXT_LIMIT)
            delivery = plan_indicator_import(indicator_action, indicators)
            if delivery:
                item["endpoint_indicator_import"] = delivery
    item["enriched"] = True
    checkpoint("analysis_completed", item, messages)


def _read_report(connector, task_uuid, report_format, stage, deadline):
    if time.monotonic() >= deadline:
        raise ReportPending(stage)
    try:
        return connector.get_analysis_report(task_uuid, report_format=report_format)
    except SandboxAPIError as error:
        if error.status_code in {404, 409, 425, 429} or error.status_code >= 500:
            raise ReportPending(stage, retry_after=error.retry_after) from error
        raise
    except (SandboxTransportError, TimeoutError) as error:
        raise ReportPending(stage) from error


def _remaining_seconds(report):
    for path in (("data", "remaining"), ("data", "seconds_remaining"), ("data", "analysis", "remaining")):
        try:
            value = float(_report_value(report, *path))
        except (ValueError, TypeError):
            continue
        return max(0, value) if math.isfinite(value) else None
    return None


def _report_value(report, *path):
    value = report
    for key in path:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value
