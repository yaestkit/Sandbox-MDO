"""Persist Sandbox jobs and deliver their results to Defender."""

import hashlib
import logging
import math
import os
import secrets
import time
from datetime import datetime, timezone
from uuid import UUID

from . import __version__
from .analysis_options import for_artifact
from .api_errors import SandboxAPIError, SubmissionRejected
from .artifacts import basename, display_url, fingerprint
from .config import MAX_INPUT_BYTES
from .endpoint_indicators import IMPORT_COMMENT, flush_indicator_import
from .formatting import get_anyrun_base_domain, get_task_url, redact_url_queries, sanitize_error_text
from .graph import GraphError, MDO
from .incidents import flush_incidents, sibling
from .retry import delivery_delay
from .sandbox import (
    ALERT_REOPEN_COMMENT,
    SUBMIT_TIMEOUT_SECONDS,
    RecoveryRequired,
    ReportPending,
    TaskFailed,
    process_analysis,
)
from .sandbox_client import BoundedLinuxConnector, BoundedWindowsConnector
from .store import ACTIVE_WORK, now

DELIVERY_ATTEMPTS = 8
STEP_SECONDS = 90
REPORT_DELAY = 45
SUBMISSION_MODES = {
    ("original_email", "file"): "original_email",
    ("graph_url", "url"): "graph_url_v1",
    ("graph_attachment", "file"): "graph_attachment_v1",
}
UNAVAILABLE_JOBS = {"failed", "recovery_required", "paused_target_filter"}


class RecoveryConflict(ValueError):
    """The job cannot be resumed without risking another submission."""


class CheckpointError(RuntimeError):
    """The worker could not durably save a Sandbox checkpoint."""


class Engine:
    def __init__(self, settings, store, graph=None, connector_factory=None):
        self.settings = settings
        self.store = store
        self.graph = graph
        self.connector_factory = connector_factory

    def job_key(self, source_key, artifact):
        options = for_artifact(self.settings.options, artifact.kind)
        return fingerprint(self.settings.tenant, source_key, artifact.identity(), options)

    def register(
        self, source_key, artifact, alert_ids=(), *, source_refs=(), analysis_target=None, key=None,
    ):
        mode = SUBMISSION_MODES.get((artifact.purpose, artifact.kind))
        if mode is None:
            raise ValueError("Only original EML and verified Graph objects are supported")
        key = key or self.job_key(source_key, artifact)
        existing = self.store.get(key)
        if existing is None:
            target = {"kind": artifact.kind, "value": artifact.value}
            if artifact.kind == "file":
                reference = f"{key}/{secrets.token_hex(32)}/{artifact.digest}"
                target["input_ref"] = self.store.put_input(reference, artifact.content)
            data = {
                "job_id": key,
                "tenant": self.settings.tenant,
                "source_key": source_key,
                "created_at": now(),
                "updated_at": now(),
                "state": "queued",
                "attempts": 0,
                "artifact": target,
                "options": for_artifact(self.settings.options, artifact.kind),
                "alert_ids": sorted(set(alert_ids)),
                "messages": {},
                "delivered": [],
                "submission_mode": mode,
                "source_refs": list(source_refs),
            }
            if analysis_target:
                data["analysis_target"] = analysis_target
            if self.store.create(key, data):
                return key
            self.release_input(data)
            existing = self.store.get(key)
        self.link(key, alert_ids, source_refs, analysis_target, existing=existing)
        return key

    def link(self, key, alert_ids, source_refs, analysis_target, *, existing=None):
        if existing is None:
            existing = self.store.get(key)
        if not existing or existing["tenant"] != self.settings.tenant:
            raise FileNotFoundError(key)
        if set(alert_ids).issubset(existing.get("alert_ids", [])) and all(
            ref in existing.get("source_refs", []) for ref in source_refs
        ):
            return
        with self.store.job(key) as session:
            state = session.data
            added_alerts = set(alert_ids).difference(state["alert_ids"])
            state["alert_ids"] = sorted(set(state["alert_ids"]) | added_alerts)
            if added_alerts and state.get("messages") and state.get("analysis", {}).get("enriched"):
                state.update(state="comments_pending", next_check_at=0)
            refs = state.setdefault("source_refs", [])
            for ref in source_refs:
                if ref not in refs:
                    refs.append(ref)
            if analysis_target:
                state.setdefault("analysis_target", analysis_target)
            session.save()

    def recover(self, key, task_uuid=None):
        """Resume reports for a known task without another paid submission."""
        if task_uuid is not None:
            if not isinstance(task_uuid, str):
                raise ValueError("task_uuid must be a UUID string")
            task_uuid = str(UUID(task_uuid))
        with self.store.job(key) as session:
            state = session.data
            if state["tenant"] != self.settings.tenant:
                raise FileNotFoundError(key)
            analysis = state.get("analysis", {})
            saved_uuid = analysis.get("task_uuid")
            if not _supported_job(state) or analysis.get("submission_rejected"):
                raise RecoveryConflict("This job does not have a recoverable submission.")
            if saved_uuid and task_uuid and str(saved_uuid).lower() != task_uuid:
                raise RecoveryConflict("The supplied UUID differs from the saved task UUID.")
            if state["state"] == "recovery_required" and not saved_uuid:
                if not task_uuid or not analysis.get("submission_intent"):
                    raise RecoveryConflict("Supply the confirmed ANY.RUN task UUID for this submission.")
                analysis.update(task_uuid=task_uuid, task_url=get_task_url(task_uuid))
            elif state["state"] != "failed" or not saved_uuid:
                raise RecoveryConflict("Recovery requires an uncertain submission or a failed job with a saved UUID.")
            state.update(state="retryable", analysis=analysis, attempts=0, work_started_at=now(), next_check_at=0)
            state.pop("error", None)
            state.pop("next_analysis_at", None)
            session.save()
            return public_status(state)

    def run(self, key):
        with self.store.job(key) as session:
            state = session.data
            if state["tenant"] != self.settings.tenant:
                raise ValueError("Job tenant does not match current configuration")
            timestamp = int(time.time())
            if state.get("next_check_at", 0) > timestamp:
                return public_status(state)
            if not _supported_job(state):
                if state["state"] != "paused_target_filter":
                    state.update(state="paused_target_filter", reason="obsolete_submission_mode")
                    state.pop("next_check_at", None)
                    session.save()
                return public_status(state)
            analysis = state.get("analysis", {})
            if (
                state["state"] not in ACTIVE_WORK["jobs"]
                and state["state"] != "planned"
                and not analysis.get("enriched")
            ):
                return public_status(state)

            has_uuid = bool(analysis.get("task_uuid"))
            rejected = analysis.get("submission_rejected")
            if rejected and analysis.get("submission_http_status") != 429:
                state.update(state="failed", error="ANY.RUN explicitly rejected the saved submission.")
                session.save()
                return public_status(state)
            if analysis.get("submission_intent") and not has_uuid and not rejected:
                self._mark_uncertain(state)
                session.save()
                return public_status(state)
            if not self.settings.submit and not has_uuid:
                state["state"] = "planned"
                state.pop("next_check_at", None)
                session.save()
                return public_status(state)

            if has_uuid and self.release_input(state):
                session.save()
            if not analysis.get("enriched") and state.get("next_analysis_at", 0) <= timestamp:
                self._advance(session, timestamp)
            analysis = state.get("analysis", {})
            if analysis.get("task_uuid") and self.release_input(state):
                session.save()

            deliveries = (
                flush_indicator_import(self.settings, session),
                self.flush(session),
                flush_incidents(self.settings, self.graph, self.store, session),
            )
            due = [scheduled for scheduled in deliveries if scheduled is not None]
            if analysis.get("enriched"):
                if due:
                    state["state"] = "comments_pending"
                else:
                    state["state"] = self._completed_state(state)
                    state.pop("error", None)
            elif state["state"] in ACTIVE_WORK["jobs"]:
                due.append(state["next_analysis_at"])
            if due:
                state["next_check_at"] = min(due)
            else:
                state.pop("next_check_at", None)
            session.save()
            return public_status(state)

    def _advance(self, session, timestamp):
        state = session.data
        analysis = state.get("analysis", {})
        started = datetime.fromisoformat(state.setdefault("work_started_at", now()))
        job_remaining = self.settings.job_seconds - (datetime.now(timezone.utc) - started).total_seconds()
        if job_remaining <= 0 or state["attempts"] >= 10:
            if analysis.get("verdict") and "summary" in state.get("messages", {}):
                analysis.update(ioc_error="ioc_retry_limit", enriched=True)
                state["stage"] = "analysis_completed"
            else:
                state.update(state="failed", error="Job retry/time budget exceeded; saved task UUID was retained.")
            return

        started_at = time.monotonic()
        budget_ends_at = timestamp + math.ceil(job_remaining)
        step_seconds = min(self.settings.work_seconds, STEP_SECONDS, job_remaining)
        deadline = started_at + step_seconds
        submission_deadline = None
        file_bytes = None
        digest = None
        artifact = state["artifact"]
        if artifact["kind"] == "file" and not analysis.get("task_uuid"):
            try:
                file_bytes = self.store.input(artifact["input_ref"])
            except FileNotFoundError:
                state.update(state="failed", error="Staged file is unavailable before submission.")
                return
            digest = hashlib.sha256(file_bytes).hexdigest()
            if digest != artifact["input_ref"].rsplit("/", 1)[-1]:
                state.update(state="failed", error="Stored input SHA-256 mismatch before submission.")
                return
            extra = max(0, SUBMIT_TIMEOUT_SECONDS - step_seconds)
            transfer = step_seconds + math.ceil(extra * min(len(file_bytes), MAX_INPUT_BYTES) / MAX_INPUT_BYTES)
            submission_deadline = started_at + min(transfer, self.settings.work_seconds, job_remaining)

        state.update(state="running", next_check_at=timestamp + 120)
        state["attempts"] += 1
        if analysis.get("submission_rejected"):
            state.pop("analysis", None)
        session.save()

        def checkpoint(stage, item, messages=None):
            state.update(stage=stage, analysis=item.copy())
            if messages:
                state.setdefault("messages", {}).update(messages)
            if stage == "submitting_to_anyrun" and submission_deadline is not None:
                seconds_left = submission_deadline - time.monotonic()
                state["next_check_at"] = max(state["next_check_at"], math.ceil(time.time() + seconds_left) + 30)
            try:
                session.save()
            except Exception as error:
                raise CheckpointError() from error

        try:
            with self.connector(
                session.check, deadline, submission_deadline=submission_deadline,
                linux="env_os" in state["options"],
            ) as connector:
                process_analysis(
                    state, connector, checkpoint, deadline=deadline, file_bytes=file_bytes, sha256=digest,
                    indicator_action=self.settings.defender_indicator_action,
                )
            state["state"] = "analyzed"
            state.pop("next_analysis_at", None)
            state.pop("progress", None)
        except CheckpointError as error:
            raise error.__cause__
        except ReportPending as pending:
            state["attempts"] -= 1
            state.update(
                state=pending.stage,
                stage=pending.stage,
                next_analysis_at=min(budget_ends_at, int(time.time()) + max(REPORT_DELAY, pending.retry_after)),
            )
            state.pop("error", None)
            if pending.progress is not None:
                state["progress"] = pending.progress
        except RecoveryRequired:
            self._mark_uncertain(state)
        except (SubmissionRejected, TaskFailed) as error:
            state.update(state="failed", error=sanitize_error_text(error, 300))
        except SandboxAPIError as error:
            state["error"] = sanitize_error_text(error, 300)
            if error.status_code == 429:
                state.update(
                    state="retryable",
                    next_analysis_at=min(budget_ends_at, int(time.time()) + max(60, error.retry_after)),
                )
            else:
                state["state"] = "failed"
        except Exception as error:
            state.update(
                state="retryable",
                error=type(error).__name__ + ": " + sanitize_error_text(error, 300),
                next_analysis_at=min(budget_ends_at, int(time.time()) + 60),
            )
        session.save()

    @staticmethod
    def _mark_uncertain(state):
        state.update(
            state="recovery_required",
            error="Paid submission outcome is uncertain; restore the existing task UUID.",
        )

    @staticmethod
    def _completed_state(state):
        if state.get("delivery_errors"):
            return "delivery_failed"
        if state.get("incident_delivery_errors"):
            return "completed_with_incident_errors"
        analysis = state.get("analysis", {})
        import_state = analysis.get("endpoint_indicator_import", {}).get("state")
        if analysis.get("ioc_error") or import_state in {"failed", "completed_with_rejections"}:
            return "completed_with_ioc_errors"
        return "completed" if state.get("delivered") or state.get("incident_delivered") else "completed_local"

    def release_input(self, state):
        reference = state["artifact"].get("input_ref", "")
        if "/" not in reference or state.get("input_released_at"):
            return False
        try:
            self.store.delete_job_input(reference)
        except Exception as error:
            logging.warning("MDO staged input cleanup failed (%s)", type(error).__name__)
            return False
        state["input_released_at"] = now()
        return True

    def connector(self, guard, deadline, *, submission_deadline=None, linux=False):
        if self.connector_factory:
            return self.connector_factory(guard, deadline, submission_deadline=submission_deadline)
        key = os.environ.get("ANYRUN_API_KEY", "").strip()
        if not key:
            raise ValueError("ANYRUN_API_KEY is required when submissions are enabled")
        if not key.startswith("API-KEY "):
            key = "API-KEY " + key
        connector = BoundedLinuxConnector if linux else BoundedWindowsConnector
        return connector(
            api_key=key,
            root_url=get_anyrun_base_domain(),
            integration=f"ANYRUN-MDO:{__version__}",
            deadline_monotonic=deadline,
            submission_deadline=submission_deadline,
            guard=guard,
        )

    def _apply_alert_reopen(self, session, alert_id):
        state = session.data
        reopens = state.setdefault("alert_reopens", {})
        previous = reopens.get(alert_id)
        if previous in {"skipped", "reopened", "observed_in_progress"}:
            return previous

        # Serialize status changes from different objects in the same alert.
        records = sibling(self.store, "profiles")
        key = fingerprint("ANYRUN-MDO-alert-reopen", self.settings.tenant, alert_id)
        records.create(key, {"alert_id": alert_id})
        with records.job(key) as record:
            alert = self.graph.alert(alert_id)
            if alert.get("serviceSource") != MDO:
                raise ValueError("Refusing to reopen a non-MDO alert")
            status = alert.get("status")
            if status == "resolved":
                record.data["job_id"] = state["job_id"]
                record.save()
                reopens[alert_id] = "patch_pending"
                session.save()
                record.check()
                try:
                    self.graph.reopen_alert(alert_id)
                except GraphError as error:
                    if 400 <= error.status < 500 and error.status != 408:
                        reopens.pop(alert_id)
                        session.save()
                    raise
                outcome = "reopened"
            elif (status == "inProgress" and previous == "patch_pending"
                  and record.data.get("job_id") == state["job_id"]):
                outcome = "observed_in_progress"
            else:
                outcome = "skipped"
            reopens[alert_id] = outcome
            session.save()
        return outcome

    def flush(self, session):
        state = session.data
        messages = dict(state.get("messages", {}))
        if not self.settings.comments or not messages:
            return None
        for kind in (ALERT_REOPEN_COMMENT, IMPORT_COMMENT):
            if kind in messages:
                text = messages.pop(kind)
                messages[kind] = text
        timestamp = int(time.time())
        if state.get("delivery_not_before", 0) > timestamp:
            return state["delivery_not_before"]
        retries = state.setdefault("delivery_retries", {})
        failures = state.setdefault("delivery_errors", {})
        delivered = state["delivered"]
        next_checks = []
        for index, alert_id in enumerate(state["alert_ids"]):
            if alert_id in failures:
                continue
            retry = retries.get(alert_id, {})
            if retry.get("next_check_at", 0) > timestamp:
                next_checks.append(retry["next_check_at"])
                continue
            for kind, text in messages.items():
                marker = f"[ANYRUN-MDO:{state['job_id']}:{kind}]"
                delivery_key = fingerprint(alert_id, marker)
                if delivery_key in delivered:
                    continue
                session.check()
                try:
                    if kind == ALERT_REOPEN_COMMENT:
                        outcome = self._apply_alert_reopen(session, alert_id)
                        if outcome == "skipped":
                            continue
                        if outcome == "reopened":
                            text = f"ANY.RUN changed this alert from Resolved to In progress because the Sandbox verdict was {text}."
                        else:
                            text = f"Defender reports this alert is In progress after ANY.RUN requested reopening based on a Sandbox verdict of {text}."
                    self.graph.comment_once(alert_id, text, marker)
                except Exception as error:
                    attempts = retry.get("attempts", 0) + 1
                    status = error.status if isinstance(error, GraphError) else None
                    permanent = status in {400, 401, 403, 404} or (
                        kind == ALERT_REOPEN_COMMENT and isinstance(error, ValueError)
                    )
                    scheduled = int(time.time()) + delivery_delay(attempts, getattr(error, "retry_after", 0))
                    if permanent or attempts >= DELIVERY_ATTEMPTS:
                        if kind == ALERT_REOPEN_COMMENT:
                            reason = "graph_alert_reopen_rejected" if permanent else "alert_reopen_retry_limit"
                        else:
                            reason = "graph_comment_rejected" if permanent else "comment_retry_limit"
                        failures[alert_id] = {
                            "reason": reason,
                            "http_status": status,
                            "attempts": attempts,
                        }
                        retries.pop(alert_id, None)
                    else:
                        retries[alert_id] = {"attempts": attempts, "next_check_at": scheduled, "http_status": status}
                        next_checks.append(scheduled)
                    if status == 429 and (next_checks or index + 1 < len(state["alert_ids"])):
                        state["delivery_not_before"] = scheduled
                        return scheduled
                    break
                delivered.append(delivery_key)
                session.save()
            else:
                retries.pop(alert_id, None)
        return min(next_checks, default=None)


def _supported_job(state):
    return state.get("submission_mode") in SUBMISSION_MODES.values()


def public_status(state, details=False, alert_id=None):
    artifact = state.get("artifact", {})
    analysis = state.get("analysis", {})
    task_url = analysis.get("task_url")
    evidence = (
        display_url(artifact["value"])[:500]
        if artifact.get("kind") == "url"
        else basename(artifact.get("value", ""))
    )
    result = {
        "job_id": state["job_id"],
        "state": state["state"],
        "stage": state.get("stage"),
        "reason": state.get("reason"),
        "submission_mode": state.get("submission_mode", "legacy_artifacts"),
        "analysis_target": state.get("analysis_target"),
        "source_refs": state.get("source_refs", []),
        "alert_ids": state.get("alert_ids", []),
        "result_delivery": "alert_comments" if state.get("alert_ids") else "job_status_only",
        "kind": artifact.get("kind"),
        "evidence": evidence,
        "task_uuid": analysis.get("task_uuid"),
        "task_url": display_url(task_url) if isinstance(task_url, str) else None,
        "verdict": analysis.get("verdict"),
        "threat_score": analysis.get("threat_score", state.get("result", {}).get("threat_score")),
        "ioc_error": analysis.get("ioc_error"),
        "incident_ids": state.get("incident_ids", {}),
        "incident_delivery_errors": state.get("incident_delivery_errors", {}),
        "incident_retries": state.get("incident_retries", {}),
        "notes": state.get("notes", []),
        "error": state.get("error"),
        "attempts": state.get("attempts"),
        "comments_delivered": len(state.get("delivered", [])),
        "next_check_at": state.get("next_check_at"),
    }
    result = {key: value for key, value in result.items() if value is not None}
    if "endpoint_indicator_import" in analysis:
        result["endpoint_indicator_import"] = {
            key: value for key, value in analysis["endpoint_indicator_import"].items() if key != "pending"
        }
    if details:
        messages = state.get("messages", {})
        result["messages"] = {
            kind: redact_url_queries(text)
            for kind, text in messages.items() if isinstance(text, str)
        } if isinstance(messages, dict) else {}
    if alert_id:
        failure = state.get("delivery_errors", {}).get(alert_id)
        retry = state.get("delivery_retries", {}).get(alert_id)
        summary_marker = f"[ANYRUN-MDO:{state['job_id']}:summary]"
        if failure:
            result["comment_delivery"] = {"state": "failed", **failure}
        elif retry:
            result["comment_delivery"] = {"state": "retrying", **retry}
        elif fingerprint(alert_id, summary_marker) in state.get("delivered", []):
            result["comment_delivery"] = {"state": "delivered"}
        elif state["state"] == "completed_local":
            result["comment_delivery"] = {"state": "local"}
        else:
            result["comment_delivery"] = {"state": "pending"}
    elif state.get("delivery_errors"):
        result["delivery_errors"] = state["delivery_errors"]
    return result
