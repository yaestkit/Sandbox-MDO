"""Store the Logic App profile and dispatch explicit alert requests."""

import json
import os
import re
import uuid
from dataclasses import replace

from .analysis_options import merge_options, profile_identity_options, validate_profile_vm
from .artifacts import fingerprint
from .config import ALERT_FILTER_FIELDS, RETIRED_SELECTION_SETTINGS
from .incremental import observe
from .store import from_env, now

BOOLEAN_FIELDS = {
    "incident_comments", "incident_tags",
}
ARRAY_FIELDS = {"analysis_targets", "url_exclusion_regex", *ALERT_FILTER_FIELDS}
INT_FIELDS = {"poll_interval_minutes", "lookback_hours", "max_objects_per_alert"}
FIELDS = BOOLEAN_FIELDS | ARRAY_FIELDS | INT_FIELDS | {"analysis_options", "trigger_mode"}
LEGACY_FIELDS = {
    "max_artifacts", "max_new_jobs", "max_bytes", "max_pages", "excluded_domains", "alert_ids", "poll_alerts",
} | RETIRED_SELECTION_SETTINGS


def configured(base, data, *, saving=False):
    if not isinstance(data, dict) or len(json.dumps(data)) > 32768 or set(data) - FIELDS - LEGACY_FIELDS:
        raise ValueError("Unsupported workflow configuration")
    updates = {"options": base.options.copy()}
    for key, value in data.items():
        if key in LEGACY_FIELDS:
            continue
        if key == "analysis_options":
            if not isinstance(value, dict):
                raise ValueError("Analysis options must be an object")
            updates["options"] = merge_options(base.options, value)
            continue
        if key == "trigger_mode":
            if not isinstance(value, str):
                raise ValueError("Trigger mode must be Alerts or Comment")
            value = value.strip().lower()
        if key in BOOLEAN_FIELDS and type(value) is not bool:
            raise ValueError("Workflow flags must be boolean")
        if key in ARRAY_FIELDS and not isinstance(value, list):
            raise ValueError("Object settings must be arrays")
        if key in INT_FIELDS and type(value) is not int:
            raise ValueError("Workflow limits must be integers")
        updates[key] = value
    settings = replace(base, **updates).validate()
    if saving:
        validate_profile_vm(updates["options"])
    return settings


def _configuration_id(data):
    if "analysis_options" in data:
        data = {**data, "analysis_options": profile_identity_options(data["analysis_options"])}
    return fingerprint(data)


class Coordinator:
    def __init__(self, base, profiles=None, runs=None, jobs=None):
        self.base = base
        self.profiles = profiles if profiles is not None else from_env("profiles")
        self.runs = runs if runs is not None else from_env("runs")
        self.jobs = jobs if jobs is not None else from_env()
        self.key = fingerprint("ANYRUN-MDO-configuration", base.tenant)

    def _new_profile(self, data):
        settings = configured(self.base, data, saving=True)
        data = {key: value for key, value in data.items() if key not in LEGACY_FIELDS}
        if "trigger_mode" in data:
            data["trigger_mode"] = settings.trigger_mode
        timestamp = now()
        profile = {
            "tenant": self.base.tenant,
            "configuration": data,
            "profile_id": _configuration_id(data),
            "configured_at": timestamp,
            "activated_at": timestamp,
        }
        if settings.trigger_mode != self.base.trigger_mode:
            profile["trigger_activated_at"] = timestamp
        return profile

    def save_configuration(self, data):
        profile = self._new_profile(data)
        data = profile["configuration"]
        timestamp = profile["configured_at"]
        if self.profiles.create(self.key, profile):
            return profile
        with self.profiles.job(self.key) as session:
            previous = session.data["configuration"]
            if "trigger_mode" not in data and "trigger_mode" in previous:
                data["trigger_mode"] = previous["trigger_mode"]
                profile["profile_id"] = _configuration_id(data)
            profile["activated_at"] = session.data.get("activated_at", timestamp)
            profile.pop("trigger_activated_at", None)
            if previous.get("trigger_mode", self.base.trigger_mode) != data.get("trigger_mode", self.base.trigger_mode):
                profile["trigger_activated_at"] = profile["configured_at"] = now()
            if (session.data["profile_id"] != profile["profile_id"]
                    or previous != data or "activated_at" not in session.data):
                session.data.update(profile)
                session.save()
            return session.data

    def profile_and_settings(self):
        profile = self.profiles.get(self.key)
        if profile is None and (initial := os.environ.get("MDO_INITIAL_CONFIGURATION")):
            candidate = self._new_profile(json.loads(initial))
            # Only seed a missing profile. A concurrent Designer save takes precedence.
            profile = candidate if self.profiles.create(self.key, candidate) else self.profiles.get(self.key)
        if not profile or profile.get("tenant") != self.base.tenant:
            raise ValueError("Logic App configuration has not been initialized")
        settings = configured(self.base, profile.get("configuration"))
        data = {key: value for key, value in profile["configuration"].items() if key not in LEGACY_FIELDS}
        return {**profile, "configuration": data}, settings

    def profile(self):
        return self.profile_and_settings()[0]

    def settings(self):
        return self.profile_and_settings()[1]

    def enqueue(self, data):
        if not isinstance(data, dict) or set(data) - {"operation", "alert_id"} or data.get("operation") != "alert":
            raise ValueError("Only explicit alert dispatch is supported")
        alert_id = data.get("alert_id")
        if not isinstance(alert_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,200}", alert_id):
            raise ValueError("A valid alert ID is required")
        if not self.base.polling or not self.base.submit:
            raise ValueError("Connector processing is disabled")
        profile, settings = self.profile_and_settings()
        if settings.trigger_mode == "comment":
            raise ValueError("Use an ANYRUN command in Defender alert comments")
        key = fingerprint(self.base.tenant, uuid.uuid4().hex)
        state = {
            "run_id": key,
            "tenant": self.base.tenant,
            "state": "queued",
            "created_at": now(),
            "profile_id": profile["profile_id"],
            "operation": "alert",
            "attempts": 0,
            "alert_id": alert_id,
        }
        if not self.runs.create(key, state):
            raise RuntimeError("Unable to save discovery run")
        return state

    def execute(self, key, alerts, profile, settings):
        with self.runs.job(key) as session:
            state = session.data
            if state["tenant"] != self.base.tenant:
                raise ValueError("Run tenant mismatch")
            if state["state"] in {"completed", "cancelled", "failed", "waiting_for_alert"}:
                return state
            if state.get("operation") != "alert":  # An older stored run may use a retired operation.
                reason = "unsupported_dispatch_operation"
            elif state["profile_id"] != profile["profile_id"]:
                reason = "workflow_configuration_changed"
            elif settings.trigger_mode == "comment":
                reason = "trigger_mode_changed"
            elif not settings.polling or not settings.submit:
                reason = "processing_disabled"
            else:
                alert_key = observe(settings, alerts, {"id": state["alert_id"]}, request=key)
                state.update(state="waiting_for_alert", alert_key=alert_key)
                session.save()
                return state
            state.update(state="cancelled", reason=reason)
            session.save()
            return state


def project_alert_run(state, alerts):
    if state["state"] != "waiting_for_alert":
        return state
    alert = alerts.get(state["alert_key"])
    if not alert:
        return {**state, "state": "failed", "reason": "alert_checkpoint_unavailable"}
    result = alert.get("result", {"alerts_seen": 0, "job_ids": [], "notices": []})
    phase = alert["state"]
    return {
        **state,
        "state": "failed" if phase == "skipped" else phase,
        "reason": alert.get("reason"),
        "result": result,
    }
