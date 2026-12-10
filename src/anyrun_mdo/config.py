"""Environment and Logic App settings for the connector."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field

from .analysis_options import merge_options, normalize

MAX_INPUT_BYTES = 100_000_000
ALERT_FILTER_FIELDS = ("alert_titles", "alert_severities", "mail_directions", "excluded_reporters")
ALERT_SEVERITIES = {"unknown", "informational", "low", "medium", "high", "unknownfuturevalue"}
MAIL_DIRECTIONS = {"inbound", "outbound", "intraorg"}
DEFENDER_INDICATOR_ACTIONS = {"Audit", "Block", "Disabled"}
RETIRED_SELECTION_SETTINGS = {
    "hunting", "lookback_email_days", "minimum_alert_age_minutes", "urp_attachments_only", "analyzed_email_urls",
}


def flag(name, default=False):
    value = os.environ.get(name, str(default)).lower().strip()
    if value not in {"true", "false", "1", "0"}:
        raise ValueError(f"{name} must be true or false")
    return value in {"true", "1"}


@dataclass
class Settings:
    tenant: str = ""
    submit: bool = False
    comments: bool = False
    polling: bool = False
    trigger_mode: str = "alerts"
    poll_interval_minutes: int = 5
    lookback_hours: int = 24
    max_pages: int = 20
    work_seconds: int = 480
    job_seconds: int = 5400
    incident_comments: bool = True
    incident_tags: bool = True
    analysis_targets: tuple[str, ...] = ("email",)
    max_objects_per_alert: int = 5
    url_exclusion_regex: tuple[str, ...] = ()
    alert_titles: tuple[str, ...] = ()
    alert_severities: tuple[str, ...] = ()
    mail_directions: tuple[str, ...] = ()
    excluded_reporters: tuple[str, ...] = ()
    defender_indicator_action: str = "Disabled"
    options: dict = field(default_factory=lambda: {
        "env_version": "10",
        "opt_timeout": 120,
        "opt_privacy_type": "owner",
        "opt_automated_interactivity": True,
    })

    @classmethod
    def from_env(cls):
        options = json.loads(os.environ.get("MDO_ANALYSIS_OPTIONS", "{}"))
        if not isinstance(options, dict):
            raise ValueError("MDO_ANALYSIS_OPTIONS must be an object")
        settings = cls(
            tenant=os.environ.get("AzureTenantID", "").strip(),
            submit=flag("MDO_ENABLE_SUBMISSION"),
            comments=flag("MDO_ENABLE_COMMENTS"),
            polling=flag("MDO_ENABLE_POLLING"),
            trigger_mode=os.environ.get("MDO_TRIGGER_MODE", "alerts").lower().strip(),
            incident_comments=flag("MDO_INCIDENT_COMMENTS", True),
            incident_tags=flag("MDO_INCIDENT_TAGS", True),
            poll_interval_minutes=int(os.environ.get("MDO_POLL_INTERVAL_MINUTES", "5")),
            lookback_hours=int(os.environ.get("MDO_LOOKBACK_HOURS", cls.lookback_hours)),
            max_pages=int(os.environ.get("MDO_MAX_PAGES", "20")),
            defender_indicator_action=os.environ.get("DefenderIndicatorAction", "Disabled").strip(),
        )
        settings.options = merge_options(settings.options, options)
        return settings.validate()

    def validate(self):
        for field_name in ALERT_FILTER_FIELDS:
            values = getattr(self, field_name)
            if not isinstance(values, (tuple, list)) or any(
                not isinstance(value, str) or not value.strip() for value in values
            ):
                raise ValueError(f"{field_name} must be an array of non-empty strings")
            setattr(self, field_name, tuple(dict.fromkeys(value.strip().casefold() for value in values)))
        if set(self.alert_severities) - ALERT_SEVERITIES:
            raise ValueError("Invalid alert severity")
        if set(self.mail_directions) - MAIL_DIRECTIONS:
            raise ValueError("Mail direction must be inbound, outbound or intraorg")
        if any(not re.fullmatch(r"[^@\s]+@[^@\s]+", address) for address in self.excluded_reporters):
            raise ValueError("Excluded reporters must be email addresses")

        if self.trigger_mode not in {"alerts", "comment"}:
            raise ValueError("Invalid MDO_TRIGGER_MODE")
        if self.defender_indicator_action not in DEFENDER_INDICATOR_ACTIONS:
            raise ValueError("DefenderIndicatorAction must be Audit, Block or Disabled")
        if (
            not isinstance(self.analysis_targets, (tuple, list))
            or not self.analysis_targets
            or any(
                not isinstance(target, str) or target not in {"email", "urls", "attachments"}
                for target in self.analysis_targets
            )
        ):
            raise ValueError("Select email, urls and/or attachments")
        self.analysis_targets = tuple(dict.fromkeys(self.analysis_targets))
        if "email" in self.analysis_targets and len(self.analysis_targets) > 1:
            raise ValueError("Choose full EML or separate objects")
        if type(self.max_objects_per_alert) is not int or not 1 <= self.max_objects_per_alert <= 100:
            raise ValueError("Invalid object retrieval limit: max_objects_per_alert")
        if not isinstance(self.url_exclusion_regex, (tuple, list)) or len(self.url_exclusion_regex) > 30:
            raise ValueError("URL exclusions must be an array of regular expressions")
        for pattern in self.url_exclusion_regex:
            if not isinstance(pattern, str) or len(pattern) > 256:
                raise ValueError("Invalid URL exclusion expression")
            try:
                re.compile(pattern, re.IGNORECASE)
            except re.error as error:
                raise ValueError("Invalid URL exclusion expression") from error
        self.url_exclusion_regex = tuple(self.url_exclusion_regex)

        if not 1 <= self.max_pages <= 100 or not 1 <= self.lookback_hours <= 168:
            raise ValueError("Invalid polling limits")
        if not 1 <= self.poll_interval_minutes <= 60:
            raise ValueError("Invalid polling interval")

        self.options = normalize(self.options)
        return self
