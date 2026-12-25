"""Environment and Logic App settings for the connector."""

import os
import re
from dataclasses import dataclass, field

from .analysis_options import default_options, normalize
from .formatting import get_anyrun_base_domain

MAX_POLL_MINUTES = 60
MAX_LOOKBACK_HOURS = 168
MAX_GRAPH_PAGES = 100
MAX_REGEX_LENGTH = 256
MAX_EXCLUSIONS = 30
MAX_OBJECTS = 100
MAX_INPUT_BYTES = 100_000_000
ALERT_FILTER_FIELDS = ('alert_titles', 'alert_severities', 'mail_directions', 'excluded_reporters')
ALERT_SEVERITIES = {'unknown', 'informational', 'low', 'medium', 'high', 'unknownfuturevalue'}
MAIL_DIRECTIONS = {'inbound', 'outbound', 'intraorg'}
DEFENDER_INDICATOR_ACTIONS = {'Audit', 'Block', 'Disabled'}


def flag(name):
    value = os.environ.get(name, 'false').lower().strip()
    if value not in {'true', 'false', '1', '0'}:
        raise ValueError(f'{name} must be true or false')
    return value in {'true', '1'}


@dataclass
class Settings:
    tenant: str = ''
    submit: bool = False
    comments: bool = False
    polling: bool = False
    trigger_mode: str = 'alerts'
    poll_interval_minutes: int = 5
    lookback_hours: int = 24
    max_pages: int = 20
    work_seconds: int = 480
    job_seconds: int = 5400
    incident_comments: bool = True
    incident_tags: bool = True
    analysis_targets: tuple[str, ...] = ('email',)
    max_objects_per_alert: int = 5
    url_exclusion_regex: tuple[str, ...] = ()
    alert_titles: tuple[str, ...] = ()
    alert_severities: tuple[str, ...] = ()
    mail_directions: tuple[str, ...] = ()
    excluded_reporters: tuple[str, ...] = ()
    defender_indicator_action: str = 'Disabled'
    options: dict = field(default_factory=default_options)

    @classmethod
    def from_env(cls):
        get_anyrun_base_domain()
        settings = cls(
            tenant=os.environ.get('AzureTenantID', '').strip(),
            submit=flag('MDO_ENABLE_SUBMISSION'),
            comments=flag('MDO_ENABLE_COMMENTS'),
            polling=flag('MDO_ENABLE_POLLING'),
            trigger_mode=os.environ.get('MDO_TRIGGER_MODE', 'alerts').lower().strip(),
            max_pages=int(os.environ.get('MDO_MAX_PAGES', '20')),
            defender_indicator_action=os.environ.get('DefenderIndicatorAction', 'Disabled').strip(),
        )
        return settings.validate()

    def _validate_filters(self):
        for field_name in ALERT_FILTER_FIELDS:
            values = getattr(self, field_name)
            if not isinstance(values, (tuple, list)) or any(
                not isinstance(value, str) or not value.strip() for value in values
            ):
                raise ValueError(f'{field_name} must be an array of non-empty strings')
            setattr(
                self, field_name, tuple(dict.fromkeys(value.strip().casefold() for value in values))
            )
        if set(self.alert_severities) - ALERT_SEVERITIES:
            raise ValueError('Invalid alert severity')
        if set(self.mail_directions) - MAIL_DIRECTIONS:
            raise ValueError('Mail direction must be inbound, outbound or intraorg')
        if any(
            not re.fullmatch(r'[^@\s]+@[^@\s]+', address) for address in self.excluded_reporters
        ):
            raise ValueError('Excluded reporters must be email addresses')

    def _validate_selection(self):
        if self.trigger_mode not in {'alerts', 'comment'}:
            raise ValueError('Invalid MDO_TRIGGER_MODE')
        if self.defender_indicator_action not in DEFENDER_INDICATOR_ACTIONS:
            raise ValueError('DefenderIndicatorAction must be Audit, Block or Disabled')
        if (
            not isinstance(self.analysis_targets, (tuple, list))
            or not self.analysis_targets
            or any(
                not isinstance(target, str) or target not in {'email', 'urls', 'attachments'}
                for target in self.analysis_targets
            )
        ):
            raise ValueError('Select email, urls and/or attachments')
        self.analysis_targets = tuple(dict.fromkeys(self.analysis_targets))
        if 'email' in self.analysis_targets and len(self.analysis_targets) > 1:
            raise ValueError('Choose full EML or separate objects')
        if (
            type(self.max_objects_per_alert) is not int
            or not 1 <= self.max_objects_per_alert <= MAX_OBJECTS
        ):
            raise ValueError('Invalid object retrieval limit: max_objects_per_alert')

    def _validate_exclusions(self):
        if (
            not isinstance(self.url_exclusion_regex, (tuple, list))
            or len(self.url_exclusion_regex) > MAX_EXCLUSIONS
        ):
            raise ValueError('URL exclusions must be an array of regular expressions')
        for pattern in self.url_exclusion_regex:
            if not isinstance(pattern, str) or len(pattern) > MAX_REGEX_LENGTH:
                raise ValueError('Invalid URL exclusion expression')
            try:
                re.compile(pattern, re.IGNORECASE)
            except re.error as error:
                raise ValueError('Invalid URL exclusion expression') from error
        self.url_exclusion_regex = tuple(self.url_exclusion_regex)

    def validate(self):
        self._validate_filters()
        self._validate_selection()
        self._validate_exclusions()
        if (
            not 1 <= self.max_pages <= MAX_GRAPH_PAGES
            or not 1 <= self.lookback_hours <= MAX_LOOKBACK_HOURS
        ):
            raise ValueError('Invalid polling limits')
        if not 1 <= self.poll_interval_minutes <= MAX_POLL_MINUTES:
            raise ValueError('Invalid polling interval')

        self.options = normalize(self.options)
        return self
