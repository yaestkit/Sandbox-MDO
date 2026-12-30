"""Translate the designer's VM profiles to ANY.RUN SDK options."""

import re

MAX_TIMEOUT = 600
MIN_TIMEOUT = 60
WINDOWS_64_BIT = 64
GENERAL_DEFAULTS = {
    'opt_timeout': 240,
    'opt_privacy_type': 'owner',
    'opt_automated_interactivity': True,
    'env_locale': 'en-US',
}
OPTIONAL_GENERAL_DEFAULTS = {
    'opt_auto_delete_after': '',
    'opt_network_connect': True,
    'opt_network_fakenet': False,
    'opt_network_tor': False,
    'opt_network_geo': 'fastest',
    'opt_network_mitm': False,
    'opt_network_residential_proxy': False,
    'opt_network_residential_proxy_geo': 'fastest',
    'obj_ext_extension': True,
    'user_tags': '',
}
PLATFORM_DEFAULTS = {
    'windows': {
        'env_version': '10',
        'env_bitness': 64,
        'env_type': 'complete',
        'obj_ext_startfolder': 'temp',
        'obj_ext_cmd': '',
        'obj_force_elevation': False,
        'obj_ext_browser': 'Microsoft Edge',
    },
    'linux': {
        'env_os': 'ubuntu',
        'obj_ext_startfolder': 'temp',
        'obj_ext_cmd': '',
        'run_as_root': False,
        'obj_ext_browser': 'Google Chrome',
    },
}
PROFILE_FIELDS = {
    name: {key: f'{name}_{key}' for key in defaults} for name, defaults in PLATFORM_DEFAULTS.items()
}
DESIGNER_GROUPS = {
    'ANY.RUN_general_analysis_options': {
        'env_os': 'windows',
        **GENERAL_DEFAULTS,
        **OPTIONAL_GENERAL_DEFAULTS,
    },
    **{
        f'ANY.RUN_{name.capitalize()}_analysis_options': {
            PROFILE_FIELDS[name][key]: default for key, default in defaults.items()
        }
        for name, defaults in PLATFORM_DEFAULTS.items()
    },
}

DESIGNER_FIELDS = frozenset(key for group in DESIGNER_GROUPS.values() for key in group)

COMMON_CHOICES = {
    'opt_privacy_type': ('owner', 'byteam', 'bylink'),
    'opt_auto_delete_after': ('', 'day', 'week', '2 weeks', 'month'),
}
LINUX_FOLDERS = ('desktop', 'home', 'downloads', 'temp')
LINUX_BROWSERS = ('Google Chrome', 'Mozilla Firefox')
PLATFORM_CHOICES = {
    'windows': {
        'env_version': ('7', '10', '11', 'server 2025'),
        'env_bitness': (32, 64),
        'env_type': ('complete', 'development'),
        'obj_ext_startfolder': (*LINUX_FOLDERS, 'appdata', 'windows', 'root'),
        'obj_ext_browser': (*LINUX_BROWSERS, 'Microsoft Edge', 'Internet Explorer'),
    },
    'linux': {
        'env_os': ('ubuntu', 'debian'),
        'obj_ext_startfolder': LINUX_FOLDERS,
        'obj_ext_browser': LINUX_BROWSERS,
    },
}
FILE_ONLY = {
    'obj_ext_startfolder',
    'obj_ext_cmd',
    'obj_force_elevation',
    'run_as_root',
    'obj_ext_extension',
}


class InvalidWindowsProfile(ValueError):
    """An unsupported Windows VM combination in an edited profile."""


def _is_vm_profile(options):
    # Flat Linux SDK options also use env_os, with a distribution as its value.
    return 'env_os' in options and options['env_os'] not in PLATFORM_CHOICES['linux']['env_os']


def designer_options(options):
    # Older Logic Apps stored the Linux distribution as env_version. In flat
    # Windows SDK options that same name still identifies the Windows version.
    if _is_vm_profile(options) and 'env_version' in options:
        if 'linux_env_os' in options:
            raise ValueError('Specify only linux_env_os for the Linux distribution')
        options = options.copy()
        options['linux_env_os'] = options.pop('env_version')
    return options


def merge_options(base, options):
    if _is_vm_profile(options):
        return options.copy()
    if 'env_os' in options and 'env_os' not in base:
        base = {
            k: v for k, v in base.items() if k in GENERAL_DEFAULTS or k in OPTIONAL_GENERAL_DEFAULTS
        }
    return base | options


def _platform_options(options, platform):
    return {
        key: options.get(PROFILE_FIELDS[platform][key], default)
        for key, default in PLATFORM_DEFAULTS[platform].items()
    }


def validate_profile_vm(options):
    if 'env_os' in options:
        return
    version = options['env_version']
    bitness = options.get('env_bitness', PLATFORM_DEFAULTS['windows']['env_bitness'])
    if version in ('11', 'server 2025') and bitness != WINDOWS_64_BIT:
        raise InvalidWindowsProfile('Windows 11 and Windows Server 2025 require 64-bit.')
    if options.get('env_type') == 'development' and (version, bitness) != ('10', 64):
        raise InvalidWindowsProfile('The development VM requires Windows 10 64-bit.')


def _validate(options, platform):
    defaults = GENERAL_DEFAULTS | OPTIONAL_GENERAL_DEFAULTS | PLATFORM_DEFAULTS[platform]
    choices = COMMON_CHOICES | PLATFORM_CHOICES[platform]
    if set(options) - defaults.keys():
        raise ValueError('Unsupported analysis option; see README')
    for key, value in options.items():
        if type(value) is not type(defaults[key]) or (key in choices and value not in choices[key]):
            raise ValueError(f'Invalid analysis option: {key}')
    if options.get('user_tags'):
        options = {
            **options,
            'user_tags': ','.join(tag.strip() for tag in options['user_tags'].split(',')),
        }
    _validate_common(options)
    if platform == 'windows' and 'env_version' not in options:
        raise ValueError('Missing Windows version')
    sdk_defaults = OPTIONAL_GENERAL_DEFAULTS | PLATFORM_DEFAULTS[platform]
    for key in ('env_version', 'env_bitness', 'env_os'):
        sdk_defaults.pop(key, None)
    return {
        key: value
        for key, value in options.items()
        if key not in sdk_defaults or value != sdk_defaults[key]
    }


def _validate_common(options):
    if not MIN_TIMEOUT <= options.get('opt_timeout', 0) <= MAX_TIMEOUT:
        raise ValueError('opt_timeout must be an integer from 60 to 600')
    if not options.get('opt_network_connect', True) and options.get('opt_network_tor'):
        raise ValueError('Tor requires a network connection')
    if 'opt_privacy_type' not in options:
        raise ValueError('Missing opt_privacy_type')
    if not re.fullmatch(r'[a-zA-Z]{2,3}-[a-zA-Z]{2}', options.get('env_locale', 'en-US')):
        raise ValueError('Invalid VM locale')
    for key in ('opt_network_geo', 'opt_network_residential_proxy_geo'):
        if not re.fullmatch(r'fastest|[a-zA-Z]{2}', options.get(key, 'fastest')):
            raise ValueError(f'Invalid analysis option: {key}')
    if not re.fullmatch(r'(?:[a-zA-Z0-9-]+(?:,[a-zA-Z0-9-]+)*)?', options.get('user_tags', '')):
        raise ValueError('Invalid user_tags')


def normalize(options):
    if not _is_vm_profile(options):
        # Also reads flat options already saved in job and selection checkpoints.
        return _validate(options, 'linux' if 'env_os' in options else 'windows')

    options = designer_options(options)
    if set(options) - DESIGNER_FIELDS:
        raise ValueError('Unsupported analysis option; see README')
    platform = options['env_os']
    if platform not in ('windows', 'linux'):
        raise ValueError('Profile env_os must be windows or linux')
    shared = {
        key: options.get(key, default)
        for key, default in (GENERAL_DEFAULTS | OPTIONAL_GENERAL_DEFAULTS).items()
    }
    profiles = {
        name: _validate(shared | _platform_options(options, name), name)
        for name in PLATFORM_DEFAULTS
    }
    return profiles[platform]


def default_options():
    return normalize({'env_os': 'windows'})


def for_artifact(options, kind):
    excluded = {'obj_ext_browser'} if kind == 'file' else FILE_ONLY
    return {key: value for key, value in options.items() if key not in excluded}
