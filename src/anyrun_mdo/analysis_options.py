"""Translate the designer's VM profiles to ANY.RUN SDK options."""

import re

GENERAL_DEFAULTS = {
    "opt_timeout": 120,
    "opt_privacy_type": "owner",
    "opt_automated_interactivity": True,
    "opt_auto_delete_after": "",
    "env_locale": "en-US",
}
OPTIONAL_GENERAL_DEFAULTS = {
    "opt_network_connect": True,
    "opt_network_fakenet": False,
    "opt_network_tor": False,
    "opt_network_geo": "fastest",
    "opt_network_mitm": False,
    "opt_network_residential_proxy": False,
    "opt_network_residential_proxy_geo": "fastest",
    "obj_ext_extension": True,
    "user_tags": "",
}
PLATFORM_DEFAULTS = {
    "windows": {
        "env_version": "10",
        "env_bitness": 64,
        "env_type": "complete",
        "obj_ext_startfolder": "temp",
        "obj_ext_cmd": "",
        "obj_force_elevation": False,
        "obj_ext_browser": "Microsoft Edge",
    },
    "linux": {
        "env_os": "ubuntu",
        "obj_ext_startfolder": "temp",
        "obj_ext_cmd": "",
        "run_as_root": False,
        "obj_ext_browser": "Google Chrome",
    },
}
PROFILE_FIELDS = {
    name: {key: f"{name}_{key}" for key in defaults}
    for name, defaults in PLATFORM_DEFAULTS.items()
}
PROFILE_FIELDS["linux"]["env_os"] = "env_version"
LEGACY_PROFILE_OPTIONS = {"env_os": "analysis_platform", "env_version": "linux_env_os"}

DESIGNER_GROUPS = {
    "ANY.RUN_general_analysis_options": {
        "env_os": "windows", **GENERAL_DEFAULTS, **OPTIONAL_GENERAL_DEFAULTS,
    },
    **{
        f"ANY.RUN_{name.capitalize()}_analysis_options": {
            PROFILE_FIELDS[name][key]: default for key, default in defaults.items()
        }
        for name, defaults in PLATFORM_DEFAULTS.items()
    },
}

COMMON_CHOICES = {
    "opt_privacy_type": ("owner", "byteam", "bylink"),
    "opt_auto_delete_after": ("", "day", "week", "2 weeks", "month"),
}
LINUX_FOLDERS = ("desktop", "home", "downloads", "temp")
LINUX_BROWSERS = ("Google Chrome", "Mozilla Firefox")
PLATFORM_CHOICES = {
    "windows": {
        "env_version": ("7", "10", "11", "server 2025"),
        "env_bitness": (32, 64),
        "env_type": ("complete", "development"),
        "obj_ext_startfolder": (*LINUX_FOLDERS, "appdata", "windows", "root"),
        "obj_ext_browser": (*LINUX_BROWSERS, "Microsoft Edge", "Internet Explorer"),
    },
    "linux": {
        "env_os": ("ubuntu", "debian"),
        "obj_ext_startfolder": LINUX_FOLDERS,
        "obj_ext_browser": LINUX_BROWSERS,
    },
}
FILE_ONLY = {"obj_ext_startfolder", "obj_ext_cmd", "obj_force_elevation", "run_as_root", "obj_ext_extension"}


class InvalidWindowsProfile(ValueError):
    """An unsupported Windows VM combination in an edited profile."""


def _is_vm_profile(options):
    # Flat Linux SDK options also use env_os, with a distribution as its value.
    return "analysis_platform" in options or (
        "env_os" in options and options["env_os"] not in PLATFORM_CHOICES["linux"]["env_os"]
    )


def merge_options(base, options):
    return options.copy() if _is_vm_profile(options) else base | options


def profile_identity_options(options):
    if not _is_vm_profile(options):
        return options
    # Use the original names in the fingerprint so queued dispatches survive upgrades.
    return {LEGACY_PROFILE_OPTIONS.get(key, key): value for key, value in options.items()}


def _platform_options(options, platform):
    return {
        key: options.get(PROFILE_FIELDS[platform][key], default)
        for key, default in PLATFORM_DEFAULTS[platform].items()
    }


def validate_profile_vm(options):
    if _is_vm_profile(options):
        options = _platform_options(options, "windows")
    elif "env_os" in options:
        return
    version = options["env_version"]
    bitness = options.get("env_bitness", PLATFORM_DEFAULTS["windows"]["env_bitness"])
    if version in ("11", "server 2025") and bitness != 64:
        raise InvalidWindowsProfile("Windows 11 and Windows Server 2025 require 64-bit.")
    if options.get("env_type") == "development" and (version, bitness) != ("10", 64):
        raise InvalidWindowsProfile("The development VM requires Windows 10 64-bit.")


def _validate(options, platform):
    defaults = GENERAL_DEFAULTS | OPTIONAL_GENERAL_DEFAULTS | PLATFORM_DEFAULTS[platform]
    choices = COMMON_CHOICES | PLATFORM_CHOICES[platform]
    if set(options) - defaults.keys():
        raise ValueError("Unsupported analysis option; see README")
    for key, value in options.items():
        if type(value) is not type(defaults[key]) or (key in choices and value not in choices[key]):
            raise ValueError(f"Invalid analysis option: {key}")
    if not 60 <= options.get("opt_timeout", 0) <= 600:
        raise ValueError("opt_timeout must be an integer from 60 to 600")
    if "opt_privacy_type" not in options:
        raise ValueError("Missing opt_privacy_type")
    if not re.fullmatch(r"[a-zA-Z]{2,3}-[a-zA-Z]{2}", options.get("env_locale", "en-US")):
        raise ValueError("Invalid VM locale")
    for key in ("opt_network_geo", "opt_network_residential_proxy_geo"):
        if not re.fullmatch(r"fastest|[a-zA-Z]{2}", options.get(key, "fastest")):
            raise ValueError(f"Invalid analysis option: {key}")
    if not re.fullmatch(r"(?:[a-zA-Z0-9-]+(?:,[a-zA-Z0-9-]+)*)?", options.get("user_tags", "")):
        raise ValueError("Invalid user_tags")
    if platform == "windows" and "env_version" not in options:
        raise ValueError("Missing Windows version")
    # Keep the effective options of existing jobs identical when defaults are used.
    sdk_defaults = OPTIONAL_GENERAL_DEFAULTS | PLATFORM_DEFAULTS[platform]
    for key in ("env_version", "env_bitness", "env_os"):
        sdk_defaults.pop(key, None)
    return {key: value for key, value in options.items() if key not in sdk_defaults or value != sdk_defaults[key]}


def normalize(options):
    if not _is_vm_profile(options):
        # Also reads flat options already saved in job and selection checkpoints.
        return _validate(options, "linux" if "env_os" in options else "windows")

    options = options.copy()
    for current, legacy in LEGACY_PROFILE_OPTIONS.items():
        if legacy in options and current not in options:
            options[current] = options.pop(legacy)
    all_fields = {key for group in DESIGNER_GROUPS.values() for key in group}
    if set(options) - all_fields:
        raise ValueError("Unsupported analysis option; see README")
    platform = options["env_os"]
    if platform not in ("windows", "linux"):
        raise ValueError("Profile env_os must be windows or linux")
    shared = {
        key: options.get(key, default)
        for key, default in (GENERAL_DEFAULTS | OPTIONAL_GENERAL_DEFAULTS).items()
    }
    profiles = {
        name: _validate(shared | _platform_options(options, name), name)
        for name in PLATFORM_DEFAULTS
    }
    return profiles[platform]


def for_artifact(options, kind):
    excluded = {"obj_ext_browser"} if kind == "file" else FILE_ONLY
    return {key: value for key, value in options.items() if key not in excluded}
