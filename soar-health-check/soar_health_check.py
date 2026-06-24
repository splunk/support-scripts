#!/usr/bin/env python3
"""
Purpose: Gather information about a Splunk SOAR instance

Authors: Paolo Massara - EMEA Security Products Support Engineer
         Chris Allsup - AMER SOAR Technical Product Specialist
Release: 1.4
Date: June 11th 2026
Note: Tested with SOAR release 8.5, works with > 6.4.0
      2026-02-05 Added: node cluster status check
      2026-02-15 Added: Pipeline failure handling, enhanced user check,
                        Warm Standby status, More robust Log File handling,
                        OS, CPU, Memory, Disk information, File User/Group ownership check
      2026-06-11 Added: Variables name prefix "V_"
                        Function name prefix "F_"
                        Network information section (netstat, ss)
                        Memory fragmentation info (buddyinfo)
                        Network statistics details section (lsof, netstat)
                        PostgreSQL current day logfile inspection for errors
             Adjusted: Variable names to standardize, PSQL Log now follows SOAR_HOME variable
      2026-06-12 Converted from Bash to Python
"""

import os
import sys
import subprocess
import shutil
from datetime import datetime
from pathlib import Path


###############################################################################
# Variables
###############################################################################

V_SCRIPT_NAME = os.path.basename(__file__)
V_TIMESTAMP = datetime.now().strftime("%Y%m%d_%H%M%S")
V_HOST = os.uname().nodename
V_SOAR_USER = os.environ.get("PHANTOM_USER", "")
V_SOAR_GROUP = os.environ.get("PHANTOM_GROUP", "")
V_SOAR_HOME = os.environ.get("PHANTOM_HOME", "")
V_HTTPS_PORT = os.environ.get("PHANTOM_HTTPS_PORT", "")
V_SCRIPT_USER = os.getlogin()
V_LOG_DIR = f"{V_SOAR_HOME}/var/log/phantom" if V_SOAR_HOME else "/tmp/phantom_logs"
V_LOG_FILE = f"{V_LOG_DIR}/soar_health_check_{V_TIMESTAMP}.log"

# Resolve SOAR version once; may fail if phenv is not available yet
try:
    V_VERSION = subprocess.check_output(
        ["phenv", "phantom_version"], text=True, stderr=subprocess.DEVNULL
    ).strip()
except Exception:
    V_VERSION = "unknown"

# Global log file handle (set up in main)
_log_fh = None


###############################################################################
# Logging
###############################################################################

def F_log(message: str) -> None:
    """Write a timestamped log line to the log file (and stdout if file not open)."""
    line = f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {message}"
    if _log_fh:
        _log_fh.write(line + "\n")
        _log_fh.flush()
    else:
        print(line)


def F_section(title: str) -> None:
    """Print a visual section header."""
    lines = [
        "",
        "##################################################################",
        f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {title}",
        "##################################################################",
        "",
    ]
    _write_lines(lines)


def _write_lines(lines: list) -> None:
    """Write plain lines (no timestamp) to the log file."""
    for line in lines:
        if _log_fh:
            _log_fh.write(line + "\n")
            _log_fh.flush()
        else:
            print(line)


###############################################################################
# Helper: run a shell command, log its output; on failure log a warning
###############################################################################

def _run(cmd, warning: str = "", shell: bool = False) -> bool:
    """
    Run *cmd* (list or string) and write combined stdout+stderr to the log.
    Returns True on success, False on failure (after logging *warning*).
    """
    try:
        result = subprocess.run(
            cmd,
            shell=shell,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        if _log_fh:
            _log_fh.write(result.stdout or "")
            _log_fh.flush()
        else:
            print(result.stdout or "", end="")

        if result.returncode != 0:
            if warning:
                F_log(warning)
            return False
        return True
    except FileNotFoundError:
        if warning:
            F_log(warning)
        return False


###############################################################################
# Validation
###############################################################################

def F_user_check() -> None:
    """Validate that required environment variables are set and the user matches."""
    if not V_SOAR_USER:
        F_log("ERROR: PHANTOM_USER environment variable is not set")
        sys.exit(1)

    if not V_SOAR_HOME:
        F_log("ERROR: PHANTOM_HOME environment variable is not set")
        sys.exit(1)

    if V_SOAR_USER != V_SCRIPT_USER:
        F_log("ERROR: Please run the script as the same user running SOAR processes")
        F_log(f"Expected user: {V_SOAR_USER}")
        F_log(f"Current user : {V_SCRIPT_USER}")
        sys.exit(1)

    if not V_SOAR_GROUP:
        F_log("ERROR: PHANTOM_GROUP environment variable is not set")
        sys.exit(1)

    if not V_HTTPS_PORT:
        F_log("ERROR: PHANTOM_HTTPS_PORT environment variable is not set")
        sys.exit(1)


###############################################################################
# Banner Functions
###############################################################################

def F_start_banner() -> None:
    """Print the opening system information banner."""
    _write_lines([
        "",
        "##################################################################",
        "####################### System Information #######################",
        f"# {datetime.now()} - soar_health_check.py",
        f"# Host: {V_HOST}",
        f"# SOAR version: {V_VERSION}",
        f"# SOAR UI Port: {V_HTTPS_PORT}",
        f"# SOAR install path: {V_SOAR_HOME}",
        f"# Log file: {V_LOG_FILE}",
        "##################################################################",
        "",
    ])

    F_log("Instance CPU Information:")
    _run(["lscpu"])

    _write_lines([""])
    F_log("Instance Memory Information:")
    _run(["lsmem"])

    _write_lines([""])
    F_log("Instance Memory Fragmentation:")
    _run(["cat", "/proc/buddyinfo"])

    _write_lines([""])
    F_log("OS Information:")
    _run(["cat", "/etc/os-release"])

    _write_lines([""])
    F_log("System Uptime:")
    _run(["uptime"])

    _write_lines([""])
    F_log("Disk Health Information:")

    _write_lines([""])
    F_log("Disks/Mounts:")
    _run(["lsblk"])

    _write_lines([""])
    F_log("System Inode Usage:")
    _run(["df", "-ih"])

    _write_lines([""])
    F_log("Filesystem Usage:")
    _run(["df", "-h"])

    _write_lines([""])
    F_log("SOAR drive Usage:")
    _run(["du", "-sh", V_SOAR_HOME])

    _write_lines([""])
    F_log("Crontab Information:")
    _run(["crontab", "-l"])

    _write_lines([""])
    F_log("Network Information:")
    if not _run(["netstat", "-i"], warning="WARNING: netstat command not available"):
        pass
    _write_lines([""])
    if not _run(["netstat", "-r"], warning="WARNING: netstat command not available"):
        pass
    _write_lines([""])
    F_log("Network Connections by transport:")
    _run(["ss", "-s"], warning="WARNING: ss command not available")

    _write_lines([""])


def F_finish_banner() -> None:
    """Print the closing banner."""
    _write_lines([
        "",
        "##################################################################",
    ])
    F_log("Gathering info completed")
    _write_lines([
        "##################################################################",
        "",
    ])


###############################################################################
# Database Checks
###############################################################################

def F_db() -> None:
    F_section("DB INFO")

    _run(["phenv", "dbdiag"], warning="WARNING: phenv dbdiag failed")
    _write_lines([""])

    _run(
        ["phenv", "python3", f"{V_SOAR_HOME}/www/manage.py",
         "configure_db_maintenance", "list"],
        warning="WARNING: configure_db_maintenance failed",
    )
    _write_lines([""])

    F_log("PostgreSQL errors traced today:")
    day_abbr = datetime.now().strftime("%a")
    pg_log = f"{V_SOAR_HOME}/data/db/pg_log/postgresql-{day_abbr}.log"
    _run(
        ["grep", "-Ei", "error|warning", "-C", "3", pg_log],
        warning="WARNING: PostgreSQL errors collection failed",
    )
    _write_lines([""])


###############################################################################
# SOAR Configuration
###############################################################################

def F_soar_conf() -> None:
    F_section("SOAR Configuration")

    # Run config_get and redact sensitive values via Python instead of sed
    try:
        result = subprocess.run(
            ["phenv", "config_get"],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        import re
        redacted = re.sub(
            r'(?i)(password|secret|token).*', r'\1 REDACTED', result.stdout
        )
        if _log_fh:
            _log_fh.write(redacted)
            _log_fh.flush()
        else:
            print(redacted, end="")

        if result.returncode != 0:
            F_log("WARNING: config_get failed")
    except FileNotFoundError:
        F_log("WARNING: config_get failed")

    _write_lines([""])

    _run(
        ["phenv", "daemon_settings", "read_daemon_settings"],
        warning="WARNING: daemon_settings failed",
    )
    _write_lines([""])


###############################################################################
# SOAR Services
###############################################################################

def F_soar_services() -> None:
    F_section("SOAR Services Status")

    services = [
        "splunk_forwarder",
        "phantom_decided",
        "phantom_ingestd",
        "phantom_workflowd",
        "phantom_clusterd",
        "phantom_watchdogd",
        "phantom_supervisord",
        "nginx",
        "pgbouncer",
        "postgresql",
        "uwsgi",
    ]

    for svc in services:
        F_log(f"Checking service: {svc}")
        _run(["phsvc", "status", svc], warning=f"WARNING: Failed checking service {svc}")
        _write_lines([""])

    F_log("Running SOAR health check")
    _run(
        ["phenv", "python3", f"{V_SOAR_HOME}/www/manage.py", "check"],
        warning="WARNING: manage.py check failed",
    )
    _write_lines([""])


###############################################################################
# SOAR Processes
###############################################################################

def F_soar_processes() -> None:
    F_section("SOAR Processes")
    _run(["ps", "-flyU", V_SOAR_USER], warning="WARNING: Unable to list processes")
    _write_lines([""])


###############################################################################
# SOAR File Ownership Check
###############################################################################

def F_soar_file_check() -> None:
    F_section("SOAR File Ownership Check")

    # Equivalent of: find $V_SOAR_HOME \( \! -user $V_SOAR_USER -o \! -group $V_SOAR_GROUP \) -printf "%u %g %p\n"
    _run(
        [
            "find", V_SOAR_HOME,
            "(", "!", "-user", V_SOAR_USER,
            "-o", "!", "-group", V_SOAR_GROUP, ")",
            "-printf", "%u %g %p\n",
        ],
    )
    _write_lines([""])


###############################################################################
# PGbouncer Checks
###############################################################################

def F_pgbouncer() -> None:
    F_section("SOAR PGbouncer")

    pgb_queries = [
        ("PGbouncer Configuration", "SHOW CONFIG;"),
        ("PGbouncer Databases",     "SHOW DATABASES;"),
        ("PGbouncer Statistics",    "SHOW STATS_TOTALS;"),
        ("PGbouncer Clients",       "SHOW CLIENTS;"),
        ("PGbouncer Servers",       "SHOW SERVERS;"),
    ]

    for label, query in pgb_queries:
        F_log(label)
        _run(
            ["psql", "-U", "pgbouncer", "-p", "6432", "-c", query],
            warning=f"WARNING: {query.rstrip(';')} failed",
        )
        _write_lines([""])


###############################################################################
# Warm Standby Checks
###############################################################################

def F_warm_standby() -> None:
    F_section("Warm Standby")
    F_log("Warm Standby Status")
    _run(["phenv", "setup_warm_standby", "--status"])


###############################################################################
# Cluster Checks
###############################################################################

def F_cluster() -> None:
    # Check whether clusterd is running (equivalent of pgrep -f clusterd)
    try:
        result = subprocess.run(
            ["pgrep", "-f", "clusterd"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        clusterd_running = result.returncode == 0
    except FileNotFoundError:
        clusterd_running = False

    if clusterd_running:
        F_section("SOAR Cluster Status")

        _run(
            ["phenv", "cluster_management", "--status"],
            warning="WARNING: cluster status failed",
        )
        _write_lines([""])

        _run(
            ["phenv", "cluster_management", "--rabbitmq-health-check"],
            warning="WARNING: rabbitmq health check failed",
        )
        _write_lines([""])
    else:
        F_log("Cluster services not detected - skipping cluster checks")


###############################################################################
# Network Details
###############################################################################

def F_network() -> None:
    F_section("Network Details")

    F_log("Network Connections List:")
    _run(["lsof", "-Tqs", "-i"], warning="WARNING: lsof command not available")
    _write_lines([""])

    F_log("Network Statistics In Detail:")
    _run(["netstat", "-s"], warning="WARNING: netstat command not available")
    _write_lines([""])


###############################################################################
# Main
###############################################################################

def F_main() -> None:
    global _log_fh

    # Set up log directory and file before validation (mirrors bash behaviour)
    Path(V_LOG_DIR).mkdir(parents=True, exist_ok=True)
    try:
        _log_fh = open(V_LOG_FILE, "w", encoding="utf-8")
    except OSError as exc:
        print(f"ERROR: Cannot create log file: {V_LOG_FILE} — {exc}")
        sys.exit(1)

    try:
        F_user_check()
        F_start_banner()

        F_warm_standby()
        F_cluster()

        F_soar_services()
        F_soar_processes()
        F_soar_file_check()
        F_soar_conf()

        F_db()
        F_pgbouncer()

        F_network()

        F_finish_banner()

        F_log("Health check completed successfully")

    finally:
        if _log_fh:
            _log_fh.close()


if __name__ == "__main__":
    F_main()