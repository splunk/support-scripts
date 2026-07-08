#!/usr/bin/env python3
"""
soar_health_check.py

Purpose: Gather information about a Splunk SOAR instance

Authors: Paolo Massara - EMEA Security Products Support Engineer
         Chris Allsup - AMER SOAR Technical Product Specialist
Release: 1.5
Date: June 26th 2026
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
      2026-06-26 Corrected os.getlogin() to getpass.getuser() to fix SOAR User check
"""

import datetime
import getpass
import grp
import logging
import os
import pathlib
import pwd
import shutil
import socket
import subprocess
import sys
from typing import List

###############################################################################
# Globals
###############################################################################

TIMESTAMP = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")

SOAR_USER = os.getenv("PHANTOM_USER", "")
SOAR_GROUP = os.getenv("PHANTOM_GROUP", "")
SOAR_HOME = os.getenv("PHANTOM_HOME", "")
HTTPS_PORT = os.getenv("PHANTOM_HTTPS_PORT", "")

HOSTNAME = socket.gethostname()
SCRIPT_USER = getpass.getuser()

LOG_DIR = pathlib.Path(
    SOAR_HOME if SOAR_HOME else "/tmp"
) / "var" / "log" / "phantom"

LOG_FILE = LOG_DIR / f"soar_health_check_{TIMESTAMP}.log"

###############################################################################
# Logging
###############################################################################


def setup_logging():
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    logging.basicConfig(
        level=logging.INFO,
        format="[%(asctime)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        handlers=[
            logging.FileHandler(LOG_FILE),
            logging.StreamHandler(sys.stdout),
        ],
    )


def log(message: str):
    logging.info(message)


def section(title: str):
    logging.info("")
    logging.info("#" * 70)
    logging.info(title)
    logging.info("#" * 70)
    logging.info("")


###############################################################################
# Helpers
###############################################################################


def run_command(
    command,
    warning=None,
    timeout=300,
    shell=False,
):
    """
    Execute command and write output to log.
    """

    try:
        result = subprocess.run(
            command,
            shell=shell,
            text=True,
            capture_output=True,
            timeout=timeout,
        )

        if result.stdout:
            logging.info(result.stdout.rstrip())

        if result.stderr:
            logging.info(result.stderr.rstrip())

        if result.returncode != 0 and warning:
            log(f"WARNING: {warning}")

        return result.returncode

    except subprocess.TimeoutExpired:
        log(f"WARNING: Command timed out: {command}")
        return 1

    except Exception as exc:
        log(f"WARNING: Command failed: {exc}")
        return 1


def command_exists(cmd: str) -> bool:
    return shutil.which(cmd) is not None


def get_soar_version():

    try:
        result = subprocess.run(
            ["phenv", "phantom_version"],
            capture_output=True,
            text=True,
            timeout=30,
        )

        return result.stdout.strip()

    except Exception:
        return "UNKNOWN"


###############################################################################
# Validation
###############################################################################


def user_check():

    if not SOAR_USER:
        raise RuntimeError(
            "PHANTOM_USER environment variable is not set"
        )

    if not SOAR_GROUP:
        raise RuntimeError(
            "PHANTOM_GROUP environment variable is not set"
        )

    if not SOAR_HOME:
        raise RuntimeError(
            "PHANTOM_HOME environment variable is not set"
        )

    if not HTTPS_PORT:
        raise RuntimeError(
            "PHANTOM_HTTPS_PORT environment variable is not set"
        )

    if SCRIPT_USER != SOAR_USER:
        raise RuntimeError(
            f"Run script as SOAR user.\n"
            f"Expected: {SOAR_USER}\n"
            f"Current : {SCRIPT_USER}"
        )


###############################################################################
# Banner
###############################################################################


def start_banner():

    version = get_soar_version()

    log("")
    log("##################################################################")
    log("####################### System Information #######################")
    log(f"Host: {HOSTNAME}")
    log(f"SOAR Version: {version}")
    log(f"SOAR UI Port: {HTTPS_PORT}")
    log(f"SOAR Home: {SOAR_HOME}")
    log(f"Log File: {LOG_FILE}")
    log("##################################################################")

    commands = [
        ("CPU Information", ["lscpu"]),
        ("Memory Information", ["lsmem"]),
        ("Memory Fragmentation", ["cat", "/proc/buddyinfo"]),
        ("OS Information", ["cat", "/etc/os-release"]),
        ("System Uptime", ["uptime"]),
        ("Disk Layout", ["lsblk"]),
        ("Inode Usage", ["df", "-ih"]),
        ("Filesystem Usage", ["df", "-h"]),
        ("SOAR Usage", ["du", "-sh", SOAR_HOME]),
        ("Crontab", ["crontab", "-l"]),
    ]

    for title, cmd in commands:
        section(title)
        run_command(cmd)

    section("Network Information")

    run_command(
        ["netstat", "-i"],
        "netstat unavailable",
    )

    run_command(
        ["netstat", "-r"],
        "netstat unavailable",
    )

    run_command(
        ["ss", "-s"],
        "ss unavailable",
    )


def finish_banner():

    log("")
    log("##################################################################")
    log("Gathering info completed")
    log("##################################################################")


###############################################################################
# Warm Standby
###############################################################################


def warm_standby():

    section("Warm Standby")

    run_command(
        ["phenv", "setup_warm_standby", "--status"],
        "Warm standby status failed",
    )


###############################################################################
# Cluster
###############################################################################


def cluster_checks():

    result = subprocess.run(
        ["pgrep", "-f", "clusterd"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    if result.returncode != 0:
        log("Cluster services not detected - skipping cluster checks")
        return

    section("SOAR Cluster Status")

    run_command(
        ["phenv", "cluster_management", "--status"],
        "Cluster status failed",
    )

    run_command(
        ["phenv", "cluster_management", "--rabbitmq-health-check"],
        "RabbitMQ health check failed",
    )


###############################################################################
# Services
###############################################################################


def soar_services():

    section("SOAR Services")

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

    for service in services:

        log(f"Checking service: {service}")

        run_command(
            ["phsvc", "status", service],
            f"Failed checking {service}",
        )

    run_command(
        [
            "phenv",
            "python3",
            f"{SOAR_HOME}/www/manage.py",
            "check",
        ],
        "manage.py check failed",
    )


###############################################################################
# Processes
###############################################################################


def soar_processes():

    section("SOAR Processes")

    run_command(
        ["ps", "-flyU", SOAR_USER],
        "Unable to list processes",
    )


###############################################################################
# File Ownership
###############################################################################


def soar_file_check():

    section("SOAR File Ownership Check")

    for root, dirs, files in os.walk(SOAR_HOME):

        for item in dirs + files:

            path = os.path.join(root, item)

            try:
                stat_info = os.stat(path)

                owner = pwd.getpwuid(
                    stat_info.st_uid
                ).pw_name

                group = grp.getgrgid(
                    stat_info.st_gid
                ).gr_name

                if owner != SOAR_USER or group != SOAR_GROUP:
                    log(f"{owner} {group} {path}")

            except Exception:
                continue


###############################################################################
# Configuration
###############################################################################


def soar_configuration():

    section("SOAR Configuration")

    run_command(
        (
            "phenv config_get | "
            "sed -E "
            "'s/([Pp]assword|[Ss]ecret|[Tt]oken).*/REDACTED/g'"
        ),
        "config_get failed",
        shell=True,
    )

    run_command(
        [
            "phenv",
            "daemon_settings",
            "read_daemon_settings",
        ],
        "daemon_settings failed",
    )


###############################################################################
# Database
###############################################################################


def db_checks():

    section("DB INFO")

    run_command(
        ["phenv", "dbdiag"],
        "dbdiag failed",
    )

    run_command(
        [
            "phenv",
            "python3",
            f"{SOAR_HOME}/www/manage.py",
            "configure_db_maintenance",
            "list",
        ],
        "configure_db_maintenance failed",
    )

    logfile = (
        f"{SOAR_HOME}/data/db/pg_log/"
        f"postgresql-{datetime.datetime.now():%a}.log"
    )

    if os.path.exists(logfile):

        run_command(
            [
                "grep",
                "-Ei",
                "error|warning",
                "-C",
                "3",
                logfile,
            ],
            "PostgreSQL error inspection failed",
        )


###############################################################################
# PGbouncer
###############################################################################


def pgbouncer_checks():

    section("PGbouncer")

    commands = [
        "SHOW CONFIG;",
        "SHOW DATABASES;",
        "SHOW STATS_TOTALS;",
        "SHOW CLIENTS;",
        "SHOW SERVERS;",
    ]

    for sql in commands:

        log(sql)

        run_command(
            [
                "psql",
                "-U",
                "pgbouncer",
                "-p",
                "6432",
                "-c",
                sql,
            ],
            f"Failed: {sql}",
        )


###############################################################################
# Network
###############################################################################


def network_checks():

    section("Network Details")

    run_command(
        ["lsof", "-Tqs", "-i"],
        "lsof unavailable",
    )

    run_command(
        ["netstat", "-s"],
        "netstat unavailable",
    )


###############################################################################
# Main
###############################################################################


def main():

    setup_logging()

    try:

        user_check()

        start_banner()

        warm_standby()
        cluster_checks()

        soar_services()
        soar_processes()
        soar_file_check()
        soar_configuration()

        db_checks()
        pgbouncer_checks()

        network_checks()

        finish_banner()

        log("Health check completed successfully")

    except Exception as exc:

        log(f"FATAL ERROR: {exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()