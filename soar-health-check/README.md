# README: soar_health_check.py

## Overview
`soar_health_check.py` is a diagnostic utility designed to gather comprehensive information about a Splunk SOAR instance. It automates the collection of system-level metrics, application configuration, service status, and database health to assist in troubleshooting and support case analysis.

**Release:** 1.5  
**Date:** June 26th, 2026  
**Compatibility:** Tested with SOAR release 8.5; compatible with > 6.4.0.
**Note:** Tested with SOAR release 8.5, works with > 6.4.0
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


## Prerequisites

The script must be executed by the same user that runs the SOAR processes. The following environment variables must be defined in the shell environment:
*   `PHANTOM_USER`
*   `PHANTOM_GROUP`
*   `PHANTOM_HOME`
*   `PHANTOM_HTTPS_PORT`


## Installation
To install the script on your SOAR instance, follow these steps:

1. **Download/Transfer**: Ensure the `soar_health_check.py` file is transferred to your SOAR server.
2. **Move to Binary Directory**: Copy the script to the `${PHANTOM_HOME}/bin/` directory:
   ```bash
   cp soar_health_check.py ${PHANTOM_HOME}/bin/


## Usage
Ensure you have the necessary permissions to execute the script and access the SOAR directories. Run the script using Python 3:

```bash
python3 soar_health_check.py
```

## Output
The script generates a timestamped log file in the following location:
*   If `PHANTOM_HOME` is set: `$PHANTOM_HOME/var/log/phantom/soar_health_check_<TIMESTAMP>.log`
*   Fallback: `/tmp/phantom_logs/soar_health_check_<TIMESTAMP>.log`

## Key Features
The script performs the following diagnostic checks:

| Category | Details |
| :--- | :--- |
| **System Info** | CPU, Memory (including fragmentation), OS release, Uptime, and Disk usage. |
| **SOAR Services** | Status check for core services (e.g., `phantom_workflowd`, `nginx`, `postgresql`, `uwsgi`). |
| **Database** | `dbdiag` report, database maintenance status, and current day PostgreSQL error log inspection. |
| **Configuration** | Redacted output of `config_get` and daemon settings. |
| **Network** | Detailed connection lists (`lsof`, `netstat`), statistics, and transport-level connection summaries. |
| **Cluster/Standby** | Warm Standby status and Cluster management health (including RabbitMQ). |
| **File Integrity** | Recursive check for incorrect file/group ownership within the SOAR home directory. |

## Authors
*   **Paolo Massara** - EMEA Security Products Support Engineer
*   **Chris Allsup** - AMER SOAR Technical Product Specialist

***

*Note: This script is intended for use by authorized personnel for system diagnostics. Ensure that sensitive output logs are handled according to your organization's data security 
policies.* 
