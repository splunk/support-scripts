# Splunk Support Scripts

A curated collection of diagnostic and administrative tools for Splunk environments, maintained by Splunk Support for customer use. These scripts help troubleshoot common issues, validate configurations, and perform routine maintenance tasks.

## Table of Contents

- [Splunk Support Scripts](#splunk-support-scripts)
  - [Table of Contents](#table-of-contents)
  - [Getting Started](#getting-started)
  - [Available Tools](#available-tools)
    - [Configuration \& Security](#configuration--security)
    - [User \& Permission Management](#user--permission-management)
    - [Input \& Data Management](#input--data-management)
    - [Data Privacy](#data-privacy)
    - [Cluster \& Network Diagnostics](#cluster--network-diagnostics)
    - [Storage \& Volume Management](#storage--volume-management)
    - [Performance \& Diagnostics](#performance--diagnostics)
    - [Testing \& Validation](#testing--validation)
    - [SOAR Diagnostics](#soar-diagnostics)
  - [General Requirements](#general-requirements)
  - [Contributing](#contributing)
    - [Adding a New Script](#adding-a-new-script)
    - [README Template](#readme-template)
    - [Code Quality Expectations](#code-quality-expectations)
    - [Submitting Scripts](#submitting-scripts)
  - [Authors](#authors)
  - [Changelog](#changelog)
    - [v1.8.1 - 2026-07-02](#v181---2026-07-02)
    - [v1.8.0 - 2026-06-24](#v180---2026-06-24)
    - [v1.7.2 - 2026-05-14](#v172---2026-05-14)
    - [v1.7.1 - 2026-05-04](#v171---2026-05-04)
    - [v1.7.0 - 2026-04-21](#v170---2026-04-21)
    - [v1.6.1 - 2026-04-09](#v161---2026-04-09)
    - [v1.6.0 - 2026-04-08](#v160---2026-04-08)
    - [v1.5.0 - 2026-04-01](#v150---2026-04-01)
    - [v1.4.0 - 2026-02-18](#v140---2026-02-18)
    - [v1.3.0 - 2025-12-22](#v130---2025-12-22)
    - [v1.2.0 - 2025-11-21](#v120---2025-11-21)
    - [v1.1.0 - 2025-11-18](#v110---2025-11-18)
    - [v1.0.0 - Initial Release](#v100---initial-release)

## Getting Started

Clone and navigate to the repository:

```bash
git clone https://github.com/splunk/support-scripts.git
cd support-scripts
```

**Bash script example:**

```bash
cd test-peers
./testpeers.sh
```

**Python script example:**

```bash
cd kvcertverify
$SPLUNK_HOME/bin/python kvcertverify.py --help
```

Requires Splunk Enterprise access. See individual tool READMEs for detailed usage.

## Available Tools

### Configuration & Security

**[KV Store Certificate Verifier](kvcertverify/README.md)** - Verify KV Store certificates before MongoDB upgrade

- **Problem**: Need to verify KV Store certificates before upgrading MongoDB from 4/4.2 to 7
- **Solution**: Validates SSL settings, certificate chains, and compatibility requirements

**[Splunk Config Checker](splunk_config_checker/README.md)** - Generic configuration validator

- **Problem**: Need to validate Splunk configurations across multiple conf files
- **Solution**: JSON-based rule validator with custom severity levels and detailed reporting
- **Includes**: Golden config tuning, HEC performance tuning, and KV Store upgrade pre-flight rule sets

### User & Permission Management

**[Splunk User Permissions Checker](splunk-user-permissions/README.md)** - Audit user permissions and conflicts

- **Problem**: Need to audit user permissions and identify conflicts
- **Solution**: Queries REST API to show role assignments, capabilities, index access, and permission conflicts

### Input & Data Management

**[Find Duplicate Inputs](find-duplicate-inputs/README.md)** - Detect overlapping monitor inputs

- **Problem**: Duplicate data ingestion from overlapping monitor inputs
- **Solution**: Scans inputs.conf files to identify duplicate or overlapping monitor paths

**[Lookup Generator](lookup-generator/README.md)** - Generate large test lookup files

- **Problem**: Need large test lookup files for performance testing
- **Solution**: Generates CSV files with randomized data up to specified size (default 14MB)

### Data Privacy

**[Log Redactor](log-redactor/README.md)** - Redact sensitive information from log files

- **Problem**: Need to remove PII (IPs, hostnames, emails, etc.) from log files before sharing
- **Solution**: Regex-based redactor with consistent ID mapping across the file for trackability

### Cluster & Network Diagnostics

**[Test Peers](test-peers/README.md)** - Verify distributed search peer connectivity

- **Problem**: Need to verify distributed search peer connectivity
- **Solution**: Auto-discovers peers and tests TCP connectivity on port 8089

### Storage & Volume Management

**[Volume Mapper](volmapper/README.md)** - Map Splunk index paths to filesystem mount points and types

- **Problem**: Need visibility into how Splunk indexes map to underlying storage volumes across hot, cold, and frozen tiers
- **Solution**: Uses btool and findmnt to show each index's storage mount point and filesystem type

**[Bucket Manifest Cleaner](bucket-manifests/README.md)** - Identify and remove stale Splunk index buckets blocking bucket freeze

- **Problem**: Buckets log `freeze skipped for bid=` in `splunkd.log` and fail to archive because the tier-level `.bucketManifest` references stale bucket folders
- **Solution**: Parses `splunkd.log*` to extract affected bucket IDs, moves the entire bucket folders to a backup directory, and prunes the matching entries from the tier-level `.bucketManifest`

### Performance & Diagnostics

**Note:** For advanced stack collection tools, see [Splunk UF Diagnosability Tools](https://github.com/splunk/uf-diagnosability)

**[Kernel Stacks - D-State Monitor](kernel-stacks/README.md)** - Monitor D-state processes and collect kernel stacks (Linux only)

- **Problem**: Need to diagnose processes stuck in uninterruptible sleep (D-state) waiting for I/O or resources
- **Solution**: Continuously monitors and captures kernel stacks specifically for D-state processes to identify I/O bottlenecks

**[Kernel Stacks Splunk Threads](kernel-stacks-splunk-threads/README.md)** - Monitor Splunk threads and collect kernel stacks (Linux only)

- **Problem**: Need to diagnose Splunk thread exhaustion and capture system state during incidents
- **Solution**: Monitors splunkd thread count and automatically collects kernel stack traces when threshold exceeded

**[Splunkd Pstacks Threads Monitor](splunkd-pstacks-threads/README.md)** - Monitor main splunkd threads and collect pstacks (Linux only)

- **Problem**: Need to automatically capture user-space stack traces when splunkd thread count exceeds 500
- **Solution**: Monitors main splunkd process and collects pstack dumps to diagnose lock contention and thread exhaustion

**[Process-Runner Pstacks Threads Monitor](process-runner-pstacks-threads/README.md)** - Monitor process-runner threads and collect pstacks (Linux only)

- **Problem**: Need to diagnose thread issues specific to Splunk process-runner (scripted inputs, custom commands)
- **Solution**: Monitors process-runner thread count and collects pstack dumps to identify issues with external process execution

### Testing & Validation

**[New Log Event](new-log-event/README.md)** - Generate Windows event log entries (Windows only)

- **Problem**: Need to test Windows event log ingestion with specific event sizes
- **Solution**: PowerShell script to generate custom-sized event log entries

### SOAR Diagnostics

**[SOAR Health Check](soar-health-check/README.md)** - Collect comprehensive diagnostics from a Splunk SOAR instance

- **Problem**: Need a single snapshot of SOAR system state, services, database, and configuration for support case analysis
- **Solution**: Gathers system metrics, SOAR service status, `dbdiag`/PostgreSQL health, redacted config, network details, cluster/standby status, and file ownership integrity into a timestamped log

## General Requirements

Most scripts require one or more of:

- Splunk Enterprise installation
- Splunk's Python interpreter (`$SPLUNK_HOME/bin/python`)
- Bash shell (Linux/macOS)
- PowerShell 3.0+ (Windows-specific tools)

Refer to individual tool documentation for specific requirements.

## Contributing

Team members can contribute new scripts by following these guidelines:

### Adding a New Script

1. **Create a dedicated folder** using kebab-case naming (e.g., `my-new-tool/`)
2. **Include the script(s)** with appropriate execute permissions for shell scripts
3. **Create a README.md** with the following sections:
   - Purpose (what problem it solves)
   - Requirements
   - Usage (with clear examples)
   - Parameters/options
   - Example output (if helpful)
   - Notes (compatibility, limitations, etc.)
4. **Update top-level README.md** to add your tool to the appropriate category

### README Template

```markdown
# Tool Name

Brief description of what the tool does.

## Purpose

Explain the problem this tool solves and use cases.

## Requirements

- List dependencies
- Note OS compatibility
- Specify version requirements

## Usage

\`\`\`bash
./script.sh [options]
\`\`\`

### Options

- `-o, --option` - Description

### Examples

\`\`\`bash

# Example 1

./script.sh --example

# Example 2

./script.sh --another-example
\`\`\`

## Notes

- Important compatibility notes
- Known limitations
- Security considerations (if applicable)
```

### Code Quality Expectations

- Scripts should include error handling
- Shell scripts must have shebang lines (`#!/bin/bash`)
- Cross-platform compatibility when possible (test on Linux/macOS)
- Clear comments for complex logic
- Security best practices (avoid hardcoded credentials, validate inputs)
- Scripts cannot change customer environment apart from creating logging files. [See AI usage guidelines](https://cisco.sharepoint.com/sites/AIML/SitePages/ApprovedGAITools.aspx?csf=1&web=1&e=3jDh3H)
- When using python, if at all possible, use the python packaged with Splunk for consistencies sake

### Submitting Scripts

Send scripts to the repository maintainer for review. Include:

- Script file(s)
- README documentation
- Brief description of testing performed

## Authors

- Tyler Ezell (tezell@splunk.com) - Initial scripts and maintenance
- Robert Phillips (rphillips@splunk.com) - Performance diagnostics and stack collection tools
- Niclas Andersson (nandersson@splunk.com)
- Rob Hilgefort (rhilgefort@splunk.com) - Repository setup, review, and stewardship

## Changelog

### v1.8.1 - 2026-07-02

**Updated:**

- `soar-health-check` - Updated `soar_health_check.py` to v1.5: replaced `os.getlogin()` with `getpass.getuser()` so the SOAR user check no longer fails when the user did not log in directly as the SOAR user (e.g. via `su`/cron), plus refactored logging to use the `logging` module

### v1.8.0 - 2026-06-24

**Added:**

- `soar-health-check` - Diagnostic utility that collects system metrics, SOAR service status, database health, redacted configuration, network details, cluster/standby status, and file ownership integrity from a Splunk SOAR instance into a timestamped log (contributed by Paolo Massara and Chris Allsup, SOAR Support)

### v1.7.2 - 2026-05-14

**Updated:**

- `bucket-manifests` - `remove_bucket_manifests.py` and `remove_bucket_manifests.sh` now move the entire bucket folder to the backup directory and prune the matching bucket line from the tier-level `.bucketManifest` (the manifest is rebuilt from the bucket folders, so removing only the manifest left the stale entry to come back)

### v1.7.1 - 2026-05-04

**Updated:**

- `kvcertverify` - Fixed CA cert expiry check in OpenSSL fallback mode (was silently skipped because `_load_ca_certificate_openssl` never populated the `expiration` field)

### v1.7.0 - 2026-04-21

**Added:**

- `bucket-manifests` - Two-script toolkit to find and remove stale `.bucketManifest` files that prevent bucket freeze. `find_bucket_manifests.py` parses `splunkd.log*` for skipped-freeze bucket IDs; `remove_bucket_manifests.py` resolves and removes the manifest files with dry-run support

### v1.6.1 - 2026-04-09

**Updated:**

- `kvcertverify` - Updated README example outputs to reflect current tool output format
- `splunk_config_checker` - Added `allowSslRenegotiation` rule to KV Store pre-flight rule set (`rules/kvstore.json`)

### v1.6.0 - 2026-04-08

**Updated:**

- `kvcertverify` - Added certificate expiry checks, cert purpose validation with OpenSSL fallback, disk space check, live KVStore/SHC status checks, SSL compression config validation, and SSL server name verification for non-default certs; fixed false positives
- `splunk_config_checker` - Added KV Store upgrade pre-flight rule set (`rules/kvstore.json`)

### v1.5.0 - 2026-04-01

**Added:**

- `splunk_config_checker/rules/golden_config.json` - Standard golden config tuning recommendations for Search Heads, Indexers, Cluster Manager, SHC Deployer, and HEC receivers

### v1.4.0 - 2026-02-18

**Added:**

- `volmapper` - Map Splunk index paths to filesystem mount points and types across hot, cold, and frozen tiers
- `log-redactor` - Redact sensitive information (IPs, hostnames, emails, GUIDs, MACs) from log files

### v1.3.0 - 2025-12-22

**Updated:**

- `README.md` - Added AI usage guidelines link to contributing section
- `splunk_config_checker` - Added rule-based validation system with configurable rules
- `new-log-event/README.md` - Added disclaimer for test data generation and Security log limitation note
- `lookup-generator/README.md` - Added disclaimer for test data generation

**Removed:**

- `debugging-splunk` - Removed in favor of upstream repo at https://github.com/splunk/uf-diagnosability

### v1.2.0 - 2025-11-21

**Updated:**

- `README.md` - Added table of contents, getting started section, and changelog

### v1.1.0 - 2025-11-18

**Added:**

- `debugging-splunk` - Advanced pstack collection tool for main splunkd with multiple collection modes
- `kernel-stacks` - D-state process monitor for diagnosing uninterruptible sleep issues
- `splunkd-pstacks-threads` - Automatic pstack collection when main splunkd thread count exceeds 500
- `process-runner-pstacks-threads` - Automatic pstack collection when process-runner thread count exceeds 500

### v1.0.0 - Initial Release

**Included:**

- `kvcertverify` - KV Store certificate verifier for MongoDB upgrades
- `splunk_config_checker` - Generic configuration validator
- `splunk-user-permissions` - User permissions and conflicts auditor
- `find-duplicate-inputs` - Duplicate monitor input detector
- `lookup-generator` - Large test lookup file generator
- `test-peers` - Distributed search peer connectivity tester
- `kernel-stacks-splunk-threads` - Kernel stack collector triggered by Splunk thread threshold
- `new-log-event` - Windows event log entry generator
