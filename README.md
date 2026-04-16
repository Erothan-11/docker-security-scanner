# Docker Security Scanner

![Bash](https://img.shields.io/badge/Bash-4EAA25?style=flat-square&logo=gnubash&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?style=flat-square&logo=docker&logoColor=white)
![License: GPL v3](https://img.shields.io/badge/License-GPL_3.0-blue?style=flat-square)

A pure Bash security scanner for Docker containers, images, and the Docker daemon. It inspects your local Docker environment and reports findings with color-coded severity levels.

**Author:** Fran Rudes ([@Erothan-11](https://github.com/Erothan-11))

## Features

### Container Checks
- Privileged mode detection
- Containers running as root
- Published/exposed ports
- Sensitive volume mounts (`/etc`, `/var/run/docker.sock`, `/root`)
- Missing resource limits (memory/CPU)
- Missing health checks
- Host network or host PID mode
- Restart policy review

### Image Checks
- Images running as root user
- Untagged images or use of `latest`
- Oversized images (> 1 GB)
- Layer count analysis
- Exposed ports in image configuration
- Environment variables that may contain secrets (`PASSWORD`, `SECRET`, `KEY`, `TOKEN`)

### Docker Daemon Checks
- Docker socket file permissions
- Docker group membership
- Docker engine version
- Storage driver (recommends `overlay2`)
- Live restore status

## Requirements

- Bash 4+
- Docker CLI (`docker`) installed and connected to a running daemon

## Installation

```bash
git clone https://github.com/Erothan-11/docker-security-scanner.git
cd docker-security-scanner
chmod +x docker-scan.sh
```

## Usage

```
./docker-scan.sh [OPTIONS]

Options:
  --containers   Scan running containers only
  --images       Scan images only
  --all          Scan containers, images, and daemon (default)
  --output FILE  Write output to FILE (in addition to stdout)
  -h, --help     Show this help message
```

### Examples

Scan everything (default):

```bash
./docker-scan.sh
```

Scan only containers:

```bash
./docker-scan.sh --containers
```

Scan images and save the report:

```bash
./docker-scan.sh --images --output report.txt
```

## Output

Findings are displayed with three severity levels:

| Level    | Meaning                                            |
|----------|----------------------------------------------------|
| `[OK]`   | Check passed, no issue found                       |
| `[WARN]` | Potential issue, review recommended                |
| `[CRIT]` | Critical security concern, action required         |

A summary is printed at the end of every scan with totals for each level.

## Exit Codes

| Code | Meaning                        |
|------|--------------------------------|
| `0`  | All checks passed              |
| `1`  | One or more warnings           |
| `2`  | One or more critical findings  |

## License

This project is licensed under the [GNU General Public License v3.0](https://www.gnu.org/licenses/gpl-3.0.html).

```
Copyright (c) 2025-2026 Fran Rudes (@Erothan-11)
SPDX-License-Identifier: GPL-3.0-or-later
```
