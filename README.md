# KavachLoop
Detection-as-code lab: detect attacks, and block rule changes that weaken detection.

## Architecture
![KavachLoop architecture](docs/kavachloop-architecture.png)

## Features
- Flask demo app with JSON logs, shipped by Filebeat to Elasticsearch
- Rules for brute force, SQL injection, XSS and path traversal
- ML (Local Outlier Factor) flags unusual searches
- Template-based rule suggestions with human approval
- Jenkins gate: tests, traffic replay, Trivy scan, then deploy

## Run
    python3 -m venv venv && source venv/bin/activate
    pip install -r requirements.txt
    docker compose -f elk/docker-compose.yml up -d
    python app/main.py > logs/server.log 2>&1 &   # create logs/ first
    python traffic/generate.py bruteforce
    python -m detector.run

Jenkins also needs Trivy and a `/srv/kavachloop-rules` folder owned by `jenkins`.

## Demo results
- Brute force limit raised from 10 to 50: unit test failed, not deployed
- SQLi rule narrowed: 15 tests passed, replay blocked it (1 detection lost)

## Limitations
- Lab only: Elasticsearch security is off
- Detector runs on demand, not as a 24x7 service
- Replay checks up to the latest 1000 events
- ML looks only at search text and never blocks anyone

Test only against this lab app.
