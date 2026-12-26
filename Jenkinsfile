pipeline {
    agent any
    options { disableConcurrentBuilds() }
    triggers { pollSCM('H/2 * * * *') }
    stages {
        stage('Setup') {
            steps {
                sh 'python3 -m venv venv && venv/bin/pip install -q --timeout 120 --retries 10 --resume-retries 10 -r requirements.txt'
            }
        }
        stage('Test rules') {
            steps { sh 'venv/bin/python -m pytest -q' }
        }
        stage('Replay real traffic') {
            steps { sh 'venv/bin/python -m detector.replay' }
        }
        stage('Replay real traffic') {
            steps { sh 'venv/bin/python -m detector.replay' }
        }
        stage('Replay real traffic') {
            steps { sh 'venv/bin/python -m detector.replay' }
        }
        stage('Security scan') {
            steps {
                sh 'trivy fs --scanners vuln,secret --severity HIGH,CRITICAL --exit-code 1 --timeout 15m --skip-dirs venv .'
            }
        }
        stage('Deploy rules') {
            steps {
                sh 'rm -f /srv/kavachloop-rules/*.yml && cp rules/*.yml /srv/kavachloop-rules/'
            }
        }
    }
}
