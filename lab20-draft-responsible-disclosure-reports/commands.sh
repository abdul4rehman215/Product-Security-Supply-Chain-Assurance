#!/bin/bash

# ==========================================================
# Lab 20 - Draft Responsible Disclosure Reports
# Full Command Execution Script
# ==========================================================

# -----------------------------
# Create Project Directory
# -----------------------------

mkdir -p ~/responsible-disclosure-lab
cd ~/responsible-disclosure-lab

# Create Subdirectories
mkdir -p templates
mkdir -p reports
mkdir -p scripts
mkdir -p examples
mkdir -p guidelines
mkdir -p data

# Verify Structure
ls -la

# -----------------------------
# Create Virtual Environment
# -----------------------------

python3 -m venv .venv
source .venv/bin/activate

pip install --upgrade pip

# Verify Python Version
python3 --version

# -----------------------------
# Create Responsible Disclosure Guidelines
# -----------------------------

nano guidelines/responsible_disclosure_principles.md

# Verify File
ls -la guidelines
head -n 18 guidelines/responsible_disclosure_principles.md

# -----------------------------
# Create Vulnerability Classification Script
# -----------------------------

nano templates/vulnerability_classification.py

# Make Executable
chmod +x templates/vulnerability_classification.py

# Run Script Test
python3 templates/vulnerability_classification.py

# -----------------------------
# Create Vulnerability Report Template
# -----------------------------

nano templates/vulnerability_report_template.md

# Verify Template
ls -la templates

# -----------------------------
# Create Report Generator Script
# -----------------------------

nano scripts/report_generator.py

# Make Executable
chmod +x scripts/report_generator.py

# Generate Sample Report
python3 scripts/report_generator.py --sample

# Verify Generated Report
ls -la reports
cat reports/SQL_Injection_in_User_Login_*.md

# -----------------------------
# Create Vulnerability Schema
# -----------------------------

nano templates/vulnerability_schema.json

# Verify Schema
ls -la templates

# -----------------------------
# Create Interactive Report Builder
# -----------------------------

nano scripts/interactive_report_builder.py

# Make Executable
chmod +x scripts/interactive_report_builder.py

# Run Interactive Builder
python3 scripts/interactive_report_builder.py

# Verify Generated JSON and Report
ls -la data
ls -la reports

# -----------------------------
# Create Batch Report Generator
# -----------------------------

nano scripts/batch_report_generator.py

# Make Executable
chmod +x scripts/batch_report_generator.py

# -----------------------------
# Create Sample JSON Batch File
# -----------------------------

nano examples/batch_vulnerabilities.json

# Validate JSON
python3 -m json.tool examples/batch_vulnerabilities.json

# -----------------------------
# Create Sample CSV Batch File
# -----------------------------

nano examples/batch_vulnerabilities.csv

# Verify CSV
head -n 3 examples/batch_vulnerabilities.csv

# -----------------------------
# Run Batch Generator (JSON)
# -----------------------------

python3 scripts/batch_report_generator.py \
  --input examples/batch_vulnerabilities.json \
  --format json \
  --output reports

# -----------------------------
# Run Batch Generator (CSV)
# -----------------------------

python3 scripts/batch_report_generator.py \
  --input examples/batch_vulnerabilities.csv \
  --format csv \
  --output reports

# -----------------------------
# Final Verification
# -----------------------------

ls -la reports
ls -la data
ls -la templates
ls -la scripts

# -----------------------------
# Troubleshooting Commands
# -----------------------------

chmod +x scripts/*.py
chmod +x templates/*.py

cd ~/responsible-disclosure-lab
python3 scripts/report_generator.py --sample

export PYTHONPATH="$PYTHONPATH:$(pwd)/scripts"

# End of Lab 20 Commands
