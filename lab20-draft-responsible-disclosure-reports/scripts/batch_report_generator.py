#!/usr/bin/env python3
"""
Batch Vulnerability Report Generator
Processes multiple vulnerability reports from CSV or JSON files
"""

import json
import csv
import argparse
from pathlib import Path
from typing import List, Dict, Any

from report_generator import VulnerabilityReportGenerator


class BatchReportGenerator:
    def __init__(self, output_dir="reports", template_dir="templates"):
        self.generator = VulnerabilityReportGenerator(template_dir=template_dir, output_dir=output_dir)

    def process_json_batch(self, json_file: str) -> List[Path]:
        """Process vulnerabilities from JSON file"""
        with open(json_file, "r", encoding="utf-8") as f:
            data = json.load(f)

        # Support both formats:
        # 1) list of vulnerabilities
        # 2) single vulnerability object
        vulnerabilities = data if isinstance(data, list) else [data]

        generated_reports = []

        for vuln_data in vulnerabilities:
            try:
                vuln_data = self._normalize_vuln_data(vuln_data)
                report_path = self.generator.generate_report(vuln_data)
                generated_reports.append(report_path)
                print(f"Generated report: {report_path}")
            except Exception as e:
                print(f"Error generating report for {vuln_data.get('name', 'Unknown')}: {e}")

        return generated_reports

    def process_csv_batch(self, csv_file: str) -> List[Path]:
        """Process vulnerabilities from CSV file"""
        generated_reports = []

        with open(csv_file, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)

            for row in reader:
                try:
                    vuln_data = self._csv_row_to_vuln_data(row)
                    vuln_data = self._normalize_vuln_data(vuln_data)
                    report_path = self.generator.generate_report(vuln_data)
                    generated_reports.append(report_path)
                    print(f"Generated report: {report_path}")
                except Exception as e:
                    print(f"Error processing row {reader.line_num}: {e}")

        return generated_reports

    def _csv_row_to_vuln_data(self, row: Dict[str, str]) -> Dict[str, Any]:
        """Convert CSV row to vulnerability data structure"""
        vuln_data: Dict[str, Any] = {}

        # Map CSV columns to vulnerability data fields
        field_mapping = {
            "name": "name",
            "vulnerability_name": "name",

            "type": "type",
            "vulnerability_type": "type",

            "severity": "severity",

            "cvss_score": "cvss_score",

            "affected_system": "affected_system",
            "system": "affected_system",

            "discovery_date": "discovery_date",
            "date": "discovery_date",

            "reporter": "reporter",
            "reporter_name": "reporter_name",
            "reporter_email": "reporter_email",
            "reporter_org": "reporter_org",

            "component_version": "component_version",
            "component": "component",
            "endpoint": "endpoint",
            "parameters": "parameters",

            "impact_level": "impact_level",
            "quick_impact": "quick_impact",
            "description": "description",
            "business_impact": "business_impact",
            "evidence": "evidence",
        }

        for k, v in row.items():
            if v is None:
                continue
            key = k.strip()
            val = v.strip()

            if not val:
                continue

            mapped = field_mapping.get(key)
            if mapped:
                vuln_data[mapped] = val

        # Convert csvss_score if present
        if "cvss_score" in vuln_data:
            try:
                vuln_data["cvss_score"] = float(vuln_data["cvss_score"])
            except ValueError:
                # keep as string if it fails
                pass

        # Support list-like CSV fields using semicolon separators
        # reproduction_steps: "step1;step2;step3"
        if "reproduction_steps" in row and row["reproduction_steps"]:
            steps = [s.strip() for s in row["reproduction_steps"].split(";") if s.strip()]
            vuln_data["reproduction_steps"] = steps

        if "remediation" in row and row["remediation"]:
            rems = [s.strip() for s in row["remediation"].split(";") if s.strip()]
            vuln_data["remediation"] = rems

        return vuln_data

    def _normalize_vuln_data(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Ensure required keys exist and apply safe defaults.
        The schema requires: name, type, severity, affected_system, discovery_date
        """
        # Required defaults
        data.setdefault("name", "Unknown Vulnerability")
        data.setdefault("type", "Other")
        data.setdefault("severity", "MEDIUM")
        data.setdefault("affected_system", "Unknown System")
        data.setdefault("discovery_date", __import__("datetime").date.today().isoformat())

        # Reporter defaults
        data.setdefault("reporter_name", "Anonymous")
        data.setdefault("reporter_email", "security@example.com")
        data.setdefault("reporter_org", "Independent Researcher")
        data.setdefault("reporter", f"{data['reporter_name']} ({data['reporter_org']})")

        # Optional defaults
        data.setdefault("component_version", "Unknown Version")
        data.setdefault("component", "Unknown Component")
        data.setdefault("endpoint", "Unknown Endpoint")
        data.setdefault("parameters", "Unknown Parameters")
        data.setdefault("impact_level", "MEDIUM")
        data.setdefault("quick_impact", "No quick impact summary provided.")
        data.setdefault("description", "No detailed technical description provided.")
        data.setdefault("business_impact", "No business impact description provided.")
        data.setdefault("evidence", "")

        if "reproduction_steps" in data and not isinstance(data["reproduction_steps"], list):
            data["reproduction_steps"] = [str(data["reproduction_steps"])]

        if "remediation" in data and not isinstance(data["remediation"], list):
            data["remediation"] = [str(data["remediation"])]

        return data


def main():
    parser = argparse.ArgumentParser(description="Batch generate vulnerability reports from CSV or JSON.")
    parser.add_argument("--input", required=True, help="Path to input CSV or JSON file")
    parser.add_argument("--format", choices=["csv", "json"], required=True, help="Input format")
    parser.add_argument("--output", default="reports", help="Output directory for reports")
    parser.add_argument("--templates", default="templates", help="Template directory")

    args = parser.parse_args()

    batch = BatchReportGenerator(output_dir=args.output, template_dir=args.templates)

    print("Batch Report Generator")
    print("=" * 60)
    print(f"Input: {args.input}")
    print(f"Format: {args.format}")
    print(f"Output Directory: {args.output}")
    print("=" * 60)

    if args.format == "json":
        reports = batch.process_json_batch(args.input)
    else:
        reports = batch.process_csv_batch(args.input)

    print("=" * 60)
    print(f"Reports generated: {len(reports)}")
    for r in reports:
        print(f"- {r}")
    print("=" * 60)


if __name__ == "__main__":
    main()
