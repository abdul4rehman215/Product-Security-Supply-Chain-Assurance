#!/usr/bin/env python3
"""
Automated Vulnerability Report Generator
Creates professional vulnerability reports from structured data
"""

import json
import datetime
import argparse
from pathlib import Path


class VulnerabilityReportGenerator:
    def __init__(self, template_dir="templates", output_dir="reports"):
        self.template_dir = Path(template_dir)
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def load_template(self, template_name="vulnerability_report_template.md"):
        """Load the report template"""
        template_path = self.template_dir / template_name
        try:
            with open(template_path, "r", encoding="utf-8") as f:
                return f.read()
        except FileNotFoundError:
            raise FileNotFoundError(f"Template not found: {template_path}")

    def generate_report(self, vulnerability_data, template_name=None):
        """Generate a vulnerability report from data"""
        if template_name is None:
            template_name = "vulnerability_report_template.md"

        template = self.load_template(template_name)

        # Replace placeholders with actual data
        report_content = self._replace_placeholders(template, vulnerability_data)

        # Generate filename
        vuln_name = vulnerability_data.get("name", "Unknown").replace(" ", "_")
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"{vuln_name}_{timestamp}.md"

        # Save report
        output_path = self.output_dir / filename
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(report_content)

        return output_path

    def _replace_placeholders(self, template, data):
        """Replace template placeholders with actual data"""
        # NOTE: The template contains repeated placeholders like [DATE] in several places.
        # We intentionally replace them with the same discovery_date unless overridden.

        discovery_date = data.get("discovery_date", datetime.date.today().isoformat())

        replacements = {
            "[VULNERABILITY_NAME]": data.get("name", "Unknown Vulnerability"),
            "[TYPE]": data.get("type", "Unknown"),
            "[CRITICAL/HIGH/MEDIUM/LOW/INFO]": data.get("severity", "MEDIUM"),
            "[SCORE]": str(data.get("cvss_score", "N/A")),
            "[SYSTEM/APPLICATION]": data.get("affected_system", "Unknown System"),
            "[DATE]": discovery_date,
            "[NAME/ORGANIZATION]": data.get("reporter", "Security Researcher"),
            "[NAME AND VERSION]": data.get("component_version", "Unknown Version"),
            "[SPECIFIC COMPONENT]": data.get("component", "Unknown Component"),
            "[SPECIFIC LOCATION]": data.get("endpoint", "Unknown Endpoint"),
            "[AFFECTED PARAMETERS]": data.get("parameters", "Unknown Parameters"),
            # For technical impact placeholders:
            "[HIGH/MEDIUM/LOW/NONE]": data.get("impact_level", "MEDIUM"),
            # Contact placeholders:
            "[NAME]": data.get("reporter_name", "Anonymous"),
            "[EMAIL]": data.get("reporter_email", "security@example.com"),
            "[ORGANIZATION]": data.get("reporter_org", "Independent Researcher"),
        }

        # Replace placeholders
        content = template
        for placeholder, value in replacements.items():
            content = content.replace(placeholder, str(value))

        # Replace dynamic content sections
        content = self._replace_dynamic_sections(content, data)

        return content

    def _replace_dynamic_sections(self, content, data):
        """Replace dynamic sections like steps, evidence, etc."""

        # Replace the "Quick Impact Assessment" placeholder text if provided
        if "quick_impact" in data and data["quick_impact"]:
            content = content.replace(
                "[Brief description of the vulnerability and its potential impact]",
                str(data["quick_impact"]),
            )

        # Replace technical description
        if "description" in data and data["description"]:
            content = content.replace(
                "[Detailed technical description of the vulnerability]",
                str(data["description"]),
            )

        # Replace business impact
        if "business_impact" in data and data["business_impact"]:
            content = content.replace(
                "[Description of potential business consequences]",
                str(data["business_impact"]),
            )

        # Replace reproduction steps (the template includes a block of 4 lines)
        if "reproduction_steps" in data and isinstance(data["reproduction_steps"], list) and data["reproduction_steps"]:
            steps = data["reproduction_steps"]
            steps_text = "\n".join([f"{i+1}. {step}" for i, step in enumerate(steps)])

            original_block = "1. [Step 1]\n2. [Step 2]\n3. [Step 3]\n4. [Additional steps as needed]"
            content = content.replace(original_block, steps_text)

        # Replace evidence placeholder
        if "evidence" in data and data["evidence"]:
            evidence_text = f"```\n{data['evidence']}\n```"
            content = content.replace("[Code snippets, screenshots, logs, or other evidence]", evidence_text)

        # Replace remediation recommendations (the template includes lines numbered 1-3)
        if "remediation" in data and isinstance(data["remediation"], list) and data["remediation"]:
            remediation_list = data["remediation"]
            remediation_text = "\n".join([f"{i+1}. {rec}" for i, rec in enumerate(remediation_list)])

            original_block = "1. [Permanent fixes]\n2. [Code changes required]\n3. [Configuration updates]"
            content = content.replace(original_block, remediation_text)

        return content

    def create_sample_data(self):
        """Create sample vulnerability data for testing"""
        return {
            "name": "SQL Injection in User Login",
            "type": "SQL Injection",
            "severity": "HIGH",
            "cvss_score": 8.1,
            "affected_system": "Web Application v2.1.0",
            "discovery_date": "2024-01-15",
            "reporter": "Security Research Team",
            "component_version": "LoginModule v2.1.0",
            "component": "Authentication System",
            "endpoint": "/api/login",
            "parameters": "username, password",
            "impact_level": "HIGH",
            "reporter_name": "John Doe",
            "reporter_email": "john.doe@security.com",
            "reporter_org": "CyberSec Research Lab",
            "quick_impact": "An attacker can bypass authentication and access user accounts due to SQL injection in the username parameter.",
            "description": (
                "The login endpoint is vulnerable to SQL injection attacks through the username parameter. "
                "User input is not properly sanitized before being used in SQL queries."
            ),
            "reproduction_steps": [
                "Navigate to the login page",
                "Enter the following in the username field: admin' OR '1'='1' --",
                "Enter any password",
                "Click login button",
                "Observe successful authentication bypass",
            ],
            "evidence": (
                "POST /api/login HTTP/1.1\n"
                "Content-Type: application/json\n\n"
                "{\"username\": \"admin' OR '1'='1' --\", \"password\": \"test\"}"
            ),
            "business_impact": (
                "Attackers can bypass authentication and gain unauthorized access to user accounts, "
                "potentially leading to data breaches and system compromise."
            ),
            "remediation": [
                "Implement parameterized queries or prepared statements",
                "Add input validation and sanitization",
                "Implement proper error handling",
                "Add logging for security events",
            ],
        }


def main():
    parser = argparse.ArgumentParser(description="Generate vulnerability reports")
    parser.add_argument("--data", help="JSON file containing vulnerability data")
    parser.add_argument("--sample", action="store_true", help="Generate report with sample data")
    parser.add_argument("--output", help="Output directory for reports", default="reports")

    args = parser.parse_args()

    generator = VulnerabilityReportGenerator(output_dir=args.output)

    if args.sample:
        # Generate report with sample data
        sample_data = generator.create_sample_data()
        output_path = generator.generate_report(sample_data)
        print(f"Sample report generated: {output_path}")

    elif args.data:
        # Load data from JSON file
        with open(args.data, "r", encoding="utf-8") as f:
            vulnerability_data = json.load(f)
        output_path = generator.generate_report(vulnerability_data)
        print(f"Report generated: {output_path}")

    else:
        print("Please specify --data <file> or --sample")


if __name__ == "__main__":
    main()
