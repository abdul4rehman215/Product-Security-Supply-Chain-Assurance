#!/usr/bin/env python3
"""
Interactive Vulnerability Report Builder
Guides users through creating comprehensive vulnerability reports
"""

import json
import datetime
from pathlib import Path

from report_generator import VulnerabilityReportGenerator


class InteractiveReportBuilder:
    def __init__(self):
        self.vulnerability_types = [
            "SQL Injection",
            "Cross-Site Scripting (XSS)",
            "Cross-Site Request Forgery (CSRF)",
            "Authentication Bypass",
            "Information Disclosure",
            "Remote Code Execution (RCE)",
            "Local File Inclusion (LFI)",
            "Remote File Inclusion (RFI)",
            "Command Injection",
            "XML External Entity (XXE)",
            "Insecure Direct Object Reference",
            "Security Misconfiguration",
            "Other",
        ]

        self.severity_levels = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

    def get_user_input(self, prompt, required=True, options=None):
        """Get user input with validation"""
        while True:
            if options:
                print(f"\nOptions: {', '.join(options)}")

            user_input = input(f"{prompt}: ").strip()

            if not user_input and required:
                print("This field is required. Please enter a value.")
                continue

            if options and user_input and user_input not in options:
                print(f"Please select from: {', '.join(options)}")
                continue

            return user_input

    def get_multiline_input(self, prompt):
        """Get multiline input from user"""
        print(f"\n{prompt}")
        print("(Enter 'END' on a new line to finish)")

        lines = []
        while True:
            line = input()
            if line.strip().upper() == "END":
                break
            lines.append(line)

        return "\n".join(lines)

    def get_list_input(self, prompt):
        """Get list input from user"""
        print(f"\n{prompt}")
        print("(Enter each item on a new line, 'END' to finish)")

        items = []
        while True:
            item = input(f"Item {len(items) + 1}: ").strip()
            if item.upper() == "END":
                break
            if item:
                items.append(item)

        return items

    def build_vulnerability_data(self):
        """Interactive vulnerability data collection"""
        print("=== Vulnerability Report Builder ===")
        print("This tool will guide you through creating a comprehensive vulnerability report.")

        data = {}

        # Basic Information
        print("\n--- Basic Information ---")
        data["name"] = self.get_user_input("Vulnerability Name")

        print("\nSelect vulnerability type:")
        for i, vtype in enumerate(self.vulnerability_types, 1):
            print(f"{i}. {vtype}")

        type_choice = self.get_user_input(
            "Enter number",
            options=[str(i) for i in range(1, len(self.vulnerability_types) + 1)],
        )
        data["type"] = self.vulnerability_types[int(type_choice) - 1]

        data["severity"] = self.get_user_input("Severity Level", options=self.severity_levels)

        cvss_input = self.get_user_input("CVSS Score (0.0-10.0)", required=False)
        if cvss_input:
            try:
                data["cvss_score"] = float(cvss_input)
            except ValueError:
                data["cvss_score"] = 5.0
        else:
            data["cvss_score"] = ""

        data["affected_system"] = self.get_user_input("Affected System/Application")
        data["discovery_date"] = (
            self.get_user_input("Discovery Date (YYYY-MM-DD)", required=False)
            or datetime.date.today().isoformat()
        )

        # Technical Details
        print("\n--- Technical Details ---")
        data["component"] = self.get_user_input("Affected Component", required=False)
        data["component_version"] = self.get_user_input("Component Version", required=False)
        data["endpoint"] = self.get_user_input("Endpoint/Function", required=False)
        data["parameters"] = self.get_user_input("Affected Parameters", required=False)

        data["description"] = self.get_multiline_input("Technical Description")

        # Quick impact (optional but supported by generator)
        data["quick_impact"] = self.get_multiline_input("Quick Impact Assessment (short summary)")

        # Reproduction Steps
        print("\n--- Reproduction Steps ---")
        data["reproduction_steps"] = self.get_list_input("Reproduction Steps")

        # Evidence
        print("\n--- Evidence ---")
        data["evidence"] = self.get_multiline_input("Evidence (code snippets, logs, etc.)")

        # Impact Assessment
        print("\n--- Impact Assessment ---")
        data["business_impact"] = self.get_multiline_input("Business Impact Description")

        # Remediation
        print("\n--- Remediation Recommendations ---")
        data["remediation"] = self.get_list_input("Remediation Steps")

        # Reporter Information
        print("\n--- Reporter Information ---")
        data["reporter_name"] = self.get_user_input("Your Name")
        data["reporter_email"] = self.get_user_input("Your Email")
        data["reporter_org"] = self.get_user_input("Your Organization", required=False)

        if data["reporter_org"]:
            data["reporter"] = f"{data['reporter_name']} ({data['reporter_org']})"
        else:
            data["reporter"] = data["reporter_name"]

        return data

    def save_data(self, data, filename=None):
        """Save vulnerability data to JSON file"""
        if not filename:
            safe_name = data["name"].replace(" ", "_").replace("/", "_")
            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"vulnerability_data_{safe_name}_{timestamp}.json"

        data_dir = Path("data")
        data_dir.mkdir(exist_ok=True)

        filepath = data_dir / filename
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

        return filepath

    def run(self):
        """Run the interactive report builder"""
        try:
            # Collect vulnerability data
            vuln_data = self.build_vulnerability_data()

            # Save data to JSON
            data_file = self.save_data(vuln_data)
            print(f"\nVulnerability data saved to: {data_file}")

            # Generate report
            generator = VulnerabilityReportGenerator()
            report_file = generator.generate_report(vuln_data)
            print(f"Vulnerability report generated: {report_file}")

            # Ask if user wants to view the report
            view_report = self.get_user_input(
                "View the generated report? (y/n)",
                options=["y", "n", "yes", "no"],
            )
            if view_report.lower() in ["y", "yes"]:
                with open(report_file, "r", encoding="utf-8") as f:
                    print("\n" + "=" * 80)
                    print("GENERATED REPORT")
                    print("=" * 80)
                    print(f.read())

            print("\nReport building completed successfully!")
            print(f"Data file: {data_file}")
            print(f"Report file: {report_file}")

        except KeyboardInterrupt:
            print("\n\nReport building cancelled by user.")
        except Exception as e:
            print(f"\nError occurred: {e}")


def main():
    builder = InteractiveReportBuilder()
    builder.run()


if __name__ == "__main__":
    main()
