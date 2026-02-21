# 🛠 Troubleshooting Guide Lab 20: Draft Responsible Disclosure Reports

---

## 1️⃣ Template Not Found Error

### Problem
`
FileNotFoundError: Template not found: templates/vulnerability_report_template.md
`

### Cause
- Template file missing
- Wrong filename
- Running script from incorrect directory

### Solution
```bash
ls -la templates/
````

Ensure file exists:

```
vulnerability_report_template.md
```

Always run scripts from project root:

```bash
cd ~/responsible-disclosure-lab
python3 scripts/report_generator.py --sample
```

---

## 2️⃣ Permission Denied When Running Script

### Problem

`
Permission denied
`

### Cause

Script not executable.

### Solution

```bash
chmod +x scripts/*.py
chmod +x templates/*.py
```

Or run explicitly with Python:

```bash
python3 scripts/report_generator.py --sample
```

---

## 3️⃣ ModuleNotFoundError (Import Issues)

### Problem

`
ModuleNotFoundError: No module named 'report_generator'
`

### Cause

Running script outside project root.

### Solution

Run from project root:

```bash
cd ~/responsible-disclosure-lab
python3 scripts/interactive_report_builder.py
```

If necessary:

```bash
export PYTHONPATH="$PYTHONPATH:$(pwd)/scripts"
```

---

## 4️⃣ JSON Validation Error

### Problem

`
json.decoder.JSONDecodeError
`

### Cause

Malformed JSON file.

### Solution

Validate file:

```bash
python3 -m json.tool examples/batch_vulnerabilities.json
```

Check for:

* Missing commas
* Trailing commas
* Unclosed brackets
* Invalid quotes

---

## 5️⃣ CSV Parsing Errors

### Problem

CSV rows not processed correctly.

### Cause

* Incorrect headers
* Missing quotes
* Improper delimiter usage

### Solution

Verify first lines:

```bash
head -n 5 examples/batch_vulnerabilities.csv
```

Ensure:

* Headers match expected fields
* Semicolon-separated lists for reproduction_steps and remediation
* Proper quotation marks

---

## 6️⃣ Placeholders Not Fully Replaced in Report

### Problem

Template sections still show placeholders like:

`
[Technical explanation of why the vulnerability exists]
`

### Cause

Missing fields in JSON/CSV input.

### Solution

Ensure required fields exist:

* name
* type
* severity
* affected_system
* discovery_date

Add optional fields if needed:

* quick_impact
* business_impact
* reproduction_steps
* remediation

---

## 7️⃣ Virtual Environment Not Activated

### Problem

Wrong Python version or missing dependencies.

### Solution

Activate venv:

```bash
source .venv/bin/activate
python3 --version
```

Ensure correct Python interpreter is used.

---

## 8️⃣ Reports Not Appearing in Reports Directory

### Cause

Wrong output directory specified.

### Solution

Run with explicit output:

```bash
python3 scripts/report_generator.py --sample --output reports
```

Verify:

```bash
ls -la reports/
```

---

## 9️⃣ Interactive Builder Cancels Unexpectedly

### Cause

Keyboard interrupt (Ctrl+C)

### Behavior

Gracefully exits:

`
Report building cancelled by user.
`

This is expected behavior.

---

## 🔟 Batch Generator Generates 0 Reports

### Cause

Incorrect input format argument.

Correct usage:

```bash
--format json
```

or

```bash
--format csv
```

Example:

```bash
python3 scripts/batch_report_generator.py \
  --input examples/batch_vulnerabilities.json \
  --format json \
  --output reports
```

---

# ✅ Best Practices to Avoid Issues

* Always run scripts from project root
* Validate JSON before processing
* Use consistent CSV formatting
* Keep template filenames unchanged
* Maintain proper directory structure
* Use virtual environment for clean execution

---

# 🏁 Final Note

Most issues in this lab are related to:

* File paths
* Formatting errors
* Execution context
* Missing required fields

Careful structure and validation prevent nearly all errors.

---
