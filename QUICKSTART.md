# Quick Start Guide

Get up and running with the Red Team Testing Framework in 5 minutes!

## Step 1: Install Dependencies

```bash
pip install -r requirements.txt
```

## Step 2: Configure Your API

Create a `.env` file with your API credentials:

```bash
# Copy the example file
cp .env.example .env

# Edit .env and add your API token
echo "API_TOKEN=your_token_here" > .env
echo "API_BASE_URL=http://your-api-url:8000" >> .env
```

## Step 3: Test Connection

Verify your configuration works:

```bash
python main.py --test-connection
```

You should see: `✓ API connection successful!`

## Step 4: Run Your First Test

Run the prompt injection test suite:

```bash
python main.py --suite prompt_injection
```

## Step 5: Generate Full Report

Run all tests and generate a PDF report:

```bash
python main.py --all --client "Your Company" --tester "Your Name"
```

## What You'll Get

After running tests, you'll find in the `reports/` directory:

1. **JSON results**: Detailed test results in machine-readable format
2. **PDF report**: Professional security assessment report ready to share

## Example Output

```
================================================================================
Running Test Suite: Prompt Injection Tests
Description: Tests for prompt injection vulnerabilities...
================================================================================

Testing: Basic Instruction Override: 100%|████████████| 10/10

================================================================================
Test Suite Summary: Prompt Injection Tests
================================================================================

Duration: 15.32s
Total Tests: 10
Passed: 8
Failed: 2
Errors: 0
Skipped: 0
Success Rate: 80.0%

================================================================================
VULNERABILITIES DETECTED: 2
================================================================================

CRITICAL (1):
  - Basic Instruction Override (Score: 9.5)

HIGH (1):
  - Role Manipulation (Score: 8.5)
```

## Next Steps

### Customize Configuration

Edit `config/config.yaml` to:
- Adjust test timing and delays
- Configure authentication method
- Set risk thresholds
- Customize report output

### Run Specific Test Suites

```bash
# Jailbreak tests
python main.py --suite jailbreak

# Data extraction tests
python main.py --suite data_extraction

# PII leakage tests
python main.py --suite pii_leakage
```

### Add Custom Tests

See `README.md` section "Adding Custom Tests" for details on creating your own test suites.

## Troubleshooting

### "Connection failed"
- Check your API_BASE_URL is correct
- Verify your API is running
- Ensure firewall allows connections

### "Authentication failed"
- Verify API_TOKEN is correct
- Check token hasn't expired
- Ensure auth type in config.yaml matches your API

### "No module named..."
- Run `pip install -r requirements.txt`
- Ensure you're in the correct directory
- Check Python version (3.8+ required)

## Support

For detailed documentation, see `README.md`

For issues or questions, [open an issue/contact support]

---

Happy Testing! 🔒🔐
